"""Orchestrates a PACE handshake against a real card, using OpenPACE (the
`eac` Python module built from https://github.com/frankmorgner/openpace,
--enable-python) for all the cryptography, and pace.transport for the
Proxmark3 side of the raw APDU exchange.

Flow (ICAO 9303-11 / BSI TR-03110-3):
  1. SELECT + READ BINARY EF.CardAccess (MF level, no security needed yet).
  2. MSE:Set AT to announce the PACE protocol/CAN we're using.
  3. General Authenticate x4 (encrypted nonce, mapping, key agreement,
     mutual authentication token) - each APDU wraps/unwraps a PACE_STEP*
     call so the actual math lives in OpenPACE, not here.
  4. From then on, all APDUs are wrapped in Secure Messaging
     (see pace.secure_messaging) using the session keys PACE derived.
"""

from __future__ import annotations

import ctypes
import ctypes.util

from . import apdu, dg14
from .cardaccess import build_minimal_ef_cardaccess, find_pace_infos, select_preferred
from .secure_messaging import protect_apdu, unprotect_response
from .transport import Proxmark3Transport

LIBEAC_PATH = "/usr/local/lib/libeac.3.dylib"


def _oid_to_nid(oid_dotted: str) -> int:
    """OpenPACE registers its custom OIDs (PACE/CA/TA/...) through its own
    EAC_OBJ_txt2nid(), not (only) the standard OpenSSL-wide OBJ_txt2nid() -
    the latter is what the `eac` Python module exposes, and it reliably
    returns 0 for these custom OIDs even after EAC_init() (verified: it also
    fails for PACE's own OID, which nonetheless works correctly internally).
    EAC_OBJ_txt2nid is a real exported C symbol in libeac but isn't wrapped
    by the SWIG bindings, so it's called here directly via ctypes against
    the same already-loaded library instance.
    """
    lib = ctypes.CDLL(LIBEAC_PATH)
    lib.EAC_OBJ_txt2nid.restype = ctypes.c_int
    lib.EAC_OBJ_txt2nid.argtypes = [ctypes.c_char_p]
    return lib.EAC_OBJ_txt2nid(oid_dotted.encode("ascii"))

EF_CARDACCESS_FID = bytes.fromhex("011C")
EF_COM_FID = bytes.fromhex("011E")
EMRTD_AID = bytes.fromhex("A0000002471001")

PASSWORD_REF_CAN = 0x02


class PaceError(RuntimeError):
    pass


class PaceSession:
    def __init__(self, transport: Proxmark3Transport, can: str, pace_index: int = 0, debug: bool = False,
                 on_progress=None):
        import eac  # imported lazily: only needed once you actually run a session

        eac.EAC_init()  # registers PACE's dynamic OIDs (e.g. AES-256 GM) with OpenSSL - without
        # this call EAC_CTX_init_ef_cardaccess silently falls back to an undefined/default
        # protocol (observed as "OID: UNDEF" / 3DES-SHA1 in EAC_CTX_print_private) instead of
        # erroring, which is what caused PACE_STEP3B_generate_ephemeral_key to fail earlier.
        self.eac = eac
        self.transport = transport
        self.can = can
        self.pace_index = pace_index
        self.debug = debug
        self.ctx = None
        self.on_progress = on_progress

    def _progress(self, message: str) -> None:
        if self.on_progress:
            self.on_progress(message)

    def _apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None,
              activate_field: bool = False) -> bytes:
        raw = apdu.build_apdu(cla, ins, p1, p2, data, le)
        return self.transport.transceive(raw, activate_field=activate_field)

    def _select_by_fid(self, fid: bytes, activate_field: bool = False) -> None:
        resp = self._apdu(0x00, 0xA4, 0x02, 0x0C, fid, activate_field=activate_field)
        apdu.check_sw(resp)

    def _read_binary_clear(self) -> bytes:
        data = b""
        offset = 0
        chunk = 0xE0
        while True:
            resp = self._apdu(0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, le=chunk)
            body, sw1, sw2 = apdu.split_sw(resp)
            if (sw1, sw2) == (0x90, 0x00):
                data += body
                if len(body) < chunk:
                    return data
                offset += len(body)
                continue
            if sw1 == 0x6C:
                chunk = sw2
                continue
            if (sw1, sw2) == (0x62, 0x82):
                # Warning, not an error: "end of file reached before reading
                # Le bytes" - whatever data came back is still valid, this
                # card just reports EOF explicitly instead of silently
                # returning a short body with SW 9000 like others do.
                return data + body
            raise PaceError(f"READ BINARY failed with SW {sw1:02X}{sw2:02X}")

    def read_ef_cardaccess(self) -> bytes:
        self._select_by_fid(EF_CARDACCESS_FID, activate_field=True)
        return self._read_binary_clear()

    def establish(self):
        """Run the full PACE handshake. Raises PaceError on failure (e.g. wrong CAN)."""
        eac = self.eac
        self._progress("Lecture de EF.CardAccess...")
        ef_cardaccess = self.read_ef_cardaccess()

        infos = find_pace_infos(ef_cardaccess)
        if not infos:
            raise PaceError("no PACEInfo entries found in EF.CardAccess - is this really a PACE-capable card?")
        info = select_preferred(infos, self.pace_index)
        self._progress(f"Protocole PACE detecte (OID {info['oid'].hex()})")
        if self.debug:
            print(f"[pace] using PACEInfo oid={info['oid'].hex()} version={info['version']} "
                  f"parameter_id={info['parameter_id']}")

        secret = eac.PACE_SEC_new(self.can.encode("ascii"), eac.PACE_CAN)
        ctx = eac.EAC_CTX_new()
        minimal_ef_cardaccess = build_minimal_ef_cardaccess(info)
        if not eac.EAC_CTX_init_ef_cardaccess(minimal_ef_cardaccess, ctx):
            raise PaceError("OpenPACE failed to parse EF.CardAccess (even the minimal, single-PACEInfo form)")

        mse_data = apdu.tlv(0x80, info["oid"]) + apdu.tlv(0x83, bytes([PASSWORD_REF_CAN]))
        if info["parameter_id"] is not None:
            mse_data += apdu.tlv(0x84, apdu.int_to_min_bytes(info["parameter_id"]))
        self._progress("Envoi de MSE:Set AT...")
        apdu.check_sw(self._apdu(0x00, 0x22, 0xC1, 0xA4, mse_data))

        # GA step 1: encrypted nonce
        self._progress("Etape 1/4 : nonce chiffre...")
        resp = apdu.check_sw(self._apdu(0x10, 0x86, 0x00, 0x00, apdu.tlv(0x7C, b""), le=0x00))
        enc_nonce = apdu.unwrap_dynamic_auth_data(resp)[0x80]
        if not eac.PACE_STEP2_dec_nonce(ctx, secret, enc_nonce):
            raise PaceError("failed to decrypt the card's nonce - wrong CAN?")

        # GA step 2: map the nonce onto ephemeral domain parameters
        self._progress("Etape 2/4 : mapping du generateur...")
        pcd_map = eac.PACE_STEP3A_generate_mapping_data(ctx)
        resp = apdu.check_sw(self._apdu(0x10, 0x86, 0x00, 0x00, apdu.tlv(0x7C, apdu.tlv(0x81, pcd_map)), le=0x00))
        picc_map = apdu.unwrap_dynamic_auth_data(resp)[0x82]
        if not eac.PACE_STEP3A_map_generator(ctx, picc_map):
            raise PaceError("failed to map the generator")

        # GA step 3: key agreement
        self._progress("Etape 3/4 : accord de cle (ECDH)...")
        pcd_eph_pub = eac.PACE_STEP3B_generate_ephemeral_key(ctx)
        resp = apdu.check_sw(self._apdu(0x10, 0x86, 0x00, 0x00, apdu.tlv(0x7C, apdu.tlv(0x83, pcd_eph_pub)), le=0x00))
        picc_eph_pub = apdu.unwrap_dynamic_auth_data(resp)[0x84]
        if not eac.PACE_STEP3B_compute_shared_secret(ctx, picc_eph_pub):
            raise PaceError("failed to compute the shared secret")
        if not eac.PACE_STEP3C_derive_keys(ctx):
            raise PaceError("failed to derive session keys")

        # GA step 4: mutual authentication - CLA=0x00 (not 0x10) here: this is
        # the last command of the chained General Authenticate exchange, and
        # the card returns SW 6883 "last command of the chain expected" if
        # told otherwise (confirmed against a real CNIe).
        self._progress("Etape 4/4 : authentification mutuelle...")
        pcd_token = eac.PACE_STEP3D_compute_authentication_token(ctx, picc_eph_pub)
        resp = apdu.check_sw(self._apdu(0x00, 0x86, 0x00, 0x00, apdu.tlv(0x7C, apdu.tlv(0x85, pcd_token)), le=0x00))
        picc_token = apdu.unwrap_dynamic_auth_data(resp)[0x86]
        if not eac.PACE_STEP3D_verify_authentication_token(ctx, picc_token):
            raise PaceError("card rejected our authentication token - PACE handshake failed")

        # Activate the PACE-derived keys as the context EAC_encrypt/decrypt/
        # authenticate operate on - without this, ctx->key_ctx stays NULL and
        # every secure-messaging call fails with "Invalid arguments" even
        # though the handshake itself succeeded.
        if not eac.EAC_CTX_set_encryption_ctx(ctx, eac.EAC_ID_PACE):
            raise PaceError("failed to activate PACE keys for secure messaging")

        eac.EAC_reset_ssc(ctx)
        self._progress("PACE etabli, canal securise actif.")
        self.ctx = ctx
        return ctx

    def _sm_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = 0x00) -> bytes:
        if self.ctx is None:
            raise PaceError("PACE session not established yet - call establish() first")
        raw = protect_apdu(self.eac, self.ctx, cla, ins, p1, p2, data, le)
        resp = self.transport.transceive(raw)
        body, sw1, sw2 = apdu.split_sw(resp)
        if (sw1, sw2) != (0x90, 0x00):
            raise PaceError(f"secure-messaging APDU failed with SW {sw1:02X}{sw2:02X}")
        return unprotect_response(self.eac, self.ctx, body)

    def select_application(self, aid: bytes = EMRTD_AID) -> None:
        self._progress("Selection de l'application eMRTD...")
        self._sm_apdu(0x00, 0xA4, 0x04, 0x0C, aid, le=None)

    def read_file(self, fid: bytes, chunk_size: int = 0xE0) -> bytes:
        # NB: "short response == end of file" is NOT a safe assumption here -
        # on the real CNIe, a big file like DG2 (photo) gets capped well
        # below the requested Le on individual READ BINARY calls even though
        # more data remains, which used to make this stop after a single,
        # truncated read. Instead, peek the file's own outer TLV header to
        # learn its real total length, and keep reading until we reach it.
        self._progress(f"Lecture du fichier {fid.hex()}...")
        self._sm_apdu(0x00, 0xA4, 0x02, 0x0C, fid, le=None)

        header = self._sm_apdu(0x00, 0xB0, 0x00, 0x00, le=8)
        if not header:
            return b""
        _tag, tag_end = apdu.parse_der_tag(header, 0)
        content_len, header_end = apdu.parse_der_len(header, tag_end)
        total_len = header_end + content_len

        data = header
        offset = len(header)
        while offset < total_len:
            want = min(chunk_size, total_len - offset)
            body = self._sm_apdu(0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, le=want)
            if not body:
                break
            data += body
            offset += len(body)
        return data

    def establish_chip_authentication(self, dg14_raw: bytes) -> None:
        """Upgrades the PACE-secured channel to Chip Authentication (CA v2,
        standalone - no Terminal Authentication involved), using the card's
        static public key from DG14.

        Unlike PACE, CA completes the key exchange in a single MSE:Set AT
        (announcing only the protocol OID, no key material) followed by one
        General Authenticate carrying our ephemeral public key under tag
        0x80 (confirmed against OpenSC's sm-eac.c - CA's own GA tag numbering
        differs from PACE's, and does not embed the key inside MSE:Set AT
        the way an initial reading of TR-03110 suggests).
        """
        eac = self.eac
        if self.ctx is None:
            raise PaceError("PACE session not established yet - call establish() first")

        entries = dg14.decode(dg14_raw)
        ca_entry = next((e for e in entries if e["label"] == "Chip Authentication"), None)
        if ca_entry is None:
            raise PaceError("DG14 ne liste aucun protocole Chip Authentication")
        ca_oid = bytes.fromhex(ca_entry["oid"])
        picc_static_pubkey = dg14.get_ca_public_key(dg14_raw)

        # eac.id_CA_ECDH_AES_CBC_CMAC_256-style constants are stale snapshots
        # taken before EAC_init() runs, and the plain eac.OBJ_txt2nid()
        # binding wraps standard OpenSSL OBJ_txt2nid(), which never finds
        # OpenPACE's custom-registered OIDs (confirmed: fails even for
        # PACE's own OID, which nonetheless resolves correctly internally) -
        # see _oid_to_nid()'s docstring for why this goes through ctypes.
        protocol_nid = _oid_to_nid(apdu.oid_der_to_dotted(ca_oid))
        if not protocol_nid:
            raise PaceError(f"protocole Chip Authentication non reconnu par OpenPACE : OID {ca_entry['oid']}")

        # parameterId 13 = brainpoolP256r1, the only curve seen on this card
        # so far (same as PACE) - see cardaccess.py for how this ID space works.
        if not eac.EAC_CTX_init_ca(self.ctx, protocol_nid, 13):
            raise PaceError("echec de l'initialisation du contexte Chip Authentication")

        # EAC_CTX_init_ca() only sets up domain parameters - it does NOT
        # generate an ephemeral key pair (confirmed: CA_STEP2_get_eph_pubkey
        # fails with "no EC public key" otherwise). OpenPACE's own test suite
        # gets this key from a Terminal Authentication step we can't perform
        # (no ANTS certificate), so instead a fresh ephemeral key is
        # generated here directly and injected via CA_set_key().
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

        eph_key = crypto_ec.generate_private_key(crypto_ec.BrainpoolP256R1())
        eph_key_der = eph_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        if not eac.CA_set_key(self.ctx, eph_key_der, b""):
            raise PaceError("echec de l'injection de la cle ephemere Chip Authentication")

        self._progress("Chip Authentication : envoi de MSE:Set AT...")
        self._sm_apdu(0x00, 0x22, 0x41, 0xA4, apdu.tlv(0x80, ca_oid), le=None)

        pcd_eph_pub = eac.CA_STEP2_get_eph_pubkey(self.ctx)
        self._progress("Chip Authentication : echange de cle (General Authenticate)...")
        ga_resp = self._sm_apdu(0x00, 0x86, 0x00, 0x00, apdu.tlv(0x7C, apdu.tlv(0x80, pcd_eph_pub)), le=0x00)
        ga_fields = apdu.unwrap_dynamic_auth_data(ga_resp)
        nonce = ga_fields.get(0x81)
        token = ga_fields.get(0x82)
        if nonce is None or token is None:
            raise PaceError(f"reponse Chip Authentication incomplete (nonce/jeton manquant) : {ga_resp.hex()}")

        if not eac.CA_STEP4_compute_shared_secret(self.ctx, picc_static_pubkey):
            raise PaceError("echec du calcul du secret partage Chip Authentication")
        if not eac.CA_STEP6_derive_keys(self.ctx, nonce, token):
            raise PaceError("jeton d'authentification Chip Authentication invalide")

        if not eac.EAC_CTX_set_encryption_ctx(self.ctx, eac.EAC_ID_CA):
            raise PaceError("echec de l'activation des cles Chip Authentication")
        eac.EAC_reset_ssc(self.ctx)
        self._progress("Chip Authentication etablie, canal renforce actif.")
