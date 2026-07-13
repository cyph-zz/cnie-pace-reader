"""Passive Authentication (ICAO 9303-10 / 9303-11): verifies that EF.SOD's
CMS signature is valid and that each data group's hash matches what's listed
in the signed LDSSecurityObject.

This proves the data hasn't been altered relative to what the Document
Signer (DSC) certificate signed - it does NOT verify the trust chain up to
the French CSCA root certificate (not bundled here, see notes/cnie_pace.md),
so it cannot on its own prove the DSC itself is a legitimate, ANTS-issued
signer. Treat a "signature OK" result as "internally consistent", not as a
full chain-of-trust guarantee.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

from asn1crypto import cms
from cryptography import exceptions as crypto_exceptions
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate

from . import apdu

HASH_OIDS = {
    "1.3.14.3.2.26": ("sha1", hashlib.sha1),
    "2.16.840.1.101.3.4.2.1": ("sha256", hashlib.sha256),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashlib.sha384),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashlib.sha512),
}

CRYPTO_HASHES = {
    "sha1": crypto_hashes.SHA1,
    "sha256": crypto_hashes.SHA256,
    "sha384": crypto_hashes.SHA384,
    "sha512": crypto_hashes.SHA512,
}


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag, offset = apdu.parse_der_tag(data, offset)
    length, offset = apdu.parse_der_len(data, offset)
    return tag, data[offset:offset + length], offset + length



def parse_sod(raw: bytes):
    """Strips EF.SOD's outer 0x77 application tag and loads the CMS SignedData."""
    tag, off = apdu.parse_der_tag(raw, 0)
    if tag != 0x77:
        raise ValueError(f"EF.SOD doit commencer par le tag applicatif 0x77, recu {tag:#x}")
    length, off = apdu.parse_der_len(raw, off)
    content = raw[off:off + length]
    info = cms.ContentInfo.load(content)
    if info["content_type"].native != "signed_data":
        raise ValueError(f"EF.SOD ne contient pas de CMS SignedData (type recu: {info['content_type'].native})")
    return info["content"]


def parse_lds_security_object(body: bytes) -> tuple[str, dict[int, bytes]]:
    """Manually parses the LDSSecurityObject (ICAO 9303-10) eContent - asn1crypto
    doesn't know this ICAO-specific structure, so it's walked by hand:
    SEQUENCE { version INTEGER, hashAlgorithm AlgorithmIdentifier,
    dataGroupHashValues SEQUENCE OF SEQUENCE { number INTEGER, hash OCTET STRING } }.
    """
    offset = 0
    _version_tag, _version, offset = _read_tlv(body, offset)
    _algo_tag, algo_seq, offset = _read_tlv(body, offset)
    _oid_tag, oid_val, _ = _read_tlv(algo_seq, 0)
    oid_str = apdu.oid_der_to_dotted(oid_val)
    hash_name, _ = HASH_OIDS.get(oid_str, (oid_str, None))

    _list_tag, list_content, offset = _read_tlv(body, offset)
    hashes_by_dg: dict[int, bytes] = {}
    inner_offset = 0
    while inner_offset < len(list_content):
        _entry_tag, entry_content, inner_offset = _read_tlv(list_content, inner_offset)
        _num_tag, num_val, e_off = _read_tlv(entry_content, 0)
        _hash_tag, hash_val, _ = _read_tlv(entry_content, e_off)
        hashes_by_dg[int.from_bytes(num_val, "big")] = hash_val
    return hash_name, hashes_by_dg


def get_dg_hashes(signed_data) -> tuple[str, dict[int, bytes]]:
    econtent = signed_data["encap_content_info"]["content"].native
    _tag, body, _ = _read_tlv(econtent, 0)
    return parse_lds_security_object(body)


def verify_dg_hashes(hash_name: str, expected: dict[int, bytes], dg_data: dict[int, bytes]) -> dict[int, str]:
    """dg_data maps DG number -> raw bytes as read from the card. Returns a
    per-DG status string for display."""
    hash_fn = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
               "sha512": hashlib.sha512}.get(hash_name)
    results = {}
    for dg_number, expected_hash in expected.items():
        if dg_number not in dg_data:
            results[dg_number] = "non lu, non verifie"
            continue
        if hash_fn is None:
            results[dg_number] = f"algorithme de hachage inconnu ({hash_name})"
            continue
        actual_hash = hash_fn(dg_data[dg_number]).digest()
        results[dg_number] = "OK (integrite confirmee)" if actual_hash == expected_hash else "ECHEC - hash different !"
    return results


def verify_signature(signed_data) -> dict:
    """Verifies the CMS signature (message digest + signed-attrs signature)
    against the embedded Document Signer certificate. Returns a dict with
    the outcome and certificate details; does not check the CSCA chain."""
    si = signed_data["signer_infos"][0]
    digest_algo = si["digest_algorithm"]["algorithm"].native
    hash_fn = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
               "sha512": hashlib.sha512}.get(digest_algo)

    econtent = signed_data["encap_content_info"]["content"].native
    actual_digest = hash_fn(econtent).digest()
    signed_attrs = si["signed_attrs"]
    message_digest_attr = next(
        (a["values"][0].native for a in signed_attrs if a["type"].native == "message_digest"), None
    )
    digest_matches = message_digest_attr == actual_digest

    # RFC 5652: the signature covers the signed attributes re-encoded as a
    # SET (universal tag 0x31), not as the [0] IMPLICIT they're stored under
    # in SignerInfo (dump() below yields the implicit 0xA0-tagged bytes).
    implicit_bytes = signed_attrs.dump()
    retagged = b"\x31" + implicit_bytes[1:]

    certs = signed_data["certificates"]
    dsc_asn1 = certs[0].chosen if certs else None
    cert_info = None
    signature_valid = False
    if dsc_asn1 is not None:
        dsc_cert = load_der_x509_certificate(dsc_asn1.dump())
        public_key = dsc_cert.public_key()
        signature = si["signature"].native
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                public_key.verify(signature, retagged, padding.PKCS1v15(), CRYPTO_HASHES[digest_algo]())
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                public_key.verify(signature, retagged, ec.ECDSA(CRYPTO_HASHES[digest_algo]()))
            else:
                raise ValueError(f"type de cle non supporte : {type(public_key)}")
            signature_valid = True
        except crypto_exceptions.InvalidSignature:
            signature_valid = False

        # cryptography >=42 exposes not_valid_before_utc/not_valid_after_utc
        # (tz-aware); this project's installed version (39.x) only has the
        # older naive-datetime not_valid_before/not_valid_after - support both.
        not_before = getattr(dsc_cert, "not_valid_before_utc", None) or dsc_cert.not_valid_before
        not_after = getattr(dsc_cert, "not_valid_after_utc", None) or dsc_cert.not_valid_after
        now = datetime.now(not_before.tzinfo) if not_before.tzinfo else datetime.utcnow()
        cert_info = {
            "subject": dsc_cert.subject.rfc4514_string(),
            "issuer": dsc_cert.issuer.rfc4514_string(),
            "valide_du": not_before.isoformat(),
            "valide_au": not_after.isoformat(),
            "actuellement_dans_periode_de_validite": not_before <= now <= not_after,
        }

    return {
        "digest_matches": digest_matches,
        "signature_valid": signature_valid,
        "certificate": cert_info,
        "dsc_der": dsc_asn1.dump() if dsc_asn1 is not None else None,
    }


def verify_csca_chain(dsc_der: bytes, csca_pem_path: str) -> dict:
    """Attempts to verify the DSC certificate's signature against a locally
    provided CSCA root certificate (see certs/csca-france-eid.pem, downloaded
    from the official https://ants.gouv.fr/home/csca-e-id with the user's
    permission).

    Known limitation: the DSC certificates seen so far are issued by
    "CN=CSCA-FRANCE", but the certificate ANTS publishes for download is the
    root "CN=eID-FRANCE" - these do not match, meaning there's an
    intermediate certificate between them that isn't published as a simple
    download (likely only distributed via the full ICAO PKD Master List,
    which is a much heavier signed structure this project doesn't parse).
    So this verification is expected to report "not verified" even for a
    fully legitimate document - it is not proof of forgery.
    """
    dsc_cert = load_der_x509_certificate(dsc_der)
    csca_cert = load_pem_x509_certificate(Path(csca_pem_path).read_bytes())
    csca_public_key = csca_cert.public_key()

    try:
        if isinstance(csca_public_key, rsa.RSAPublicKey):
            csca_public_key.verify(
                dsc_cert.signature, dsc_cert.tbs_certificate_bytes,
                padding.PKCS1v15(), dsc_cert.signature_hash_algorithm,
            )
        elif isinstance(csca_public_key, ec.EllipticCurvePublicKey):
            csca_public_key.verify(
                dsc_cert.signature, dsc_cert.tbs_certificate_bytes,
                ec.ECDSA(dsc_cert.signature_hash_algorithm),
            )
        else:
            raise ValueError(f"type de cle non supporte : {type(csca_public_key)}")
        verified = True
    except crypto_exceptions.InvalidSignature:
        verified = False

    return {
        "verified": verified,
        "csca_subject": csca_cert.subject.rfc4514_string(),
        "dsc_issuer": dsc_cert.issuer.rfc4514_string(),
        "note": (
            "Chaine non verifiable avec ce certificat : le DSC est emis par "
            f"'{dsc_cert.issuer.rfc4514_string()}', different du certificat "
            f"CSCA disponible ('{csca_cert.subject.rfc4514_string()}') - un "
            "certificat intermediaire manquant, pas necessairement un probleme "
            "sur le document."
        ) if not verified else "Chaine de confiance verifiee jusqu'a ce certificat CSCA.",
    }
