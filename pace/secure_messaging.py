"""ISO/IEC 7816-4 Secure Messaging wrapping on top of the session keys that
OpenPACE derives (TR-03110-3 Appendix F: AES-based SM with an SSC-derived IV).

OpenPACE's Python bindings expose EAC_encrypt / EAC_decrypt / EAC_authenticate
and the SSC helpers, but NOT EAC_add_iso_pad / EAC_remove_iso_pad /
EAC_verify_authentication (checked against bindings/eac.i - only the six
functions above are wrapped for Python). So padding and MAC verification are
implemented here instead, following the same ISO/IEC 9797-1 padding method 2
the C library uses internally.
"""

from __future__ import annotations

import hmac

from . import apdu

# AES block size, matching the AES-CBC-CMAC PACE variant mandated for EU eID
# cards (EU 2019/1157) such as the French CNIe. A 3DES-based card would need
# block_size=8 instead.
BLOCK_SIZE = 16


def iso_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padded = data + b"\x80"
    while len(padded) % block_size:
        padded += b"\x00"
    return padded


def iso_unpad(data: bytes) -> bytes:
    idx = data.rfind(b"\x80")
    if idx == -1 or any(byte != 0 for byte in data[idx + 1:]):
        raise ValueError(f"invalid ISO/IEC 7816-4 padding: {data.hex()}")
    return data[:idx]


def protect_apdu(eac, ctx, cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = 0x00) -> bytes:
    eac.EAC_increment_ssc(ctx)

    do87 = b""
    if data:
        enc = eac.EAC_encrypt(ctx, iso_pad(data))
        do87 = apdu.tlv(0x87, b"\x01" + enc)
    do97 = apdu.tlv(0x97, bytes([le])) if le is not None else b""

    # The header is padded on its own first, then - only if there's a DO'87'
    # and/or DO'97' to append - the whole thing is padded again. Confirmed
    # against OpenSC's sm-iso.c (format_head()/sm_encrypt()), which drives
    # the same OpenPACE primitives for German eID cards: a single padding of
    # header+DOs (what an initial reading of TR-03110 suggests) produces a
    # MAC the card rejects with SW 6988.
    header = bytes([cla | 0x0C, ins, p1, p2])
    mac_input = iso_pad(header)
    trailer = do87 + do97
    if trailer:
        mac_input = iso_pad(mac_input + trailer)
    mac = eac.EAC_authenticate(ctx, mac_input)
    do8e = apdu.tlv(0x8E, mac)

    return apdu.build_apdu(cla | 0x0C, ins, p1, p2, do87 + do97 + do8e, le=0x00)


def unprotect_response(eac, ctx, sm_response: bytes) -> bytes:
    eac.EAC_increment_ssc(ctx)

    tlvs = apdu.parse_tlvs(sm_response)
    do99 = tlvs.get(0x99)
    do8e = tlvs.get(0x8E)
    if do99 is None or do8e is None:
        raise ValueError(f"malformed SM response, missing DO'99'/DO'8E': {sm_response.hex()}")

    # Response side has no header to pad separately - just one padding of
    # DO'87' (if present) + DO'99', per OpenSC's sm-iso.c sm_decrypt().
    mac_input = b""
    if 0x87 in tlvs:
        mac_input += apdu.tlv(0x87, tlvs[0x87])
    mac_input += apdu.tlv(0x99, do99)
    mac_input = iso_pad(mac_input)

    expected_mac = eac.EAC_authenticate(ctx, mac_input)
    if not hmac.compare_digest(expected_mac, do8e):
        raise ValueError("SM response MAC verification failed (wrong keys or tampered response)")

    if 0x87 not in tlvs:
        return b""
    enc = tlvs[0x87]
    if not enc or enc[0] != 0x01:
        raise ValueError(f"unexpected padding-content indicator in DO'87': {enc.hex()}")
    return iso_unpad(eac.EAC_decrypt(ctx, enc[1:]))
