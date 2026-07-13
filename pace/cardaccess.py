"""Minimal parser for EF.CardAccess (ICAO 9303-11 SecurityInfos), just enough
to locate PACEInfo entries and read the values needed to build MSE:Set AT.

This intentionally does NOT depend on a general ASN.1 library: the structure
is a flat SET OF SEQUENCE of primitives, so a tiny recursive-descent parser
is easier to reason about (and audit) than pulling in asn1crypto for one use.
"""

from __future__ import annotations

from . import apdu

# DER encoding of the OID arc "0.4.0.127.0.7.2.2.4" (bsi-de protocols(2)
# smartcard(2) 4 = id-PACE). Every concrete PACEInfo OID extends this prefix
# with one more arc identifying the exact mapping/cipher suite.
ID_PACE_PREFIX = bytes.fromhex("04007F0007020204")


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    value = data[offset:offset + length]
    return tag, value, offset + length


def find_pace_infos(ef_cardaccess: bytes) -> list[dict]:
    tag, content, _ = _read_tlv(ef_cardaccess, 0)
    if tag != 0x31:
        raise ValueError(f"expected SET (0x31) at top level of EF.CardAccess, got tag {tag:#x}")

    infos = []
    offset = 0
    while offset < len(content):
        entry_start = offset
        seq_tag, seq_content, offset = _read_tlv(content, offset)
        if seq_tag != 0x30:
            continue

        inner_off = 0
        oid_tag, oid_val, inner_off = _read_tlv(seq_content, inner_off)
        if oid_tag != 0x06 or not oid_val.startswith(ID_PACE_PREFIX):
            continue
        if inner_off >= len(seq_content):
            continue

        # PACEInfo.requiredData is an INTEGER (version); PACEDomainParameterInfo
        # (which shares the same OID prefix) instead has a SEQUENCE here -
        # skip those, we only want concrete PACEInfo entries.
        if seq_content[inner_off] != 0x02:
            continue
        _, version_bytes, inner_off = _read_tlv(seq_content, inner_off)

        parameter_id = None
        if inner_off < len(seq_content) and seq_content[inner_off] == 0x02:
            _, param_bytes, inner_off = _read_tlv(seq_content, inner_off)
            parameter_id = int.from_bytes(param_bytes, "big")

        infos.append({
            "oid": oid_val,
            "version": int.from_bytes(version_bytes, "big"),
            "parameter_id": parameter_id,
            # Raw bytes of just this SEQUENCE {oid, version [, parameterId]},
            # for rebuilding a minimal, single-entry EF.CardAccess - see
            # select_preferred()'s docstring for why this is needed.
            "raw_entry": content[entry_start:offset],
        })
    return infos


def select_preferred(infos: list[dict], index: int = 0) -> dict:
    if not infos:
        raise ValueError("no PACEInfo entries to choose from")
    if index >= len(infos):
        raise ValueError(f"--pace-index {index} out of range, only {len(infos)} PACEInfo entrie(s) found")
    return infos[index]


def build_minimal_ef_cardaccess(info: dict) -> bytes:
    """Re-wrap a single PACEInfo entry as its own EF.CardAccess (SET OF
    SecurityInfo with one element).

    Needed because the installed OpenPACE build's EAC_CTX_init_ef_cardaccess
    fails to parse a full EF.CardAccess that also contains a
    PACEDomainParameterInfo entry (its AlgorithmIdentifier requiredData is a
    SEQUENCE where OpenPACE's internal parser expects the PACEInfo.version
    INTEGER, raising an ASN.1 "wrong tag" error) - confirmed against
    OpenPACE 1.1.4 with a real EF.CardAccess sample. Since PACE itself only
    needs the PACEInfo entry, feeding OpenPACE a minimal file sidesteps the
    bug regardless of what else a real card advertises.
    """
    return apdu.tlv(0x31, info["raw_entry"])
