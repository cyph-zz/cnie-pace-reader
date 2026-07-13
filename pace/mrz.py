"""Extracts and parses the MRZ (TD1 format, 3x30 chars) out of a raw DG1 file."""

from __future__ import annotations

from . import apdu


def extract_mrz_string(dg1: bytes) -> str:
    """DG1 ::= 61 len [5F1F len <mrz ascii>], per ICAO 9303-10.

    Files read straight off the card are often trailed by filler/padding
    bytes beyond the declared TLV length (same issue as EF.CardAccess), so
    only the first top-level TLV is parsed - the rest is ignored rather than
    fed back through parse_tlvs (which would choke on the trailing junk).
    """
    if not dg1 or dg1[0] != 0x61:
        raise ValueError(f"DG1 does not start with tag 0x61: {dg1.hex()}")
    length, offset = apdu.parse_der_len(dg1, 1)
    inner = dg1[offset:offset + length]
    fields = apdu.parse_tlvs(inner)
    mrz = fields.get(0x5F1F)
    if mrz is None:
        raise ValueError(f"DG1 does not contain tag 0x5F1F (MRZ): {dg1.hex()}")
    return mrz.decode("ascii", errors="replace")


def _clean(field: str) -> str:
    return field.replace("<", " ").strip()


def parse_td1(mrz: str) -> dict:
    """Parse a 3x30 TD1 MRZ string into its standard fields (ICAO 9303-5)."""
    lines = [mrz[i:i + 30] for i in range(0, len(mrz), 30)]
    if len(lines) != 3 or any(len(line) != 30 for line in lines):
        raise ValueError(f"expected a 90-char TD1 MRZ (3x30), got {len(mrz)} chars: {mrz!r}")
    line1, line2, line3 = lines

    names = line3.split("<<", 1)
    surname = _clean(names[0]) if names else ""
    given_names = _clean(names[1]) if len(names) > 1 else ""

    return {
        "document_code": line1[0:2].replace("<", ""),
        "issuing_state": line1[2:5],
        "document_number": line1[5:14].replace("<", ""),
        "date_of_birth": line2[0:6],
        "sex": line2[7],
        "date_of_expiry": line2[8:14],
        "nationality": line2[15:18],
        "surname": surname,
        "given_names": given_names,
    }
