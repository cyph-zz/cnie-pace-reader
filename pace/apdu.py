"""Minimal ISO 7816-4 APDU and BER-TLV helpers used by the PACE session."""

from __future__ import annotations


def int_to_min_bytes(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    enc = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def tlv(tag: int, value: bytes) -> bytes:
    tag_bytes = tag.to_bytes((tag.bit_length() + 7) // 8, "big") if tag > 0xFF else bytes([tag])
    return tag_bytes + der_len(len(value)) + value


def parse_der_len(data: bytes, offset: int) -> tuple[int, int]:
    """Return (length, new_offset) reading a DER length at data[offset:]."""
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    n = first & 0x7F
    length = int.from_bytes(data[offset:offset + n], "big")
    return length, offset + n


def parse_der_tag(data: bytes, offset: int) -> tuple[int, int]:
    """Return (tag, new_offset), handling BER's multi-byte tag form (e.g. 0x5F1F).

    A tag's low 5 bits all set (0x1F) means the tag number continues in
    following bytes, base-128, until a byte with the high bit clear.
    """
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        while True:
            b = data[offset]
            tag = (tag << 8) | b
            offset += 1
            if not (b & 0x80):
                break
    return tag, offset


def parse_tlvs(data: bytes) -> dict[int, bytes]:
    """Flat (non-recursive) parse of consecutive BER-TLV objects."""
    out: dict[int, bytes] = {}
    offset = 0
    while offset < len(data):
        tag, offset = parse_der_tag(data, offset)
        length, offset = parse_der_len(data, offset)
        out[tag] = data[offset:offset + length]
        offset += length
    return out


def oid_der_to_dotted(der_oid_value: bytes) -> str:
    """DER OID content (no tag/length) -> dotted string. First byte encodes
    the first two arcs as 40*arc1+arc2, remaining bytes are base-128."""
    first = der_oid_value[0]
    arcs = [first // 40, first % 40]
    value = 0
    for b in der_oid_value[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)


def unwrap_dynamic_auth_data(data: bytes) -> dict[int, bytes]:
    """Unwrap a General Authenticate response: tag 0x7C containing nested DOs."""
    outer = parse_tlvs(data)
    inner = outer.get(0x7C)
    if inner is None:
        raise ValueError(f"expected tag 0x7C, got: {data.hex()}")
    return parse_tlvs(inner)


def build_apdu(cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> bytes:
    if len(data) > 255:
        raise ValueError("extended-length APDUs are not supported")
    out = bytes([cla, ins, p1, p2])
    if data:
        out += bytes([len(data)]) + data
    if le is not None:
        out += bytes([le])
    return out


def split_sw(response: bytes) -> tuple[bytes, int, int]:
    if len(response) < 2:
        raise ValueError(f"response too short: {response.hex()}")
    return response[:-2], response[-2], response[-1]


def check_sw(response: bytes, expected: tuple[int, int] = (0x90, 0x00)) -> bytes:
    data, sw1, sw2 = split_sw(response)
    if (sw1, sw2) != expected:
        raise ValueError(f"unexpected status word {sw1:02X}{sw2:02X}, data={data.hex()}")
    return data
