"""Decodes DG14 (Security Options): a SET OF SecurityInfo listing which Chip
Authentication / Terminal Authentication protocols the card supports, plus
Chip Authentication's public key. Purely technical/informational - not
personal data, and not itself a protocol handshake (Chip/Terminal
Authentication proper are not implemented here).
"""

from __future__ import annotations

# bsi-de protocols(2) smartcard(2) OID arms, dotted-decimal prefix in hex.
OID_NAMES = {
    "04007F0007020201": "Chip Authentication (cle publique)",
    "04007F0007020202": "Terminal Authentication",
    "04007F0007020203": "Chip Authentication",
    "04007F0007020204": "PACE",
}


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


def _oid_label(oid: bytes) -> str:
    hex_value = oid.hex().upper()
    for prefix, name in OID_NAMES.items():
        if hex_value.startswith(prefix):
            return name
    return "protocole inconnu"


CA_PUBLIC_KEY_OID_PREFIX = "04007F0007020201"


def decode(raw: bytes) -> list[dict]:
    """raw is DG14 ::= 6E len [SET OF SecurityInfo], the application tag 0x6E
    wraps the same kind of SET OF SecurityInfo structure as EF.CardAccess."""
    if not raw:
        return []
    entries = []
    for oid_val, seq_content in _iter_entries(raw):
        entries.append({"oid": oid_val.hex().upper(), "label": _oid_label(oid_val)})
    return entries


def _iter_entries(raw: bytes):
    outer_tag, outer_content, _ = _read_tlv(raw, 0)
    if outer_tag != 0x6E:
        raise ValueError(f"attendu tag applicatif 0x6E en tete de DG14, tag recu {outer_tag:#x}")

    tag, content, _ = _read_tlv(outer_content, 0)
    if tag != 0x31:
        raise ValueError(f"attendu SET (0x31) dans DG14, tag recu {tag:#x}")

    offset = 0
    while offset < len(content):
        seq_tag, seq_content, offset = _read_tlv(content, offset)
        if seq_tag != 0x30 or not seq_content:
            continue
        oid_tag, oid_val, oid_end = _read_tlv(seq_content, 0)
        if oid_tag != 0x06:
            continue
        yield oid_val, seq_content[oid_end:]


def get_ca_public_key(raw: bytes) -> bytes:
    """Extracts the raw EC point (04||X||Y) from DG14's
    ChipAuthenticationPublicKeyInfo entry's SubjectPublicKeyInfo."""
    for oid_val, rest in _iter_entries(raw):
        if not oid_val.hex().upper().startswith(CA_PUBLIC_KEY_OID_PREFIX):
            continue
        spki_tag, spki_content, _ = _read_tlv(rest, 0)
        if spki_tag != 0x30:
            raise ValueError(f"SubjectPublicKeyInfo attendu (0x30), tag recu {spki_tag:#x}")
        _algo_tag, _algo, offset = _read_tlv(spki_content, 0)
        bits_tag, bits_val, _ = _read_tlv(spki_content, offset)
        if bits_tag != 0x03:
            raise ValueError(f"BIT STRING attendu (0x03) pour la cle publique, tag recu {bits_tag:#x}")
        return bits_val[1:]  # first byte is the "unused bits" count, always 0 here
    raise ValueError("aucune entree ChipAuthenticationPublicKeyInfo trouvee dans DG14")
