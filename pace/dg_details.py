"""Generic decoder for DG3/DG11/DG12/DG13 (ICAO 9303-10).

These data groups share the same shape: an outer tag (0x63 DG3, 0x6B DG11,
0x6C DG12, 0x6D DG13) wrapping a content tag list (0x5C) followed by the
tagged optional fields it announces. Label tables below are ICAO 9303-10's
DG11/DG12 field tags (best-effort, not exhaustively verified against every
possible tag); DG13 is nation-defined discretionary data with no standard
tag meanings, so its fields are only ever shown by raw tag number.
"""

from __future__ import annotations

from . import apdu

DG11_LABELS = {
    0x5F0E: "Nom complet (autre que MRZ)",
    0x5F0F: "Autres noms",
    0x5F10: "Numero personnel",
    0x5F2B: "Date de naissance complete",
    0x5F11: "Lieu de naissance",
    0x5F42: "Adresse permanente",
    0x5F12: "Telephone",
    0x5F13: "Profession",
    0x5F14: "Titre",
    0x5F15: "Resume personnel",
    0x5F16: "Preuve de citoyennete (image)",
    0x5F17: "Autres numeros de document",
    0x5F18: "Informations de tutelle",
}

DG12_LABELS = {
    0x5F19: "Autorite de delivrance",
    0x5F26: "Date de delivrance",
    0x5F1B: "Autre(s) personne(s) (mention)",
    0x5F1C: "Observations",
    0x5F55: "Exigences fiscales/sortie",
    0x5F1D: "Image recto",
    0x5F1E: "Image verso",
}

# France's DG13 uses proprietary context-specific tags (0x9Fxx), not the
# standard 0x5Fxx range - no official spec available, these are inferred
# from observing one real CNIe (values looked like height/address/birthplace,
# partly duplicating DG11) and may not generalize to every card.
DG13_LABELS: dict[int, str] = {
    0x9F01: "Taille probable (cm)",
    0x9F03: "Adresse (dupliquee de DG11)",
    0x9F07: "Lieu de naissance (duplique de DG11)",
}


def decode(dg: bytes, labels: dict[int, str]) -> dict[str, str]:
    """Return {label_or_tag: text_or_hex} for every field except the 0x5C tag list itself."""
    if not dg:
        return {}
    _tag, offset = apdu.parse_der_tag(dg, 0)
    length, offset = apdu.parse_der_len(dg, offset)
    content = dg[offset:offset + length]

    result: dict[str, str] = {}
    for tag, value in apdu.parse_tlvs(content).items():
        if tag == 0x5C:
            continue
        label = labels.get(tag, f"Tag {tag:04X}")
        try:
            text = value.decode("ascii")
        except UnicodeDecodeError:
            text = None
        result[label] = text if text is not None and text.isprintable() else value.hex()
    return result
