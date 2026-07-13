"""Extracts the facial image out of a raw DG2 file (ICAO 9303-10 / ISO 19794-5).

DG2 wraps the actual JPEG/JPEG2000 stream several layers deep in a CBEFF
biometric data structure (0x75 -> 0x7F61 -> 0x7F60 -> 0x5F2E/0x7F2E, plus a
facial record header before the image bytes). Rather than fully parsing that
structure, this looks for the image format's own magic bytes directly - a
common, pragmatic approach that's robust to the minor structural variations
between implementations.
"""

from __future__ import annotations

JPEG_MAGIC = b"\xFF\xD8\xFF"
JPEG2000_MAGIC = b"\x00\x00\x00\x0C\x6A\x50\x20\x20\x0D\x0A\x87\x0A"


def extract_image_bytes(dg2: bytes) -> bytes:
    for magic in (JPEG_MAGIC, JPEG2000_MAGIC):
        idx = dg2.find(magic)
        if idx != -1:
            return dg2[idx:]
    raise ValueError("no JPEG/JPEG2000 signature found in DG2")
