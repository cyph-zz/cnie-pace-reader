"""Tests for the parts of pace/ that don't need real hardware or OpenPACE
installed: APDU/TLV building and the EF.CardAccess parser. Run with:
    python3 -m unittest discover tests
"""

import unittest

import hashlib

from pace import apdu, dg2, dg_details, mrz, passive_auth
from pace.cardaccess import find_pace_infos, select_preferred

# EF.CardAccess from OpenPACE's own bindings/python/example.py ("BDr GmbH -
# Testkarte v2.0"), used here as a known-good real-world sample.
SAMPLE_EF_CARDACCESS = (
    b"\x31\x81\x82\x30\x0D\x06\x08\x04\x00\x7F\x00\x07\x02\x02\x02\x02\x01\x02\x30\x12\x06\x0A"
    b"\x04\x00\x7F\x00\x07\x02\x02\x03\x02\x02\x02\x01\x02\x02\x01\x41\x30\x12\x06\x0A\x04\x00"
    b"\x7F\x00\x07\x02\x02\x04\x02\x02\x02\x01\x02\x02\x01\x0D\x30\x1C\x06\x09\x04\x00\x7F\x00"
    b"\x07\x02\x02\x03\x02\x30\x0C\x06\x07\x04\x00\x7F\x00\x07\x01\x02\x02\x01\x0D\x02\x01\x41"
    b"\x30\x2B\x06\x08\x04\x00\x7F\x00\x07\x02\x02\x06\x16\x1F\x65\x50\x41\x20\x2D\x20\x42\x44"
    b"\x72\x20\x47\x6D\x62\x48\x20\x2D\x20\x54\x65\x73\x74\x6B\x61\x72\x74\x65\x20\x76\x32\x2E"
    b"\x30\x04\x49\x17\x15\x41\x19\x28\x80\x0A\x01\xB4\x21\xFA\x07\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x20\x10\x10\x29\x10\x10"
)


class ApduTlvTest(unittest.TestCase):
    def test_tlv_roundtrip(self):
        encoded = apdu.tlv(0x80, b"\x01\x02\x03")
        parsed = apdu.parse_tlvs(encoded)
        self.assertEqual(parsed[0x80], b"\x01\x02\x03")

    def test_long_form_length(self):
        value = bytes(range(200))
        encoded = apdu.tlv(0x53, value)
        parsed = apdu.parse_tlvs(encoded)
        self.assertEqual(parsed[0x53], value)

    def test_build_apdu_cases(self):
        self.assertEqual(apdu.build_apdu(0x00, 0xA4, 0x02, 0x0C), bytes.fromhex("00A4020C"))
        self.assertEqual(apdu.build_apdu(0x00, 0xB0, 0x00, 0x00, le=0xE0), bytes.fromhex("00B00000E0"))
        self.assertEqual(
            apdu.build_apdu(0x00, 0xA4, 0x02, 0x0C, bytes.fromhex("011C")),
            bytes.fromhex("00A4020C02011C"),
        )

    def test_check_sw_raises_on_error(self):
        with self.assertRaises(ValueError):
            apdu.check_sw(bytes.fromhex("6A82"))


class MrzParserTest(unittest.TestCase):
    # Synthetic TD1 MRZ (fake identity, not a real document) with trailing
    # filler bytes appended - as read straight off a real card - to check
    # that the parser ignores them rather than tripping over them.
    FAKE_MRZ = (
        "IDFRA123456789<<<<<<<<<<<<<<<<"
        "8001015F3001012FRA<<<<<<<<<<<9"
        "DUPONT<<JEAN<MARIE<<<<<<<<<<<<"
    )

    def _build_dg1(self) -> bytes:
        mrz_field = apdu.tlv(0x5F1F, self.FAKE_MRZ.encode("ascii"))
        return apdu.tlv(0x61, mrz_field) + b"\x00\x00\x00\x00"

    def test_extract_mrz_string_ignores_trailing_padding(self):
        self.assertEqual(mrz.extract_mrz_string(self._build_dg1()), self.FAKE_MRZ)

    def test_parse_td1_fields(self):
        fields = mrz.parse_td1(self.FAKE_MRZ)
        self.assertEqual(fields["document_code"], "ID")
        self.assertEqual(fields["issuing_state"], "FRA")
        self.assertEqual(fields["document_number"], "123456789")
        self.assertEqual(fields["date_of_birth"], "800101")
        self.assertEqual(fields["sex"], "F")
        self.assertEqual(fields["nationality"], "FRA")
        self.assertEqual(fields["surname"], "DUPONT")
        self.assertEqual(fields["given_names"], "JEAN MARIE")


class Dg2ParserTest(unittest.TestCase):
    def test_extract_jpeg_ignores_cbeff_wrapper(self):
        fake_cbeff_header = b"\x75\x00\x7F\x61\x00\x7F\x60\x00\x5F\x2E\x00"
        fake_jpeg = b"\xFF\xD8\xFF\xE0" + b"\x00" * 20 + b"\xFF\xD9"
        self.assertEqual(dg2.extract_image_bytes(fake_cbeff_header + fake_jpeg), fake_jpeg)

    def test_extract_raises_without_a_signature(self):
        with self.assertRaises(ValueError):
            dg2.extract_image_bytes(b"\x00\x01\x02\x03")


class DgDetailsTest(unittest.TestCase):
    def test_decode_dg11_skips_tag_list_and_labels_known_fields(self):
        tag_list = apdu.tlv(0x5C, bytes([0x5F, 0x10]))
        personal_number = apdu.tlv(0x5F10, b"123456789")
        dg11 = apdu.tlv(0x6B, tag_list + personal_number)

        fields = dg_details.decode(dg11, dg_details.DG11_LABELS)

        self.assertEqual(fields, {"Numero personnel": "123456789"})

    def test_decode_unknown_tag_falls_back_to_raw_tag_number(self):
        # second tag byte must have its high bit clear (0x1A < 0x80) - that's
        # what marks it as the last byte of a 2-byte BER tag. Value bytes are
        # non-printable control chars, so it should render as hex, not text.
        dg13 = apdu.tlv(0x6D, apdu.tlv(0x5F1A, b"\x01\x02"))

        fields = dg_details.decode(dg13, dg_details.DG13_LABELS)

        self.assertEqual(fields, {"Tag 5F1A": "0102"})

    def test_decode_prints_printable_ascii_as_text(self):
        dg12 = apdu.tlv(0x6C, apdu.tlv(0x5F19, b"PREFECTURE DE PARIS"))

        fields = dg_details.decode(dg12, dg_details.DG12_LABELS)

        self.assertEqual(fields, {"Autorite de delivrance": "PREFECTURE DE PARIS"})

    def test_decode_empty_input(self):
        self.assertEqual(dg_details.decode(b"", dg_details.DG12_LABELS), {})


class PassiveAuthTest(unittest.TestCase):
    # SHA-256 OID (2.16.840.1.101.3.4.2.1), DER content bytes as seen on a
    # real EF.SOD's hashAlgorithm field.
    SHA256_OID = bytes.fromhex("6086480165030402 01".replace(" ", ""))

    def _build_lds_security_object(self, dg_hashes: dict[int, bytes]) -> bytes:
        algo = apdu.tlv(0x06, self.SHA256_OID)
        entries = b"".join(
            apdu.tlv(0x30, apdu.tlv(0x02, bytes([num])) + apdu.tlv(0x04, digest))
            for num, digest in dg_hashes.items()
        )
        return apdu.tlv(0x02, b"\x01") + apdu.tlv(0x30, algo) + apdu.tlv(0x30, entries)

    def test_parse_lds_security_object(self):
        dg1_hash = hashlib.sha256(b"fake DG1 content").digest()
        dg2_hash = hashlib.sha256(b"fake DG2 content").digest()
        body = self._build_lds_security_object({1: dg1_hash, 2: dg2_hash})

        hash_name, hashes_by_dg = passive_auth.parse_lds_security_object(body)

        self.assertEqual(hash_name, "sha256")
        self.assertEqual(hashes_by_dg, {1: dg1_hash, 2: dg2_hash})

    def test_verify_dg_hashes_detects_tampering(self):
        good_hash = hashlib.sha256(b"original content").digest()
        expected = {1: good_hash}

        results = passive_auth.verify_dg_hashes("sha256", expected, {1: b"original content"})
        self.assertEqual(results[1], "OK (integrite confirmee)")

        tampered = passive_auth.verify_dg_hashes("sha256", expected, {1: b"tampered content"})
        self.assertEqual(tampered[1], "ECHEC - hash different !")

    def test_verify_dg_hashes_reports_unread_dg(self):
        expected = {14: hashlib.sha256(b"x").digest()}
        results = passive_auth.verify_dg_hashes("sha256", expected, {})
        self.assertEqual(results[14], "non lu, non verifie")


class CardAccessParserTest(unittest.TestCase):
    def test_finds_the_pace_info_in_real_sample(self):
        infos = find_pace_infos(SAMPLE_EF_CARDACCESS)
        self.assertEqual(len(infos), 1)
        info = select_preferred(infos)
        self.assertEqual(info["oid"], bytes.fromhex("04007F0007020204" + "0202"))
        self.assertEqual(info["version"], 2)
        self.assertEqual(info["parameter_id"], 13)


if __name__ == "__main__":
    unittest.main()
