import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bounty_submitgate.core import (check_address, check_attachments,
                                    expected_value, lookup_mx, parse_doh_mx,
                                    run_gate)


def fake_opener(payload):
    def _open(req, timeout=None):
        return io.BytesIO(json.dumps(payload).encode())
    return _open


class TestMx(unittest.TestCase):
    def test_parse_doh(self):
        payload = {"Status": 0, "Answer": [
            {"type": 15, "data": "10 mail.example.com."},
            {"type": 1, "data": "93.184.216.34"}]}
        self.assertEqual(parse_doh_mx(payload), ["mail.example.com"])

    def test_nxdomain_blocks(self):
        c = lookup_mx("nope.example", opener=fake_opener({"Status": 3}))
        self.assertEqual(c.status, "BLOCK")
        self.assertIn("NXDOMAIN", c.detail)

    def test_no_mx_blocks(self):
        c = lookup_mx("example.com", opener=fake_opener({"Status": 0}))
        self.assertEqual(c.status, "BLOCK")

    def test_network_failure_skips_not_passes(self):
        def boom(req, timeout=None):
            raise OSError("offline")
        c = lookup_mx("example.com", opener=boom)
        self.assertEqual(c.status, "SKIP")


class TestAttachments(unittest.TestCase):
    def test_mjs_blocked(self):
        c = check_attachments(["report.md", "poc.mjs"])
        self.assertEqual(c.status, "BLOCK")
        self.assertEqual(c.data["blocked"], ["poc.mjs"])

    def test_double_extension(self):
        c = check_attachments(["report.pdf.exe"])
        self.assertEqual(c.status, "BLOCK")
        self.assertTrue(c.data["warnings"])

    def test_clean_passes(self):
        self.assertEqual(check_attachments(["report.md", "shot.png"]).status, "PASS")

    def test_archive_warns(self):
        self.assertEqual(check_attachments(["poc.zip"]).status, "WARN")


class TestEv(unittest.TestCase):
    def test_hunt(self):
        r = expected_value(1000, 0.5, 4)
        self.assertEqual(r["expected_value"], 500.0)
        self.assertEqual(r["per_hour"], 125.0)
        self.assertEqual(r["verdict"], "HUNT")

    def test_skip_with_dup_and_fee(self):
        r = expected_value(200, 0.2, 10, duplicate_risk=0.5, fee=30)
        self.assertEqual(r["expected_value"], -10.0)
        self.assertEqual(r["verdict"], "SKIP")

    def test_validation(self):
        with self.assertRaises(ValueError):
            expected_value(100, 1.5, 1)
        with self.assertRaises(ValueError):
            expected_value(100, 0.5, 0)


class TestAddress(unittest.TestCase):
    def test_guessed_blocks(self):
        c = check_address("security@someprogram.io", source="guessed")
        self.assertEqual(c.status, "BLOCK")

    def test_official_passes(self):
        c = check_address("security@example.com", source="official",
                          official_domain="example.com")
        self.assertEqual(c.status, "PASS")

    def test_domain_mismatch_warns(self):
        c = check_address("security@evil-example.com", source="official",
                          official_domain="example.com")
        self.assertEqual(c.status, "WARN")

    def test_free_mail_warns(self):
        c = check_address("bounty@gmail.com", source="official")
        self.assertEqual(c.status, "WARN")


class TestGate(unittest.TestCase):
    def test_offline_gate_caution(self):
        r = run_gate("security@example.com", source="official",
                     attachments=["report.md"], offline=True)
        self.assertTrue(r["verdict"].startswith("CAUTION"))

    def test_guessed_gate_blocked(self):
        r = run_gate("security@example.com", source="guessed",
                     attachments=["poc.js"], offline=True)
        self.assertTrue(r["verdict"].startswith("BLOCKED"))


if __name__ == "__main__":
    unittest.main()
