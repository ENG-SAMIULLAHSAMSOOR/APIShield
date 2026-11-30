import unittest
import tests.conftest  # noqa: F401
from backend.risk.scoring import cvss_base, severity_from_score, cap_severity, risk_level, risk_score
from backend.scanner.findings import build_finding


class TestCVSS(unittest.TestCase):
    def test_reference_vectors(self):
        self.assertEqual(cvss_base("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss_base("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 6.5)
        self.assertEqual(cvss_base("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cvss_base("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"), 7.8)
        self.assertEqual(cvss_base("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_severity_bands(self):
        for score, sev in [(0, "info"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
                           (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10, "critical")]:
            self.assertEqual(severity_from_score(score), sev, score)

    def test_bad_vector(self):
        with self.assertRaises(ValueError):
            cvss_base("AV:N/AC:L")

    def test_helpers(self):
        self.assertEqual(cap_severity("high", "medium"), "medium")
        self.assertEqual(cap_severity("low", "medium"), "low")
        self.assertEqual(risk_level([]), "none")
        self.assertEqual(risk_level(["low", "high", "medium"]), "high")
        self.assertEqual(risk_score([]), 100)
        self.assertEqual(risk_score(["critical"] * 20), 0)


class TestConfidenceRules(unittest.TestCase):
    def test_confirmed_is_scored(self):
        f = build_finding("BOLA", "/x", "GET", "e", "confirmed")
        self.assertEqual((f.confidence, f.cvss_score, f.severity), ("confirmed", 6.5, "medium"))

    def test_possible_is_not_scored_and_capped(self):
        f = build_finding("AUTH-MISSING", "/x", "GET", "e", "possible")
        self.assertIsNone(f.cvss_score)
        self.assertIsNone(f.cvss_vector)
        self.assertEqual(f.severity, "medium")   # catalog says high, capped for unconfirmed

    def test_every_catalog_entry_builds(self):
        from backend.risk.catalog import CATALOG
        for cid in CATALOG:
            f = build_finding(cid, "/p", "GET", "ev")
            self.assertTrue(f.remediation and f.owasp_id.startswith("API"))


if __name__ == "__main__":
    unittest.main()
