"""End-to-end scanner tests against the vulnerable and fixed lab APIs (ground truth)."""
import threading
import unittest
import tests.conftest  # noqa: F401
from lab.lab_api import make_server
from backend.scanner.engine import run_scan
from backend.scanner.config import ScanConfig
from backend.scanner.client import ScanClient, RequestBudgetExceeded
from backend.scanner.validators import TargetNotAllowed

EXPECTED_VULNERABLE = {"AUTH-MISSING", "BOLA", "BOPLA-EXPOSURE", "BFLA", "RATE-LIMIT",
                       "CORS-MISCONFIG", "ERROR-VERBOSE", "BANNER", "HEADERS-MISSING"}


def start(mode):
    srv = make_server(mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def cfg(url, creds=True, **kw):
    c = dict(base_url=url)
    if creds:
        c.update(username="labuser1", password="labuser1-test123", username2="labuser2", password2="labuser2-test123")
    c.update(kw)
    return ScanConfig(**c)


class TestAgainstLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vs, cls.vurl = start("vulnerable")
        cls.fs, cls.furl = start("fixed")

    @classmethod
    def tearDownClass(cls):
        cls.vs.shutdown()
        cls.fs.shutdown()

    def test_lab_health_and_docs_routes(self):
        client = ScanClient(self.vurl)
        health = client.request("GET", "/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"service": "apishield-lab", "status": "ok"})
        docs = client.request("GET", "/docs")
        self.assertEqual(docs.status_code, 404)

    def test_detects_every_known_weakness(self):                       # no false negatives
        r = run_scan(cfg(self.vurl))
        self.assertEqual({f.check_id for f in r.findings}, EXPECTED_VULNERABLE)

    def test_fixed_api_is_clean(self):                                  # no false positives
        r = run_scan(cfg(self.furl))
        self.assertEqual([f.check_id for f in r.findings], [])

    def test_findings_have_evidence_and_fixes(self):
        for f in run_scan(cfg(self.vurl)).findings:
            self.assertTrue(f.evidence and f.remediation and f.owasp_id)
            if f.confidence == "confirmed" and f.cvss_vector:
                self.assertIsNotNone(f.cvss_score)

    def test_rate_limit_is_possible_not_confirmed(self):
        f = [x for x in run_scan(cfg(self.vurl)).findings if x.check_id == "RATE-LIMIT"][0]
        self.assertEqual(f.confidence, "possible")
        self.assertIsNone(f.cvss_score)

    def test_secret_values_never_in_evidence(self):
        blob = " ".join(f.evidence for f in run_scan(cfg(self.vurl)).findings)
        for secret in ("5f4dcc3b5aa765d61d8327deb882cf99", "111-22-3333", "labuser1-test123", "labuser2-test123"):
            self.assertNotIn(secret, blob)

    def test_without_credentials_authenticated_checks_skipped(self):
        ids = {f.check_id for f in run_scan(cfg(self.vurl, creds=False)).findings}
        self.assertFalse(ids & {"BOLA", "BFLA", "BOPLA-EXPOSURE"})
        self.assertIn("AUTH-MISSING", ids)

    def test_one_account_skips_bola_only(self):
        ids = {f.check_id for f in run_scan(cfg(self.vurl, username2=None, password2=None)).findings}
        self.assertNotIn("BOLA", ids)
        self.assertIn("BFLA", ids)

    def test_wrong_password_degrades_gracefully(self):
        r = run_scan(cfg(self.vurl, password="nope"))
        self.assertTrue(any("FAILED" in l for l in r.logs))
        self.assertNotIn("BFLA", {f.check_id for f in r.findings})

    def test_request_budget_enforced(self):
        r = run_scan(cfg(self.vurl, max_requests=10))
        self.assertLessEqual(r.requests_made, 10)
        self.assertTrue(any("Request limit" in l for l in r.logs))

    def test_dead_target_does_not_crash(self):
        r = run_scan(cfg("http://127.0.0.1:1", creds=False, timeout=1))
        self.assertEqual(r.findings, [])

    def test_non_loopback_target_refused(self):
        with self.assertRaises(TargetNotAllowed):
            run_scan(ScanConfig(base_url="http://169.254.169.254"))

    def test_client_budget_and_no_redirect_following(self):
        c = ScanClient(self.vurl, max_requests=2)
        c.request("GET", "/"); c.request("GET", "/")
        with self.assertRaises(RequestBudgetExceeded):
            c.request("GET", "/")
        with self.assertRaises(TargetNotAllowed):
            ScanClient(self.vurl).request("GET", "//evil.example/")

    def test_deduplication(self):
        from backend.scanner.engine import dedupe
        from backend.scanner.findings import build_finding
        f = [build_finding("BANNER", "/", "GET", "a"), build_finding("BANNER", "/", "GET", "b")]
        self.assertEqual(len(dedupe(f)), 1)


if __name__ == "__main__":
    unittest.main()
