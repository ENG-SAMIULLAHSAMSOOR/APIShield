"""Integration tests for the FastAPI backend. Needs: pip install -r requirements.txt"""
import threading
import unittest

try:
    from fastapi.testclient import TestClient
    HAVE = True
except ImportError:
    HAVE = False

import tests.conftest  # noqa: F401  (sets DATABASE_URL)
from lab.lab_api import make_server


@unittest.skipUnless(HAVE, "fastapi/httpx not installed")
class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from backend.main import app
        cls.ctx = TestClient(app)
        cls.client = cls.ctx.__enter__()          # runs lifespan -> creates tables
        registered = cls.client.post("/api/auth/register", json={
            "email": "publication-test-1@example.com",
            "password": "TestPassword123!",
        })
        if registered.status_code not in (201, 409):
            raise AssertionError(registered.text)
        if registered.status_code == 409:
            registered = cls.client.post("/api/auth/login", json={
                "email": "publication-test-1@example.com",
                "password": "TestPassword123!",
            })
        cls.client.headers.update({"Authorization": f"Bearer {registered.json()['access_token']}"})
        cls.srv = make_server("vulnerable")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.ctx.__exit__(None, None, None)

    def body(self, **kw):
        return {"base_url": self.url, "authorized": True, "username": "labuser1", "password": "labuser1-test123",
                "username2": "labuser2", "password2": "labuser2-test123", **kw}

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").json()["status"], "ok")

    def test_dashboard_page_served_with_security_headers(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])

    def test_rejects_non_loopback_target(self):
        r = self.client.post("/api/scans", json=self.body(base_url="http://169.254.169.254"))
        self.assertEqual(r.status_code, 400)

    def test_requires_authorization_confirmation(self):
        self.assertEqual(self.client.post("/api/scans", json=self.body(authorized=False)).status_code, 422)

    def test_validation_errors(self):
        self.assertEqual(self.client.post("/api/scans", json={"base_url": "x"}).status_code, 422)

    def test_full_scan_flow(self):
        r = self.client.post("/api/scans", json=self.body(name="Integration"))
        self.assertEqual(r.status_code, 201)
        sid = r.json()["id"]
        self.assertTrue(r.json()["created_at"].endswith(("Z", "+00:00")))
        d = self.client.get(f"/api/scans/{sid}").json()       # background task already finished in TestClient
        self.assertEqual(d["status"], "completed")
        self.assertTrue(d["created_at"].endswith(("Z", "+00:00")))
        self.assertTrue(d["finished_at"].endswith(("Z", "+00:00")))
        self.assertEqual(len(d["findings"]), 9)
        from backend.risk.scoring import risk_level

        findings = d["findings"]

        bfla = [
            finding for finding in findings
            if finding["check_id"] == "BFLA"
        ]

        self.assertEqual(len(bfla), 1)
        self.assertEqual(bfla[0]["confidence"], "possible")
        self.assertEqual(bfla[0]["severity"], "medium")
        self.assertIsNone(bfla[0]["cvss_score"])

        expected_level = risk_level(
            [finding["severity"] for finding in findings]
        )

        self.assertEqual(d["risk_level"], expected_level)
        self.assertEqual(d["risk_level"], "medium")

        print("\nRISK CLASSIFICATION VERIFIED")

        for finding in findings:
            print(
                finding["check_id"],
                finding["severity"],
                finding["confidence"],
                finding["cvss_score"],
            )

        self.assertNotIn("labuser1-test123", str(d))                 # secrets never persisted
        pdf = self.client.get(f"/api/scans/{sid}/report.pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        self.assertIn("title,", self.client.get(f"/api/scans/{sid}/export.csv").text)
        self.assertEqual(self.client.get(f"/api/scans/{sid}/export.json").json()["scan"], "Integration")
        st = self.client.get("/api/stats").json()
        self.assertGreaterEqual(st["total_scans"], 1)
        activity = self.client.get("/api/activity").json()
        self.assertTrue(any(event["kind"] == "finding" for event in activity))
        self.assertTrue(all({"severity", "title", "target", "time"} <= event.keys() for event in activity))
        graph = self.client.get("/api/graph").json()
        self.assertTrue(graph["targets"])
        self.assertTrue(graph["categories"])
        self.assertTrue(graph["links"])
        self.assertEqual(self.client.get("/api/scans", params={"q": "integration"}).json()[0]["id"], sid)
        self.assertEqual(self.client.delete(f"/api/scans/{sid}").status_code, 204)
        self.assertEqual(self.client.get(f"/api/scans/{sid}").status_code, 404)

    def test_unknown_scan_and_format(self):
        self.assertEqual(self.client.get("/api/scans/999999").status_code, 404)
        self.assertEqual(self.client.get("/api/scans/1/export.xml").status_code, 404)

    def test_api_key_enforced_when_configured(self):
        import os
        os.environ["APISHIELD_API_KEY"] = "s3cret"
        authorization = self.client.headers.pop("Authorization", None)
        try:
            self.assertEqual(self.client.get("/api/stats").status_code, 401)
            self.assertEqual(self.client.get("/api/stats", headers={"X-API-Key": "wrong"}).status_code, 401)
            self.assertEqual(self.client.get("/api/stats", headers={"X-API-Key": "s3cret"}).status_code, 200)
        finally:
            if authorization:
                self.client.headers["Authorization"] = authorization
            os.environ.pop("APISHIELD_API_KEY")


if __name__ == "__main__":
    unittest.main()
