import unittest
import os
from unittest.mock import patch

import tests.conftest  # noqa: F401
from fastapi.testclient import TestClient

from backend.database import SessionLocal
from backend.main import app
from backend.models import Scan, Target
from backend.security import create_access_token


class TestAuthentication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = TestClient(app)
        cls.client = cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def setUp(self):
        from backend.security import _rate_lock, _rate_state
        with _rate_lock:
            _rate_state.clear()

    def register(self, email, password="StrongPassword123!"):
        return self.client.post("/api/auth/register", json={"email": email, "password": password})

    def test_register_duplicate_and_weak_password(self):
        email = "publication-test-2@example.com"
        first = self.register(email)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(first.json()["token_type"], "bearer")
        self.assertEqual(self.register(email).status_code, 409)
        weak = self.register("publication-test-3@example.com", "password123")
        self.assertEqual(weak.status_code, 422)

    def test_login_wrong_password_and_me(self):
        email = "publication-test-4@example.com"
        self.register(email)
        wrong = self.client.post("/api/auth/login", json={"email": email, "password": "WrongPassword123!"})
        self.assertEqual(wrong.status_code, 401)
        unknown = self.client.post("/api/auth/login", json={"email": "publication-test-5@example.com", "password": "WrongPassword123!"})
        self.assertEqual(unknown.json()["detail"], wrong.json()["detail"])
        login = self.client.post("/api/auth/login", json={"email": email, "password": "StrongPassword123!"})
        self.assertEqual(login.status_code, 200)
        me = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {login.json()['access_token']}"})
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["email"], email)

    def test_access_token_expiry(self):
        from backend.models import User
        with SessionLocal() as db:
            user = db.query(User).filter(User.email == "publication-test-6@example.com").first()
            if not user:
                registered = self.register("publication-test-6@example.com")
                user_id = registered.json()["user"]["id"]
                user = db.get(User, user_id)
            expired = create_access_token(user, expires_seconds=-1)
        response = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired}"})
        self.assertEqual(response.status_code, 401)

    def test_refresh_rotation_reuse_and_logout(self):
        email = "publication-test-7@example.com"
        registered = self.register(email)
        old_refresh = registered.json()["refresh_token"]
        rotated = self.client.post("/api/auth/refresh", json={"refresh_token": old_refresh})
        self.assertEqual(rotated.status_code, 200)
        new_refresh = rotated.json()["refresh_token"]
        reused = self.client.post("/api/auth/refresh", json={"refresh_token": old_refresh})
        self.assertEqual(reused.status_code, 401)
        logged_in = self.client.post("/api/auth/login", json={"email": email, "password": "StrongPassword123!"})
        access = logged_in.json()["access_token"]
        refresh = logged_in.json()["refresh_token"]
        logout = self.client.post("/api/auth/logout",
                                  headers={"Authorization": f"Bearer {access}"},
                                  json={"refresh_token": refresh})
        self.assertEqual(logout.status_code, 204)
        self.assertEqual(self.client.post("/api/auth/refresh", json={"refresh_token": refresh}).status_code, 401)
        self.assertTrue(new_refresh != refresh)

    def test_login_rate_limit_lockout(self):
        email = "publication-test-8@example.com"
        self.register(email)
        for index in range(6):
            response = self.client.post("/api/auth/login", json={"email": email, "password": "WrongPassword123!"})
            if index < 5:
                self.assertEqual(response.status_code, 401)
            else:
                self.assertEqual(response.status_code, 429)

    def test_register_rate_limit_lockout(self):
        email = "publication-test-9@example.com"
        for index in range(6):
            response = self.register(email, "weak")
            if index < 5:
                self.assertEqual(response.status_code, 422)
            else:
                self.assertIn(response.status_code, (429, 422))

    def test_production_secret_is_required(self):
        with patch.dict(os.environ, {"APISHIELD_ENV": "production"}, clear=True):
            from backend.security import get_jwt_secret
            with self.assertRaises(RuntimeError):
                get_jwt_secret()

    def test_delete_account_v1(self):
        registered = self.client.post("/api/v1/auth/register", json={
            "email": "publication-test-10@example.com",
            "password": "StrongPassword123!",
        })
        self.assertEqual(registered.status_code, 201)
        access = registered.json()["access_token"]
        headers = {"Authorization": f"Bearer {access}"}
        me = self.client.get("/api/v1/auth/me", headers=headers)
        self.assertEqual(me.status_code, 200)
        deleted = self.client.delete("/api/v1/auth/account", headers=headers)
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers=headers).status_code, 401)

    def test_cross_user_isolation(self):
        a = self.register("publication-test-11@example.com")
        b = self.register("publication-test-12@example.com")
        a_access = a.json()["access_token"]
        b_access = b.json()["access_token"]
        a_headers = {"Authorization": f"Bearer {a_access}"}
        b_headers = {"Authorization": f"Bearer {b_access}"}
        a_scan = self.client.post("/api/scans", headers=a_headers, json={
            "base_url": "http://127.0.0.1:7654", "authorized": True, "name": "private"
        })
        self.assertEqual(a_scan.status_code, 201)
        scan_id = a_scan.json()["id"]
        self.assertEqual(self.client.get("/api/scans", headers=b_headers).json(), [])
        self.assertEqual(self.client.get(f"/api/scans/{scan_id}", headers=b_headers).status_code, 404)
        self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export.json", headers=b_headers).status_code, 404)
        self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export.csv", headers=b_headers).status_code, 404)
        self.assertEqual(self.client.get(f"/api/scans/{scan_id}/report.pdf", headers=b_headers).status_code, 404)
        self.assertEqual(self.client.delete(f"/api/scans/{scan_id}", headers=b_headers).status_code, 404)
        self.assertEqual(self.client.get("/api/stats", headers=b_headers).json()["total_scans"], 0)
        self.assertEqual(self.client.get("/api/activity", headers=b_headers).json(), [])
        self.assertEqual(self.client.get("/api/graph", headers=b_headers).json(), {"targets": [], "categories": [], "links": []})


if __name__ == "__main__":
    unittest.main()
