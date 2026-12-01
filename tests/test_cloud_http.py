from fastapi import FastAPI
from fastapi.testclient import TestClient
from backend.routes import scans
from unittest.mock import Mock


def test_cloud_http_protection(monkeypatch):
    monkeypatch.setenv("APISHIELD_CLOUD_MODE", "1")

    app = FastAPI()
    app.include_router(scans.router)

    app.dependency_overrides[scans.require_user] = lambda: object()
    app.dependency_overrides[scans.get_db] = lambda: None

    blocked = Mock(side_effect=AssertionError("Scanner must not run"))
    monkeypatch.setattr(scans, "validate_target_url", blocked)
    monkeypatch.setattr(scans, "execute_scan", blocked)

    with TestClient(app) as client:
        for target in [
            "http://127.0.0.1:8001",
            "https://example.invalid",
            "http://169.254.169.254"
        ]:
            response = client.post("/api/scans", json={
                "name": "Cloud protection test",
                "base_url": target,
                "authorized": True
            })

            assert response.status_code == 403, response.text
            print("BLOCKED:", target)

    blocked.assert_not_called()
    print("CLOUD HTTP SECURITY TEST PASSED")
