import os
from unittest.mock import Mock, patch

from backend.scanner.zap_integration import run_zap


def test_zap_not_configured():
    logs = []
    with patch.dict(os.environ, {"ZAP_API_URL": ""}):
        findings = run_zap("http://127.0.0.1:8001", logs.append)
    assert findings == []
    assert any("skipped" in message for message in logs)


def test_zap_connection_failure():
    logs = []
    with patch.dict(os.environ, {"ZAP_API_URL": "http://127.0.0.1:8090", "ZAP_API_KEY": "test-key"}):
        with patch("backend.scanner.zap_integration.requests.get", side_effect=ConnectionError("ZAP unavailable")):
            findings = run_zap("http://127.0.0.1:8001", logs.append)
    assert findings == []
    assert any("ZAP skipped" in message for message in logs)


def test_zap_successful_scan():
    logs = []

    def fake_get(url, params=None, timeout=None):
        if "/spider/action/scan/" in url:
            data = {"scan": "1"}
        elif "/spider/view/status/" in url:
            data = {"status": "100"}
        elif "/core/view/alerts/" in url:
            data = {"alerts": [
                {
                    "pluginId": "10020",
                    "alert": "Missing Security Header",
                    "risk": "Medium",
                    "url": "http://127.0.0.1:8001/test",
                    "method": "GET",
                    "description": "Header is missing",
                    "evidence": "Header not found",
                    "solution": "Add the required security header"
                }
            ]}
        else:
            raise AssertionError(f"Unexpected ZAP endpoint: {url}")

        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = data
        return response

    with patch.dict(os.environ, {"ZAP_API_URL": "http://127.0.0.1:8090", "ZAP_API_KEY": "test-key"}):
        with patch("backend.scanner.zap_integration.requests.get", side_effect=fake_get):
            with patch("backend.scanner.zap_integration.time.sleep"):
                findings = run_zap("http://127.0.0.1:8001", logs.append, max_wait=5)

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].confidence == "possible"
    assert findings[0].check_id == "ZAP-10020"
    assert any("1 alerts" in message for message in logs)


def test_zap_invalid_response():
    logs = []
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {}

    with patch.dict(os.environ, {"ZAP_API_URL": "http://127.0.0.1:8090"}):
        with patch("backend.scanner.zap_integration.requests.get", return_value=response):
            findings = run_zap("http://127.0.0.1:8001", logs.append)

    assert findings == []
    assert any("ZAP skipped" in message for message in logs)
