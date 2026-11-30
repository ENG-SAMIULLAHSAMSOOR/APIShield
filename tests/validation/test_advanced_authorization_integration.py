import pytest
from unittest.mock import Mock

from backend.scanner.auth_checks import (
    check_bola,
    check_bfla,
    check_data_exposure,
)
from backend.scanner.config import ScanConfig


def response(code, payload):
    r = Mock()
    r.status_code = code
    r.json.return_value = payload
    return r


def client_with(*responses):
    client = Mock()
    client.request.side_effect = responses
    return client


@pytest.mark.parametrize("code,payload", [
    (403, {"error": "forbidden"}),
    (404, {"error": "not found"}),
    (200, {}),
    (200, []),
    (200, {"error": "forbidden"}),
    (200, {"success": False}),
    (200, "not JSON object"),
])
def test_bfla_invalid_evidence(code, payload):
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001"
    )

    client = client_with(response(code, payload))

    assert check_bfla(client, cfg, "test-token") == []


def test_bfla_candidate():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001"
    )

    client = client_with(
        response(200, {"users": [{"id": 1}]})
    )

    findings = check_bfla(client, cfg, "test-token")

    assert len(findings) == 1
    assert findings[0].confidence == "possible"


def test_configured_property_policy():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001",
        forbidden_properties=["internal_notes"],
    )

    client = client_with(
        response(200, {
            "id": 1,
            "internal_notes": "synthetic-value",
        })
    )

    findings = check_data_exposure(
        client, cfg, "test-token"
    )

    assert len(findings) == 1
    assert findings[0].check_id == "BOPLA-EXPOSURE"
    assert "internal_notes" in findings[0].evidence
    assert "synthetic-value" not in findings[0].evidence


def test_configured_property_absent():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002",
        forbidden_properties=["internal_notes"],
    )

    client = client_with(
        response(200, {"id": 1, "name": "Synthetic"})
    )

    assert check_data_exposure(
        client, cfg, "test-token"
    ) == []


def test_bola_wrong_ownership_stops_check():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001",
        verify_ownership=True,
    )

    client = client_with(
        response(200, {"id": 1, "owner_id": 99}),
        response(200, {"id": 2, "owner_id": 2}),
        response(200, {"id": 1, "role": "user"}),
        response(200, {"id": 2, "role": "user"}),
    )

    assert check_bola(
        client, cfg, "token-one", "token-two"
    ) == []

    assert client.request.call_count == 4
