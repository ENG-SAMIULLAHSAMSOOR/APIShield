import pytest
from types import SimpleNamespace
from backend.scanner.config import ScanConfig
from backend.scanner.auth_checks import (
    check_unauthenticated,
    check_data_exposure,
)

PROFILE = {
    "id": 1,
    "username": "synthetic-user",
    "role": "user",
}

class Response:
    def __init__(self, status, payload):
        self.status_code = status
        self.payload = payload

    def json(self):
        return self.payload


class SyntheticClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.request_records = []
        self.session = SimpleNamespace(
            cookies=SimpleNamespace(clear=lambda: None)
        )

    def request(self, method, path, **kwargs):
        response = next(self.responses)
        self.request_records.append({
            "method": method,
            "path": path,
            "status_code": response.status_code,
            "outcome": "RESPONSE",
        })
        return response

    def log(self, message):
        pass


def config():
    return ScanConfig(
        base_url="http://127.0.0.1:8001"
    )


def test_confirmed_authentication_failure():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(200, PROFILE),
        Response(401, {}),
    ])

    findings = check_unauthenticated(
        client, config(), "synthetic-token"
    )

    assert len(findings) == 1
    assert findings[0].check_id == "AUTH-MISSING"
    assert findings[0].confidence == "confirmed"


def test_guest_profile_not_confirmed():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(200, {"role": "guest"}),
        Response(401, {}),
    ])

    findings = check_unauthenticated(
        client, config(), "synthetic-token"
    )

    assert len(findings) == 1
    assert findings[0].confidence == "possible"


def test_authentication_denial():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(401, {}),
        Response(401, {}),
    ])

    assert check_unauthenticated(
        client, config(), "synthetic-token"
    ) == []


def test_missing_authenticated_control():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(401, {}),
    ])

    findings = check_unauthenticated(
        client, config()
    )

    assert len(findings) == 1
    assert findings[0].confidence == "possible"


def test_invalid_token_matching_profile():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(401, {}),
        Response(200, PROFILE),
    ])

    findings = check_unauthenticated(
        client, config(), "synthetic-token"
    )

    assert len(findings) == 1
    assert findings[0].confidence == "confirmed"


@pytest.mark.parametrize("payload", [
    {"password_hash": "synthetic-secret-value"},
    {"profile": {
        "password_hash": "synthetic-secret-value"
    }},
    {"users": [
        {"password_hash": "synthetic-secret-value"}
    ]},
])
def test_forbidden_property_detection(payload):
    cfg = config()
    cfg.forbidden_properties = ["password_hash"]

    client = SyntheticClient([
        Response(200, payload)
    ])

    findings = check_data_exposure(
        client, cfg, "synthetic-token"
    )

    assert len(findings) == 1
    assert findings[0].check_id == "BOPLA-EXPOSURE"
    assert findings[0].confidence == "possible"
    assert "password_hash" in findings[0].evidence
    assert "synthetic-secret-value" not in findings[0].evidence


def test_allowed_properties():
    cfg = config()
    cfg.forbidden_properties = ["password_hash", "ssn"]

    client = SyntheticClient([
        Response(200, PROFILE)
    ])

    assert check_data_exposure(
        client, cfg, "synthetic-token"
    ) == []

    assert (
        client.request_records[-1]
        ["configured_properties_detected"]
        is False
    )


def test_both_authentication_probes_executed():
    client = SyntheticClient([
        Response(200, PROFILE),
        Response(200, {"role": "guest"}),
        Response(200, PROFILE),
    ])

    findings = check_unauthenticated(
        client, config(), "synthetic-token"
    )

    assert len(client.request_records) == 3
    assert any(
        f.confidence == "confirmed"
        for f in findings
    )


def test_dedupe_preserves_confirmed_evidence():
    from backend.scanner.engine import dedupe
    from backend.scanner.findings import build_finding

    possible = build_finding(
        "AUTH-MISSING",
        "/api/users/me",
        "GET",
        "Synthetic candidate",
        "possible"
    )

    confirmed = build_finding(
        "AUTH-MISSING",
        "/api/users/me",
        "GET",
        "Synthetic confirmed evidence",
        "confirmed"
    )

    result = dedupe([possible, confirmed])

    assert len(result) == 1
    assert result[0].confidence == "confirmed"
