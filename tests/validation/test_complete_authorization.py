import threading
import pytest

from unittest.mock import Mock

from lab.lab_api import make_server, USERS
from backend.scanner.config import ScanConfig
from backend.scanner.engine import run_scan
from backend.scanner.auth_checks import check_data_exposure
from backend.scanner.outcomes import negative_verified


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("vulnerable", "DETECTED"),
        ("fixed", "NOT_DETECTED"),
    ]
)
def test_live_bfla_role_integration(mode, expected):

    server = make_server(mode)

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True
    )

    thread.start()

    try:
        ordinary = USERS[1]
        second = USERS[2]
        admin = next(
            user for user in USERS.values()
            if user["role"] == "admin"
        )

        cfg = ScanConfig(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            username=ordinary["username"],
            password=ordinary["password"],
            username2=second["username"],
            password2=second["password"],
            admin_username=admin["username"],
            admin_password=admin["password"],
            verify_ownership=True,
            forbidden_properties=["password_hash", "ssn"],
            max_requests=150,
        )

        result = run_scan(cfg)

        assessment = next(
            item for item in result.check_records
            if item["check"] == "bfla"
        )

        assert assessment["status"] == expected

        findings = [
            finding for finding in result.findings
            if finding.check_id == "BFLA"
        ]

        if mode == "vulnerable":
            assert len(findings) == 1
            assert findings[0].confidence == "confirmed"
            assert findings[0].cvss_score == 6.5
            assert findings[0].severity == "medium"

        else:
            assert not findings

        print(
            mode.upper(),
            "BFLA:",
            assessment["status"],
            "Requests:",
            result.requests_made
        )

    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(
    "payload",
    [
        {"profile": {"internal_notes": "synthetic"}},
        {"records": [{"internal_notes": "synthetic"}]},
        [{"details": {"internal_notes": "synthetic"}}],
    ]
)
def test_nested_forbidden_properties(payload):

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001",
        forbidden_properties=["internal_notes"]
    )

    client = Mock()
    client.request_records = [{}]

    response = Mock()
    response.status_code = 200
    response.json.return_value = payload

    client.request.return_value = response

    findings = check_data_exposure(
        client, cfg, "test-token"
    )

    assert len(findings) == 1
    assert findings[0].check_id == "BOPLA-EXPOSURE"
    assert "internal_notes" in findings[0].evidence
    assert "synthetic" not in findings[0].evidence

    assert client.request_records[-1][
        "configured_properties_detected"
    ] is True


@pytest.mark.parametrize(
    "flag,expected",
    [
        (True, False),
        (False, True),
        (None, False),
    ]
)
def test_property_negative_policy(flag, expected):

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002",
        forbidden_properties=["internal_notes"]
    )

    records = [{
        "outcome": "RESPONSE",
        "status_code": 200,
        "json_structure_valid": True,
        "json_nonempty": True,
        "sensitive_properties_detected": False,
        "configured_properties_detected": flag
    }]

    assert negative_verified(
        "data-exposure",
        records,
        cfg
    ) == expected
