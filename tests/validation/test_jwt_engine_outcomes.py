import pytest
from unittest.mock import patch, Mock

from backend.scanner.config import ScanConfig
from backend.scanner.engine import run_scan


@pytest.mark.parametrize(
    "assessment_status, expected_status, expected_finding",
    [
        ("DETECTED", "DETECTED", True),
        ("CONTROLS_PASSED", "NOT_DETECTED", False),
        ("INCONCLUSIVE", "INCONCLUSIVE", False),
        ("ERROR", "ERROR", False),
    ],
)
def test_jwt_engine_outcomes(
    assessment_status,
    expected_status,
    expected_finding,
):
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8003",
        username="synthetic-user",
        password="synthetic-password",
        protected_paths=["/api/users/me"],
        use_zap=False,
    )

    client = Mock()
    client.base_url = cfg.base_url
    client.request_records = []
    client.count = 0

    assessment = {
        "check": "JWT-AUTH-CONTROLS",
        "status": assessment_status,
    }

    with (
        patch(
            "backend.scanner.engine.ScanClient",
            return_value=client,
        ),
        patch(
            "backend.scanner.engine.auth_checks.login",
            return_value="synthetic.test.token",
        ),
        patch(
            "backend.scanner.jwt_checks.assess_jwt_controls",
            return_value=assessment,
        ),
        patch(
            "backend.scanner.engine.http_checks.check_headers_and_banner",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.http_checks.check_cors",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.http_checks.check_verbose_errors",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.auth_checks.check_unauthenticated",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.auth_checks.check_data_exposure",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.auth_checks.check_bfla",
            return_value=[],
        ),
        patch(
            "backend.scanner.engine.auth_checks.check_rate_limit",
            return_value=[],
        ),
    ):
        result = run_scan(cfg)

    records = [
        record for record in result.check_records
        if record["check"] == "jwt-auth-controls"
    ]

    assert len(records) == 1
    assert records[0]["status"] == expected_status

    findings = [
        finding for finding in result.findings
        if finding.check_id == "JWT-SIGNATURE"
    ]

    assert bool(findings) == expected_finding

    if expected_finding:
        assert len(findings) == 1
        assert findings[0].owasp_id == "API2"
        assert findings[0].confidence == "confirmed"
        assert findings[0].severity.lower() == "medium"
        assert records[0]["finding_ids"] == ["JWT-SIGNATURE"]
    else:
        assert records[0]["finding_ids"] == []
