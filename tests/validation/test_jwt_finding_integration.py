from backend.scanner.jwt_classification import (
    classify_signature_response,
)
from backend.scanner.findings import build_finding
from backend.scanner.engine import dedupe

PROFILE = {
    "id": 1,
    "name": "Synthetic Test User",
    "environment": "local-testing",
}


def test_positive_finding():
    status = classify_signature_response(
        200, 401, 401, 200,
        PROFILE, PROFILE.copy()
    )

    assert status == "DETECTED"

    finding = build_finding(
        "JWT-SIGNATURE",
        "/api/users/me",
        "GET",
        "Simulated local JWT validation evidence.",
        confidence="confirmed",
    )

    assert finding.check_id == "JWT-SIGNATURE"
    assert finding.owasp_id == "API2"
    assert finding.confidence == "confirmed"
    assert finding.severity.lower() == "medium"
    assert finding.remediation


def test_finding_serialization():
    finding = build_finding(
        "JWT-SIGNATURE",
        "/api/users/me",
        "GET",
        "Synthetic test evidence.",
    )

    data = finding.dict()

    assert data["check_id"] == "JWT-SIGNATURE"
    assert data["owasp_id"] == "API2"
    assert data["method"] == "GET"
    assert data["endpoint"] == "/api/users/me"


def test_duplicate_finding_prevention():
    finding = build_finding(
        "JWT-SIGNATURE",
        "/api/users/me",
        "GET",
        "Synthetic test evidence.",
    )

    assert len(dedupe([finding, finding])) == 1


def test_secure_response():
    assert classify_signature_response(
        200, 401, 401, 401
    ) == "NOT_DETECTED"


def test_ambiguous_response():
    assert classify_signature_response(
        200, 401, 401, 200,
        PROFILE, {"status": "success"}
    ) == "INCONCLUSIVE"
