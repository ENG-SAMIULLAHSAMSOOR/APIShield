from types import SimpleNamespace
from unittest.mock import Mock

from backend.scanner.auth_checks import (
    _sensitive_keys,
    check_unauthenticated,
    check_data_exposure,
)

from backend.scanner.outcomes import negative_verified


def response(code, payload):
    r = Mock()
    r.status_code = code
    r.json.return_value = payload
    return r


def client_with(*responses):
    c = Mock()
    c.request.side_effect = responses
    return c


def test_sensitive_nested_properties():
    data = {
        "user": {
            "name": "Test User",
            "pincode": "synthetic",
            "password_hash": "synthetic"
        }
    }

    result = _sensitive_keys(data)

    assert "pincode" in result
    assert "password_hash" in result


def test_normal_properties():
    assert not _sensitive_keys({
        "name": "Test",
        "city": "Test City",
        "id": 1
    })


def test_authentication_denied():
    cfg = SimpleNamespace(
        protected_paths=["/api/users/me"]
    )

    c = client_with(
        response(401, {"error": "Unauthorized"}),
        response(403, {"error": "Forbidden"})
    )

    assert check_unauthenticated(c, cfg) == []
    assert c.session.cookies.clear.call_count >= 2


def test_authentication_candidate():
    cfg = SimpleNamespace(
        protected_paths=["/api/users/me"]
    )

    c = client_with(
        response(200, {"id": 1}),
        response(401, {})
    )

    findings = check_unauthenticated(c, cfg)

    assert len(findings) == 1
    assert findings[0].check_id == "AUTH-MISSING"
    assert findings[0].confidence == "possible"


def test_empty_response_not_confirmed():
    cfg = SimpleNamespace(
        protected_paths=["/api/users/me"]
    )

    c = client_with(
        response(200, {}),
        response(200, [])
    )

    assert check_unauthenticated(c, cfg) == []


def test_sensitive_property_candidate():
    cfg = SimpleNamespace(
        user_path_template="/api/users/{id}",
        user1_id=1
    )

    c = client_with(
        response(200, {"pincode": "synthetic"})
    )

    findings = check_data_exposure(c, cfg, "test-token")

    assert len(findings) == 1
    assert findings[0].confidence == "possible"
    assert "synthetic" not in findings[0].evidence


def test_empty_records_not_negative():
    assert negative_verified(
        "auth-missing", [], None
    ) is False


def test_error_not_negative():
    records = [
        {"outcome": "ERROR", "status_code": None}
    ]

    assert negative_verified(
        "auth-missing", records, None
    ) is False


def test_verified_authentication_negative():
    cfg = SimpleNamespace(
        protected_paths=["/api/users/me"]
    )

    records = [
        {"outcome": "RESPONSE", "status_code": 401},
        {"outcome": "RESPONSE", "status_code": 403}
    ]

    assert negative_verified(
        "auth-missing", records, cfg
    ) is True
