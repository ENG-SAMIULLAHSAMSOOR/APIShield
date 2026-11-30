import pytest
from fastapi import HTTPException
from backend.routes.scans import validate_advanced_options

LOCAL = "http://127.0.0.1:8001"

@pytest.mark.parametrize("key", [
    "unknown_option",
    "base_url",
    "username",
    "password",
    "use_zap",
])
def test_reject_unsupported_options(key):
    with pytest.raises(HTTPException) as exc:
        validate_advanced_options({key: "invalid"}, LOCAL)
    assert exc.value.status_code == 422

def test_accept_supported_options():
    validate_advanced_options({
        "max_requests": 150,
        "timeout": 5,
        "verify_ownership": True,
        "forbidden_properties": ["password_hash", "ssn"],
    }, LOCAL)
