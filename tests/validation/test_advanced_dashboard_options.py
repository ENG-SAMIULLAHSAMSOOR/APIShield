import pytest

from fastapi import HTTPException
from backend.routes.scans import validate_advanced_options


LOCAL = "http://127.0.0.1:8001"


@pytest.mark.parametrize(
    "options",
    [
        {"verify_ownership": "true"},
        {"identity_path": "https://example.com"},
        {"identity_path": "//example.com"},
        {"identity_path": "/api/users?secret=value"},
        {"admin_path": 123},
        {"admin_path": "/api/{id}"},
        {"forbidden_properties": "password"},
        {"forbidden_properties": [123]},
        {"forbidden_properties": [""]},
        {"forbidden_properties": ["x"] * 51},
        {"admin_username": "test-admin"},
        {"admin_password": "synthetic-password"},
        {"max_requests": 100000},
        {"max_requests": -1},
        {"max_requests": True},
        {"timeout": 1000},
        {"timeout": 0},
        {"rate_limit_probe": 10000},
    ]
)
def test_invalid_advanced_options(options):
    with pytest.raises(HTTPException) as exc:
        validate_advanced_options(options, LOCAL)

    assert exc.value.status_code == 422


def test_valid_advanced_options():
    validate_advanced_options(
        {
            "verify_ownership": True,
            "identity_path": "/api/users/me",
            "admin_path": "/api/admin/users",
            "forbidden_properties": ["password_hash", "ssn"],
            "admin_username": "synthetic-admin",
            "admin_password": "synthetic-password",
            "max_requests": 150,
            "timeout": 5,
        },
        LOCAL
    )


def test_remote_administrator_control_rejected():
    with pytest.raises(HTTPException) as exc:
        validate_advanced_options(
            {
                "admin_username": "synthetic-admin",
                "admin_password": "synthetic-password",
            },
            "https://example.com"
        )

    assert exc.value.status_code == 422


def test_default_options():
    validate_advanced_options({}, LOCAL)
