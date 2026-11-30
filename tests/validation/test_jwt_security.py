import pytest
import secrets
import jwt

from types import SimpleNamespace
from fastapi import HTTPException
from backend.security import (
    create_access_token,
    decode_access_token,
)


def test_valid_jwt():
    user = SimpleNamespace(id=1, email="jwt-test@example.com", role="user")
    token = create_access_token(user)
    payload = decode_access_token(token)
    assert payload["sub"] == "1"


def test_tampered_jwt_signature():
    user = SimpleNamespace(id=1, email="jwt-test@example.com", role="user")
    token = create_access_token(user)

    header, payload, signature = token.split(".")
    replacement = "A" if signature[0] != "A" else "B"
    tampered = f"{header}.{payload}.{replacement}{signature[1:]}"

    with pytest.raises(HTTPException) as exc:
        decode_access_token(tampered)

    assert exc.value.status_code == 401


def test_wrong_signing_key():
    user = SimpleNamespace(id=1, email="jwt-test@example.com", role="user")
    token = create_access_token(user)
    payload = decode_access_token(token)

    forged = jwt.encode(
        payload,
        secrets.token_hex(32),
        algorithm="HS256",
    )

    with pytest.raises(HTTPException) as exc:
        decode_access_token(forged)

    assert exc.value.status_code == 401


def test_malformed_jwt():
    with pytest.raises(HTTPException) as exc:
        decode_access_token("invalid.token.value")

    assert exc.value.status_code == 401

@pytest.fixture(autouse=True)
def configure_test_jwt_secret(monkeypatch):
    monkeypatch.setenv(
        "APISHIELD_JWT_SECRET",
        secrets.token_hex(32)
    )
