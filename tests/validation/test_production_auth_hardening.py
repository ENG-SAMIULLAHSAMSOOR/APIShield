import secrets
from types import SimpleNamespace

import jwt
import pytest
from fastapi import HTTPException

from backend.security import (
    create_access_token,
    decode_access_token,
    get_jwt_secret,
)

@pytest.fixture(autouse=True)
def isolated_secret(monkeypatch):
    monkeypatch.setenv(
        "APISHIELD_JWT_SECRET",
        secrets.token_hex(32)
    )

def make_user():
    return SimpleNamespace(
        id=1,
        email="local-test@example.com",
        role="user",
    )

def test_production_token_roundtrip():
    token = create_access_token(make_user())
    payload = decode_access_token(token)

    assert payload["sub"] == "1"
    assert payload["iss"] == "apishield"
    assert payload["aud"] == "apishield-api"
    assert payload["type"] == "access"
    assert "iat" in payload

def test_production_expired_token():
    token = create_access_token(
        make_user(), expires_seconds=-60
    )

    with pytest.raises(HTTPException) as error:
        decode_access_token(token)

    assert error.value.status_code == 401

@pytest.mark.parametrize(
    "claim",
    ["sub", "exp", "iat", "type", "iss", "aud"]
)
def test_production_required_claims(claim):
    token = create_access_token(make_user())
    payload = decode_access_token(token)
    payload.pop(claim)

    fixture = jwt.encode(
        payload,
        get_jwt_secret(),
        algorithm="HS256"
    )

    with pytest.raises(HTTPException) as error:
        decode_access_token(fixture)

    assert error.value.status_code == 401

@pytest.mark.parametrize(
    "claim,value",
    [
        ("iss", "incorrect-issuer"),
        ("aud", "incorrect-audience"),
        ("type", "refresh"),
        ("sub", "invalid"),
        ("sub", "-1"),
        ("sub", "0"),
        ("sub", ""),
        ("sub", "99999999999999999999"),
    ]
)
def test_production_invalid_claims(claim, value):
    token = create_access_token(make_user())
    payload = decode_access_token(token)
    payload[claim] = value

    fixture = jwt.encode(
        payload,
        get_jwt_secret(),
        algorithm="HS256"
    )

    with pytest.raises(HTTPException) as error:
        decode_access_token(fixture)

    assert error.value.status_code == 401
