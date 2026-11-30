import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pytest

KEY = secrets.token_hex(32)
WRONG_KEY = secrets.token_hex(32)

def claims():
    now = datetime.now(timezone.utc)
    return {
        "sub": "local-test-user",
        "iss": "apishield-test",
        "aud": "apishield-local",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }

def verify(token):
    return jwt.decode(
        token,
        KEY,
        algorithms=["HS256"],
        issuer="apishield-test",
        audience="apishield-local",
        options={
            "require": ["sub", "iss", "aud", "iat", "exp"]
        },
    )

def test_valid_token():
    token = jwt.encode(claims(), KEY, algorithm="HS256")
    assert verify(token)["sub"] == "local-test-user"

def test_expired_token():
    payload = claims()
    payload["exp"] = datetime.now(timezone.utc) - timedelta(minutes=5)
    token = jwt.encode(payload, KEY, algorithm="HS256")

    with pytest.raises(jwt.ExpiredSignatureError):
        verify(token)

def test_wrong_signing_key():
    token = jwt.encode(claims(), WRONG_KEY, algorithm="HS256")

    with pytest.raises(jwt.InvalidSignatureError):
        verify(token)

def test_invalid_audience():
    payload = claims()
    payload["aud"] = "incorrect-audience"
    token = jwt.encode(payload, KEY, algorithm="HS256")

    with pytest.raises(jwt.InvalidAudienceError):
        verify(token)

def test_invalid_issuer():
    payload = claims()
    payload["iss"] = "incorrect-issuer"
    token = jwt.encode(payload, KEY, algorithm="HS256")

    with pytest.raises(jwt.InvalidIssuerError):
        verify(token)

@pytest.mark.parametrize(
    "claim", ["sub", "iss", "aud", "iat", "exp"]
)
def test_missing_required_claim(claim):
    payload = claims()
    payload.pop(claim)
    token = jwt.encode(payload, KEY, algorithm="HS256")

    with pytest.raises(jwt.MissingRequiredClaimError):
        verify(token)

@pytest.mark.parametrize(
    "token", ["", "invalid", "invalid.jwt.token"]
)
def test_malformed_token(token):
    with pytest.raises(jwt.InvalidTokenError):
        verify(token)

def test_disallowed_algorithm():
    token = jwt.encode(claims(), KEY, algorithm="HS384")

    with pytest.raises(jwt.InvalidAlgorithmError):
        verify(token)

def test_future_not_before():
    payload = claims()
    payload["nbf"] = datetime.now(timezone.utc) + timedelta(hours=1)
    token = jwt.encode(payload, KEY, algorithm="HS256")

    with pytest.raises(jwt.ImmatureSignatureError):
        verify(token)
