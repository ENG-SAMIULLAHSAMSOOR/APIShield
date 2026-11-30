from argon2.exceptions import InvalidHashError
"""Authentication and optional legacy API-key access."""
import hashlib
import hmac
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import User

ph = PasswordHasher()
COMMON_PASSWORDS = {
    "password", "password1", "password123", "1234567890", "qwerty123",
    "letmein123", "welcome123", "admin1234", "iloveyou1", "changeme123",
}
_rate_lock = threading.Lock()
_rate_state = {}


def validate_password(password: str) -> str | None:
    if len(password) < 10:
        return "Password must be at least 10 characters"
    if password.lower() in COMMON_PASSWORDS:
        return "Password is too common"
    return None


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def get_jwt_secret() -> str:
    secret = os.getenv("APISHIELD_JWT_SECRET")

    if not secret:
        raise RuntimeError("APISHIELD_JWT_SECRET must be configured")

    if len(secret.encode("utf-8")) < 32:
        raise RuntimeError("JWT secret must be at least 32 bytes")

    normalized = secret.strip().lower()

    if (
        normalized.startswith(("replace_with", "change_me", "changeme"))
        or len(set(secret)) < 8
    ):
        raise RuntimeError("JWT secret must not be a placeholder")

    return secret


def create_access_token(user: User, expires_seconds: int = 900) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "type": "access",
        "iss": "apishield",
        "aud": "apishield-api",
        "iat": now,
        "exp": now + timedelta(seconds=expires_seconds),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(
            token,
            get_jwt_secret(),
            algorithms=["HS256"],
            issuer="apishield",
            audience="apishield-api",
            options={
                "require": [
                    "sub", "exp", "iat",
                    "type", "iss", "aud"
                ]
            },
        )
        if payload.get("type") != "access":
            raise jwt.InvalidTokenError

        subject = payload.get("sub")

        if (
            not isinstance(subject, str)
            or not subject.isascii()
            or not subject.isdecimal()
            or len(subject) > 19
            or not 0 < int(subject) <= 9223372036854775807
        ):
            raise jwt.InvalidTokenError("Invalid subject")

        return payload
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired access token") from exc


def refresh_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def check_rate_limit(request: Request, email: str | None = None) -> None:
    now = time.monotonic()
    keys = [f"ip:{_client_ip(request)}"]
    if email:
        keys.append(f"email:{email.lower().strip()}")
    with _rate_lock:
        for key in keys:
            state = _rate_state.get(key)
            if state and state["locked_until"] > now:
                raise HTTPException(429, "Too many attempts, try again later")


def record_failed_attempt(request: Request, email: str | None = None) -> None:
    now = time.monotonic()
    keys = [f"ip:{_client_ip(request)}"]
    if email:
        keys.append(f"email:{email.lower().strip()}")
    with _rate_lock:
        for key in keys:
            state = _rate_state.setdefault(key, {"failures": 0, "locked_until": 0.0})
            state["failures"] += 1
            if state["failures"] >= 5:
                state["locked_until"] = now + min(900, 60 * (2 ** (state["failures"] - 5)))


def record_successful_attempt(request: Request, email: str | None = None) -> None:
    keys = [f"ip:{_client_ip(request)}"]
    if email:
        keys.append(f"email:{email.lower().strip()}")
    with _rate_lock:
        for key in keys:
            _rate_state.pop(key, None)


def require_user(
    authorization: str = Header(default=None),
    x_api_key: str = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    expected_key = os.getenv("APISHIELD_API_KEY")
    if expected_key:
        if x_api_key:
            if hmac.compare_digest(x_api_key, expected_key):
                admin = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).order_by(User.id).first()
                if admin:
                    return admin
            raise HTTPException(401, "Missing or invalid API key")
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Missing or invalid API key")
    if authorization and authorization.lower().startswith("bearer "):
        payload = decode_access_token(authorization.split(" ", 1)[1].strip())
        user = db.get(User, int(payload["sub"]))
        if not user or not user.is_active:
            raise HTTPException(401, "Invalid or expired access token")
        return user
    raise HTTPException(401, "Authentication required")
