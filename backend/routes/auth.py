import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import RefreshToken, User
from backend.security import (
    create_access_token,
    hash_password,
    refresh_token_hash,
    require_user,
    verify_password,
    validate_password,
    check_rate_limit,
    record_failed_attempt,
    record_successful_attempt,
)

router = APIRouter(tags=["authentication"])


class AuthRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=200)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=500)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=500)


def _issue_refresh(db: Session, user: User) -> str:
    token = secrets.token_urlsafe(48)
    db.add(RefreshToken(
        user_id=user.id,
        token_hash=refresh_token_hash(token),
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    ))
    return token


@router.post("/register", status_code=201)
def register(body: AuthRequest, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    check_rate_limit(request, email)
    weak = validate_password(body.password)
    if weak:
        record_failed_attempt(request, email)
        raise HTTPException(422, weak)
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        record_failed_attempt(request, email)
        raise HTTPException(409, "Email already registered")
    user = User(email=email, password_hash=hash_password(body.password), role="user", is_active=True)
    db.add(user)
    db.flush()
    refresh = _issue_refresh(db, user)
    db.commit()
    record_successful_attempt(request, email)
    return {
        "access_token": create_access_token(user),
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": 900,
        "user": {"id": user.id, "email": user.email, "role": user.role},
    }


@router.post("/login")
def login(body: AuthRequest, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    check_rate_limit(request, email)
    user = db.query(User).filter(User.email == email, User.is_active.is_(True)).first()
    if not user or not verify_password(user.password_hash, body.password):
        record_failed_attempt(request, email)
        raise HTTPException(401, "Invalid email or password")
    refresh = _issue_refresh(db, user)
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    record_successful_attempt(request, email)
    return {
        "access_token": create_access_token(user),
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": 900,
    }


@router.post("/refresh")
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    token_hash = refresh_token_hash(body.refresh_token)
    record = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if not record:
        raise HTTPException(401, "Invalid refresh token")
    if record.revoked_at is not None:
        db.query(RefreshToken).filter(
            RefreshToken.user_id == record.user_id,
            RefreshToken.revoked_at.is_(None),
        ).update({RefreshToken.revoked_at: datetime.now(timezone.utc)})
        db.commit()
        raise HTTPException(401, "Refresh token reuse detected")
    expires = record.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        record.revoked_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(401, "Invalid refresh token")
    user = db.get(User, record.user_id)
    if not user or not user.is_active:
        raise HTTPException(401, "Invalid refresh token")
    record.revoked_at = datetime.now(timezone.utc)
    new_refresh = _issue_refresh(db, user)
    record.replaced_by_hash = refresh_token_hash(new_refresh)
    db.commit()
    return {
        "access_token": create_access_token(user),
        "refresh_token": new_refresh,
        "token_type": "bearer",
        "expires_in": 900,
    }


@router.post("/logout", status_code=204)
def logout(body: LogoutRequest, db: Session = Depends(get_db), user: User = Depends(require_user)):
    now = datetime.now(timezone.utc)
    if body.refresh_token:
        token_hash = refresh_token_hash(body.refresh_token)
        record = db.query(RefreshToken).filter(
            RefreshToken.token_hash == token_hash,
            RefreshToken.user_id == user.id,
        ).first()
        if record:
            record.revoked_at = now
    else:
        db.query(RefreshToken).filter(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked_at.is_(None),
        ).update({RefreshToken.revoked_at: now})
    db.commit()


@router.get("/me")
def me(user: User = Depends(require_user)):
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at,
        "last_login_at": user.last_login_at,
    }


@router.delete("/account", status_code=204)
@router.delete("/me", status_code=204)
def delete_account(db: Session = Depends(get_db), user: User = Depends(require_user)):
    db.delete(user)
    db.commit()
