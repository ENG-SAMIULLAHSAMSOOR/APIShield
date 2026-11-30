from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, Integer, String, Float, Text, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import relationship

from backend.database import Base


def now():
    return datetime.now(timezone.utc)


class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True)
    url = Column(String(2048), nullable=False)
    __table_args__ = (UniqueConstraint("user_id", "url", name="uq_targets_user_url"),)
    created_at = Column(DateTime(timezone=True), default=now)
    scans = relationship("Scan", back_populates="target")
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True, default=1)
    user = relationship("User", back_populates="targets")


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True, default=1)
    status = Column(String(16), default="queued", index=True)   # queued|running|completed|failed
    created_at = Column(DateTime(timezone=True), default=now, index=True)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    requests_made = Column(Integer, default=0)
    error = Column(String(500))
    log = Column(Text, default="")
    assessment_records = Column(Text, nullable=True)
    target = relationship("Target", back_populates="scans")
    user = relationship("User", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan", passive_deletes=True)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(320), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(16), nullable=False, default="user")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)
    last_login_at = Column(DateTime(timezone=True))
    scans = relationship("Scan", back_populates="user")
    targets = relationship("Target", back_populates="user")
    refresh_tokens = relationship("RefreshToken", back_populates="user", cascade="all, delete-orphan")


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, nullable=False)
    revoked_at = Column(DateTime(timezone=True))
    replaced_by_hash = Column(String(64))
    user = relationship("User", back_populates="refresh_tokens")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    check_id = Column(String(40))
    title = Column(String(300))
    owasp_id = Column(String(8), index=True)
    owasp_name = Column(String(120))
    severity = Column(String(10), index=True)
    confidence = Column(String(10))
    cvss_vector = Column(String(80))
    cvss_score = Column(Float)
    endpoint = Column(String(400))
    method = Column(String(10))
    description = Column(Text)
    evidence = Column(Text)
    remediation = Column(Text)
    scan = relationship("Scan", back_populates="findings")
