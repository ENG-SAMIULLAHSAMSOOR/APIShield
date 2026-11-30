import os
from pathlib import Path
import re
import sqlite3
from datetime import datetime, timezone
from sqlalchemy import create_engine, event, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker, declarative_base

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'apishield.db'}")

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()
MAX_EVIDENCE_LENGTH = 1200
MAX_SCAN_LOG_LENGTH = 20000
_BEARER_TOKEN = re.compile(r"(?i)(\b(?:authorization|proxy-authorization)\s*[:=]\s*bearer\s+)[^\s,;]+")
_SECRET_PARAMETER = re.compile(r"(?i)([?&](?:api[_-]?key|token|password)=)[^&\s]+")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
_OPAQUE_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{32,}|[A-Za-z0-9_-]{40,})\b")


@event.listens_for(Engine, "connect")
def configure_sqlite_connection(connection, _record):
    if not isinstance(connection, sqlite3.Connection):
        return
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def sanitize_persisted_text(value, secrets=()):
    text = str(value or "")
    for secret in sorted({str(secret) for secret in secrets if secret}, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    text = _BEARER_TOKEN.sub(r"\1[REDACTED]", text)
    text = _SECRET_PARAMETER.sub(r"\1[REDACTED]", text)
    text = _JWT.sub("[REDACTED]", text)
    return _OPAQUE_TOKEN.sub("[REDACTED]", text)


def mark_interrupted_scans(db):
    from backend.models import Scan

    return db.execute(
        update(Scan)
        .where(Scan.status.in_(("queued", "running")))
        .values(status="failed", error="interrupted by server restart", finished_at=datetime.now(timezone.utc))
    ).rowcount


def upgrade_database(database_url=None):
    from alembic import command

    config = _alembic_config(database_url)
    command.upgrade(config, "head")


def downgrade_database(revision, database_url=None):
    from alembic import command

    config = _alembic_config(database_url)
    command.downgrade(config, revision)


def _alembic_config(database_url=None):
    from alembic.config import Config

    root = Path(__file__).resolve().parent.parent
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))
    url = database_url or DATABASE_URL
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


def get_retention_days():
    value = int(os.getenv("APISHIELD_RETENTION_DAYS", "0"))
    if value < 0:
        raise ValueError("APISHIELD_RETENTION_DAYS must be zero or a positive integer")
    return value


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
