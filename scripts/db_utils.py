"""Shared helpers for safe database maintenance commands."""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import make_url

from backend.database import DATABASE_URL

ROOT = Path(__file__).resolve().parents[1]
BACKUP_DIR = ROOT / "backend" / "data" / "backups"


def sqlite_database_path(database_url=None):
    url = make_url(database_url or DATABASE_URL)
    if url.get_backend_name() != "sqlite":
        raise ValueError("This maintenance command supports SQLite databases only")
    if not url.database or url.database == ":memory:" or url.database.startswith("file:"):
        raise ValueError("A file-backed SQLite DATABASE_URL is required")
    return Path(url.database).resolve()


def backup_sqlite_database(database_url=None, backup_dir=None, keep=10):
    source = sqlite_database_path(database_url)
    if not source.is_file():
        raise FileNotFoundError(f"Database file does not exist: {source}")
    destination_dir = Path(backup_dir) if backup_dir else BACKUP_DIR
    destination_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    destination = destination_dir / f"apishield-{timestamp}.sqlite3"
    source_connection = sqlite3.connect(str(source))
    destination_connection = sqlite3.connect(str(destination))
    try:
        source_connection.backup(destination_connection)
    finally:
        destination_connection.close()
        source_connection.close()

    backups = sorted(destination_dir.glob("apishield-*.sqlite3"),
                     key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True)
    for old_backup in backups[max(0, keep):]:
        old_backup.unlink()
    return destination
