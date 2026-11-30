"""Delete completed scans older than APISHIELD_RETENTION_DAYS."""
import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, delete
from sqlalchemy.orm import Session

from backend.database import DATABASE_URL, get_retention_days
from backend.models import Scan


def prune_scans(database_url=None, retention_days=None, now=None):
    days = get_retention_days() if retention_days is None else int(retention_days)
    if days < 0:
        raise ValueError("retention_days must be zero or a positive integer")
    if days == 0:
        return 0
    url = database_url or DATABASE_URL
    engine = create_engine(
        url,
        connect_args={"check_same_thread": False} if url.startswith("sqlite") else {},
    )
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    try:
        with Session(engine) as db, db.begin():
            result = db.execute(
                delete(Scan).where(Scan.status == "completed", Scan.created_at < cutoff)
            )
            return result.rowcount or 0
    finally:
        engine.dispose()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", help="Override DATABASE_URL for this command")
    parser.add_argument("--days", type=int, help="Override APISHIELD_RETENTION_DAYS for this run")
    args = parser.parse_args(argv)
    days = get_retention_days() if args.days is None else args.days
    if days < 0:
        parser.error("--days must be zero or a positive integer")
    if days == 0:
        print("Retention is disabled (APISHIELD_RETENTION_DAYS=0); no scans were deleted.")
        return 0
    deleted = prune_scans(args.database_url, days)
    print(f"Deleted {deleted} completed scan(s) older than {days} day(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
