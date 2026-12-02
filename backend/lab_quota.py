
import time

from sqlalchemy import text
from backend.database import SessionLocal
from backend.cloud_policy import CLOUD_POLICY


def reserve_scan(user_id: int) -> bool:
    now = int(time.time())
    cutoff = now - 86400

    with SessionLocal() as db:
        try:
            db.execute(text("BEGIN IMMEDIATE"))

            db.execute(text(
                "CREATE TABLE IF NOT EXISTS lab_scan_quota ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "user_id INTEGER NOT NULL, "
                "created_at INTEGER NOT NULL)"
            ))

            db.execute(text(
                "CREATE INDEX IF NOT EXISTS idx_lab_scan_quota "
                "ON lab_scan_quota(user_id, created_at)"
            ))

            db.execute(
                text(
                    "DELETE FROM lab_scan_quota "
                    "WHERE created_at <= :cutoff"
                ),
                {"cutoff": cutoff}
            )

            count = db.execute(
                text(
                    "SELECT COUNT(*) FROM lab_scan_quota "
                    "WHERE user_id = :uid"
                ),
                {"uid": user_id}
            ).scalar_one()

            if count >= CLOUD_POLICY.max_daily_scans_per_user:
                db.commit()
                return False

            db.execute(
                text(
                    "INSERT INTO lab_scan_quota "
                    "(user_id, created_at) VALUES (:uid, :now)"
                ),
                {"uid": user_id, "now": now}
            )

            db.commit()
            return True

        except Exception:
            db.rollback()
            raise
