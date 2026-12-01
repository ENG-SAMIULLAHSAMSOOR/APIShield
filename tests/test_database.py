import unittest
import os
import sqlite3
import tempfile
import threading
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests.conftest  # noqa: F401
from sqlalchemy import create_engine, delete, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database import (
    MAX_EVIDENCE_LENGTH,
    MAX_SCAN_LOG_LENGTH,
    SessionLocal,
    engine,
    get_retention_days,
    mark_interrupted_scans,
    upgrade_database,
)
from backend.models import Finding, Scan, Target
from backend.routes.scans import _summary, execute_scan, list_scans
from backend.scanner.findings import Finding as ScannerFinding
from backend.schemas import ScanSummary
from lab.lab_api import make_server
from scripts.db_utils import backup_sqlite_database, sqlite_database_path
from scripts.prune_old_scans import prune_scans
from scripts.reset_db import reset_database


class TestDatabaseReliability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        upgrade_database()

    def setUp(self):
        self.url = f"http://127.0.0.1:7654/{uuid.uuid4().hex}"

    def tearDown(self):
        with SessionLocal.begin() as db:
            target = db.query(Target).filter(Target.url == self.url).first()
            if target:
                db.query(Scan).filter(Scan.target_id == target.id).delete(synchronize_session=False)
                db.delete(target)

    def make_scan(self, db, name="database test", status="completed", created_at=None):
        target = Target(url=self.url)
        db.add(target)
        db.flush()
        scan = Scan(name=name, target_id=target.id, status=status,
                    created_at=created_at or datetime(2026, 1, 1))
        db.add(scan)
        db.flush()
        return scan

    def test_sqlite_connections_enable_foreign_keys_and_wal(self):
        with engine.connect() as connection:
            self.assertEqual(connection.execute(text("PRAGMA foreign_keys")).scalar_one(), 1)
            self.assertEqual(connection.execute(text("PRAGMA journal_mode")).scalar_one().lower(), "wal")

    def test_required_indexes_exist(self):
        indexes = {
            table: {tuple(index["column_names"]) for index in inspect(engine).get_indexes(table)}
            for table in ("scans", "findings")
        }
        self.assertIn(("target_id",), indexes["scans"])
        self.assertIn(("created_at",), indexes["scans"])
        self.assertIn(("severity",), indexes["findings"])
        self.assertIn(("owasp_id",), indexes["findings"])
        self.assertIn(("scan_id",), indexes["findings"])

    def test_target_url_is_unique(self):
        with SessionLocal.begin() as db:
            db.add(Target(url=self.url))
        with self.assertRaises(IntegrityError):
            with SessionLocal.begin() as db:
                db.add(Target(url=self.url))

    def test_deleting_scan_cascades_to_findings(self):
        with SessionLocal.begin() as db:
            scan = self.make_scan(db)
            scan_id = scan.id
            db.add(Finding(scan_id=scan_id, title="cascade test", severity="low"))
        with engine.begin() as connection:
            connection.execute(delete(Scan).where(Scan.id == scan_id))
        with SessionLocal() as db:
            self.assertEqual(db.query(Finding).filter(Finding.scan_id == scan_id).count(), 0)

    def test_startup_recovery_marks_queued_and_running_scans_failed(self):
        with SessionLocal.begin() as db:
            queued = self.make_scan(db, status="queued")
            running = Scan(name="running test", target_id=queued.target_id, status="running")
            completed = Scan(name="completed test", target_id=queued.target_id, status="completed")
            db.add_all((running, completed))
            db.flush()
            queued_id, running_id, completed_id = queued.id, running.id, completed.id
            self.assertEqual(mark_interrupted_scans(db), 2)
        with SessionLocal() as db:
            for scan_id in (queued_id, running_id):
                recovered = db.get(Scan, scan_id)
                self.assertEqual(recovered.status, "failed")
                self.assertEqual(recovered.error, "interrupted by server restart")
                self.assertIsNotNone(recovered.finished_at)
            self.assertEqual(db.get(Scan, completed_id).status, "completed")

    def test_scan_datetimes_are_serialized_as_utc(self):
        with SessionLocal() as db:
            scan = self.make_scan(db, created_at=datetime(2026, 1, 1, 12, 30))
            payload = ScanSummary.model_validate(_summary(scan)).model_dump_json()
        self.assertRegex(payload, r'"created_at":"2026-01-01T12:30:00(?:Z|\+00:00)"')

    def test_search_is_applied_before_limit_and_supports_offset(self):
        with SessionLocal.begin() as db:
            older_match = self.make_scan(db, name="needle assessment")
            newer_nonmatch = Scan(name="unrelated", target_id=older_match.target_id, status="completed")
            db.add(newer_nonmatch)
            db.flush()
            second_match = Scan(name="another needle assessment", target_id=older_match.target_id,
                                status="completed")
            db.add(second_match)
            db.flush()
            expected_ids = (second_match.id, older_match.id)
        with SessionLocal() as db:
            first = list_scans(q="needle", status=None, limit=1, offset=0, db=db)
            second = list_scans(q="needle", status=None, limit=1, offset=1, db=db)
        self.assertEqual(first[0]["id"], expected_ids[0])
        self.assertEqual(second[0]["id"], expected_ids[1])

    def test_migration_upgrades_an_empty_database(self):
        with tempfile.TemporaryDirectory() as directory:
            database_url = f"sqlite:///{Path(directory) / 'empty.db'}"
            upgrade_database(database_url)
            migrated_engine = create_engine(database_url)
            try:
                tables = set(inspect(migrated_engine).get_table_names())
                self.assertTrue({"alembic_version", "targets", "scans", "findings"} <= tables)
                inspector = inspect(migrated_engine)
                self.assertTrue(any(
                    constraint["column_names"] in (["url"], ["user_id", "url"])
                    for constraint in inspector.get_unique_constraints("targets")
                ) or any(
                    index["unique"] and index["column_names"] in (["url"], ["user_id", "url"])
                    for index in inspector.get_indexes("targets")
                ))
                upgrade_database(database_url)
            finally:
                migrated_engine.dispose()

    def test_backup_copies_sqlite_file_and_keeps_only_ten_newest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.db"
            with closing(sqlite3.connect(source)) as connection, connection:
                connection.execute("CREATE TABLE sample (value TEXT)")
                connection.execute("INSERT INTO sample VALUES ('preserved')")
            backup_dir = root / "backups"
            backup_dir.mkdir()
            for index in range(11):
                old = backup_dir / f"apishield-old-{index:02}.sqlite3"
                old.touch()
                old_time = datetime(2020, 1, 1, tzinfo=timezone.utc).timestamp() + index
                os.utime(old, (old_time, old_time))
            backup = backup_sqlite_database(f"sqlite:///{source}", backup_dir)
            self.assertTrue(backup.is_file())
            with closing(sqlite3.connect(backup)) as connection:
                self.assertEqual(connection.execute("SELECT value FROM sample").fetchone()[0], "preserved")
            retained = list(backup_dir.glob("apishield-*.sqlite3"))
            self.assertEqual(len(retained), 10)
            self.assertIn(backup, retained)

    def test_reset_backs_up_then_recreates_empty_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database_url = f"sqlite:///{root / 'reset.db'}"
            backup_dir = root / "backups"
            upgrade_database(database_url)
            isolated_engine = create_engine(database_url)
            try:
                with Session(isolated_engine) as db, db.begin():
                    target = Target(url="http://127.0.0.1:7654/reset")
                    db.add(target)
                    db.flush()
                    scan = Scan(name="to be reset", target_id=target.id, status="completed")
                    db.add(scan)
                backup = reset_database(database_url, confirmed=True, backup_dir=backup_dir)
                with closing(sqlite3.connect(backup)) as connection:
                    self.assertEqual(connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 1)
                inspector = inspect(isolated_engine)
                self.assertTrue({"targets", "scans", "findings", "alembic_version"} <= set(inspector.get_table_names()))
                with Session(isolated_engine) as db:
                    self.assertEqual(db.query(Scan).count(), 0)
            finally:
                isolated_engine.dispose()

    def test_reset_requires_confirmation_and_rejects_non_sqlite_url(self):
        with self.assertRaisesRegex(ValueError, "confirmation"):
            reset_database("sqlite:///does-not-exist.db")
        with self.assertRaisesRegex(ValueError, "SQLite"):
            sqlite_database_path("postgresql://localhost/apishield")

    def test_prune_deletes_only_expired_completed_scans_and_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            database_url = f"sqlite:///{Path(directory) / 'prune.db'}"
            upgrade_database(database_url)
            isolated_engine = create_engine(database_url)
            now = datetime(2026, 11, 16, tzinfo=timezone.utc)
            try:
                with Session(isolated_engine) as db, db.begin():
                    target = Target(url="http://127.0.0.1:7654/prune")
                    db.add(target)
                    db.flush()
                    old = Scan(name="old", target_id=target.id, status="completed",
                               created_at=now - timedelta(days=31))
                    recent = Scan(name="recent", target_id=target.id, status="completed",
                                  created_at=now - timedelta(days=29))
                    running = Scan(name="running", target_id=target.id, status="running",
                                   created_at=now - timedelta(days=40))
                    db.add_all((old, recent, running))
                    db.flush()
                    db.add(Finding(scan_id=old.id, title="old finding", severity="low"))
                    db.add(Finding(scan_id=recent.id, title="recent finding", severity="low"))
                self.assertEqual(prune_scans(database_url, retention_days=30, now=now), 1)
                with Session(isolated_engine) as db:
                    self.assertEqual({scan.name for scan in db.query(Scan).all()}, {"recent", "running"})
                    self.assertEqual(db.query(Finding).count(), 1)
            finally:
                isolated_engine.dispose()

    def test_retention_setting_defaults_to_forever_and_rejects_negative_values(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(get_retention_days(), 0)
        with patch.dict(os.environ, {"APISHIELD_RETENTION_DAYS": "30"}):
            self.assertEqual(get_retention_days(), 30)
        with patch.dict(os.environ, {"APISHIELD_RETENTION_DAYS": "-1"}):
            with self.assertRaisesRegex(ValueError, "zero or a positive integer"):
                get_retention_days()

    def test_scan_credentials_and_lab_tokens_are_not_persisted(self):
        server = make_server("vulnerable", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        with SessionLocal.begin() as db:
            target = Target(url=url)
            db.add(target)
            db.flush()
            scan = Scan(name="credential persistence test", target_id=target.id, status="queued")
            db.add(scan)
            db.flush()
            scan_id = scan.id
        try:
            execute_scan(scan_id, {
                "base_url": url,
                "username": "labuser1",
                "password": "labuser1-test123",
                "username2": "labuser2",
                "password2": "labuser2-test123",
                "max_requests": 50,
                "rate_limit_probe": 5,
            })
            sensitive_values = ["labuser1-test123", "labuser2-test123", *server.tokens.keys()]
            with engine.connect() as connection:
                for table_name in inspect(engine).get_table_names():
                    rows = connection.execute(text(f'SELECT * FROM "{table_name}"')).all()
                    stored_text = repr(rows)
                    for sensitive_value in sensitive_values:
                        self.assertNotIn(sensitive_value, stored_text, table_name)
            with SessionLocal() as db:
                stored_scan = db.get(Scan, scan_id)
                self.assertEqual(stored_scan.status, "completed")
                for sensitive_value in sensitive_values:
                    self.assertNotIn(sensitive_value, stored_scan.log)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_scan_evidence_and_logs_are_redacted_and_truncated_before_storage(self):
        with SessionLocal.begin() as db:
            scan = self.make_scan(db, status="queued")
            scan_id = scan.id
        finding = ScannerFinding(
            check_id="TEST",
            title="test finding",
            owasp_id="API1",
            owasp_name="Broken Object Level Authorization",
            severity="high",
            confidence="confirmed",
            cvss_vector=None,
            cvss_score=None,
            endpoint="/api/test",
            method="GET",
            description="test",
            evidence=("e" * 5000) + " password=demo-pass-123 api_token=demo-token-value token=" + ("a" * 32),
            remediation="test",
        )
        result = SimpleNamespace(
            findings=[finding],
            logs=["demo-pass-123 api_token=demo-token-value", "token=" + ("b" * 32), "line " * 5000],
            requests_made=1,
        )
        with patch("backend.routes.scans.run_scan", return_value=result):
            execute_scan(scan_id, {
                "base_url": self.url,
                "password": "demo-pass-123",
                "api_token": "demo-token-value",
            })
        with SessionLocal() as db:
            stored_scan = db.get(Scan, scan_id)
            stored_finding = db.query(Finding).filter(Finding.scan_id == scan_id).one()
            self.assertLessEqual(len(stored_scan.log), MAX_SCAN_LOG_LENGTH)
            self.assertGreater(len(stored_scan.log), 10000)
            self.assertLessEqual(len(stored_finding.evidence), MAX_EVIDENCE_LENGTH)
            for secret in ("demo-pass-123", "demo-token-value", "a" * 32, "b" * 32):
                self.assertNotIn(secret, stored_scan.log)
                self.assertNotIn(secret, stored_finding.evidence)


if __name__ == "__main__":
    unittest.main()
