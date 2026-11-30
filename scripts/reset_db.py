"""Back up and recreate all APIShield database tables."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.database import downgrade_database, upgrade_database
from scripts.db_utils import backup_sqlite_database, sqlite_database_path


def reset_database(database_url=None, confirmed=False, backup_dir=None):
    url = database_url
    sqlite_database_path(url)
    if not confirmed:
        raise ValueError("Database reset requires explicit confirmation")
    backup = backup_sqlite_database(url, backup_dir)
    upgrade_database(url)
    downgrade_database("base", url)
    upgrade_database(url)
    return backup


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yes", action="store_true", help="Skip the confirmation prompt")
    parser.add_argument("--database-url", help="Override DATABASE_URL for this command")
    args = parser.parse_args(argv)
    if not args.yes and input("This deletes all APIShield scan data. Continue? Type 'yes': ").strip().lower() != "yes":
        print("Reset cancelled.")
        return 1
    backup = reset_database(args.database_url, confirmed=True)
    print(f"Database reset complete. Backup saved to: {backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
