# APIShield database

## Database location and tables

By default, APIShield stores its SQLite database at `backend/data/apishield.db`.
Set `DATABASE_URL` before starting the application to use another SQLAlchemy
database URL. The `backend/data` directory is created automatically.

| Table | Columns |
|---|---|
| `targets` | `id` (integer primary key), `url` (varchar 2048, required and unique), `created_at` (datetime) |
| `scans` | `id` (integer primary key), `name` (varchar 120, required), `target_id` (integer, required foreign key), `status` (varchar 16), `created_at`, `started_at`, `finished_at` (datetimes), `requests_made` (integer), `error` (varchar 500), `log` (text) |
| `findings` | `id` (integer primary key), `scan_id` (integer, required foreign key), `check_id` (varchar 40), `title` (varchar 300), `owasp_id` (varchar 8), `owasp_name` (varchar 120), `severity` (varchar 10), `confidence` (varchar 10), `cvss_vector` (varchar 80), `cvss_score` (float), `endpoint` (varchar 400), `method` (varchar 10), `description`, `evidence`, `remediation` (text) |

`scans.target_id` and `scans.created_at`, plus `findings.scan_id`,
`findings.severity`, and `findings.owasp_id`, are indexed. Deleting a target
is not configured to cascade to scans; deleting a scan cascades to its findings.
SQLite foreign-key enforcement is enabled on each connection.

```mermaid
erDiagram
    targets ||--o{ scans : has
    scans ||--o{ findings : contains
    targets {
        int id PK
        string url UK
        datetime created_at
    }
    scans {
        int id PK
        int target_id FK
        string name
        string status
        datetime created_at
        datetime started_at
        datetime finished_at
        int requests_made
        string error
        text log
    }
    findings {
        int id PK
        int scan_id FK
        string check_id
        string title
        string owasp_id
        string owasp_name
        string severity
        string confidence
        string cvss_vector
        float cvss_score
        string endpoint
        string method
        text description
        text evidence
        text remediation
    }
```

## Windows PowerShell maintenance

Run commands from the repository root. The following commands operate on the
database selected by `DATABASE_URL`, or on the default SQLite file when it is
unset:

```powershell
python scripts/seed_demo.py
python scripts/seed_demo.py --reset
python scripts/seed_demo.py --reset --yes
python scripts/reset_db.py
python scripts/reset_db.py --yes
python scripts/backup_db.py
$env:APISHIELD_RETENTION_DAYS = "30"
python scripts/prune_old_scans.py
```

The seed command runs the scanner against the local vulnerable and fixed lab
APIs and stores the real results. `--reset` first backs up and recreates the
database; without `--yes`, it asks for confirmation. A standalone reset also
requires confirmation unless `--yes` is supplied. Backups are timestamped in
`backend/data/backups` and the newest ten are retained.

Retention defaults to `0` (keep completed scans forever). Set
`APISHIELD_RETENTION_DAYS` to a positive number of days and run the prune command
to remove only completed scans older than that threshold. Pruning is an explicit
maintenance operation; it is not scheduled automatically.

The reset and backup scripts accept `--database-url` for an alternate SQLite
file. They refuse non-SQLite URLs. Reset always creates a timestamped backup
before dropping and recreating the schema.

## Migrations

Alembic migrations live in `migrations/`. The application runs
`alembic upgrade head` on startup, using `Base` metadata and `DATABASE_URL`.
The baseline migration creates the current tables and indexes and also adopts
an existing unversioned schema by creating any missing objects. Do not edit an
already-applied migration; add a new revision for schema changes, review its
generated operations, then apply it with:

```powershell
python -m alembic revision --autogenerate -m "describe the schema change"
python -m alembic upgrade head
```

Commit the reviewed migration file with the model changes. Test upgrades against
an empty database and a copy of any existing database before deployment. A
downgrade may discard data, so use it only after backing up.

## PostgreSQL (untested - requires a PostgreSQL server)

PostgreSQL support has not been integration-tested and requires a reachable
PostgreSQL server. The following is an optional configuration example:

```powershell
$env:DATABASE_URL = "postgresql+psycopg://user:password@localhost:5432/apishield"
```

Install and configure a PostgreSQL DBAPI driver in the Python environment before
using that URL. Keep credentials out of source control and shell history where
possible. The reset and backup utilities intentionally support SQLite only.
PostgreSQL operation is not covered by the project's current automated test
suite; validate migrations and application behavior against your own server
before using it.

## Data safety and known limits

- Test-account passwords and configured API keys/tokens are redacted before
  scanner findings, errors, or scan logs are persisted. Long opaque token-like
  values are also redacted.
- Persisted finding evidence is capped at 1,200 characters, scan logs at 20,000
  characters, and scan errors at 500 characters.
- SQLite connections use WAL mode. SQLite datetimes are normalized to UTC in
  scan responses; the database itself may return naive datetime objects.
- A server restart marks scans left `queued` or `running` as failed; it does not
  resume them.
- Retention only removes completed scans and their findings. A `0`-day setting
  disables pruning, and no background scheduler is included.
- PostgreSQL URLs and migrations are wired through SQLAlchemy/Alembic but have
  not been integration-tested here.
