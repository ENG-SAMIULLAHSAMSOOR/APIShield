# Architecture and database

```mermaid
flowchart LR
  UI[Browser dashboard<br/>HTML · CSS · JS · inline SVG] -->|REST /api| API[FastAPI<br/>routes/scans.py]
  API --> V[validators.py<br/>SSRF allow-list]
  API -->|BackgroundTask| E[scanner/engine.py]
  E --> C[client.py<br/>budget · timeout · no redirects]
  E --> H[http_checks.py] & A[auth_checks.py] & Z[zap_integration.py]
  C -->|HTTP| T[(Authorized target<br/>lab_api.py)]
  E --> F[findings.py] --> R[risk/catalog.py · scoring.py]
  API --> DB[(SQLite via SQLAlchemy)]
  API --> P[reports/pdf_report.py]
```

## Database schema
```mermaid
erDiagram
  TARGETS ||--o{ SCANS : has
  SCANS ||--o{ FINDINGS : produces
  TARGETS { int id PK  string url UK  datetime created_at }
  SCANS { int id PK  string name  int target_id FK  string status  datetime created_at  datetime started_at  datetime finished_at  int requests_made  string error  text log }
  FINDINGS { int id PK  int scan_id FK  string check_id  string title  string owasp_id  string severity  string confidence  string cvss_vector  float cvss_score  string endpoint  string method  text description  text evidence  text remediation }
```

## Scan lifecycle
`POST /api/scans` → validate URL + authorization flag → create Target/Scan (`queued`) → background task sets `running` → engine runs checks → findings persisted → `completed` (or `failed` with a short error). The UI polls until finished.

## API surface
`GET /api/health` · `POST /api/scans` · `GET /api/scans?q=&status=` · `GET|DELETE /api/scans/{id}` · `GET /api/scans/{id}/report.pdf` · `GET /api/scans/{id}/export.json|csv` · `GET /api/stats`

Dashboard statistics are computed by the pure `backend/risk/stats.py` helper. Current posture uses the latest completed scan per target and the weighted severity formula documented in `METHODOLOGY.md`; trend points use actual completed scans. `scripts/seed_demo.py` runs the real scanner against the loopback lab modes and stores those results with historical timestamps.
