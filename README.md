# APIShield

### API Security Scanner and Risk Assessment Platform

APIShield is a research-oriented API security assessment
platform designed to support authorized vulnerability
detection, risk assessment and mitigation validation.

## Features

- Interactive security dashboard
- Automated API security assessment
- Authentication and authorization testing
- Vulnerability evidence and remediation guidance
- Confirmed and possible finding classifications
- CVSS v3.1 scoring where applicable
- PDF, JSON and CSV reporting
- Vulnerable and fixed laboratory APIs
- JWT authentication and Argon2 password hashing
- SQLite database with Alembic migrations
- Docker deployment support

## OWASP API Security Coverage

| Category | Assessment |
|----------|------------|
| API1:2023 | Broken Object Level Authorization |
| API2:2023 | Broken Authentication |
| API3:2023 | Broken Object Property Level Authorization |
| API4:2023 | Unrestricted Resource Consumption |
| API5:2023 | Broken Function Level Authorization |
| API8:2023 | Security Misconfiguration |

Coverage is limited to implemented checks and supported
endpoint configurations. API6, API7, API9 and API10 are
outside the initial release scope.

## Technology Stack

- Python 3.12
- FastAPI
- SQLAlchemy
- SQLite
- Alembic
- HTML, CSS and JavaScript
- ReportLab
- Pytest
- Docker

## Local Installation

Create a virtual environment:

    python -m venv venv

Activate it in Windows PowerShell:

    .\venv\Scripts\Activate.ps1

Install dependencies:

    python -m pip install -r requirements.txt

Configure a secure JWT secret:

    $env:APISHIELD_JWT_SECRET = (python -c "import secrets; print(secrets.token_hex(64))").Trim()

Start the application:

    python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

Open the dashboard:

    http://127.0.0.1:8000

API documentation:

    http://127.0.0.1:8000/docs

Keep the JWT secret private and retain it across normal
application restarts.

## Docker Deployment

Configure APISHIELD_JWT_SECRET before starting Docker.

    docker compose up --build -d

Open:

    http://127.0.0.1:8767

Stop:

    docker compose down

See the deployment guide for networking limitations.

## Validation Results

| Validation | Result |
|------------|--------|
| Automated regression tests | 305 passed |
| Failed regression tests | 0 |
| Clean publication regression | Passed |
| Windows application health | Passed |
| Linux Docker image build | Passed |
| Non-root Docker execution | Passed |
| Basic Docker scanner integration | Passed |

Controlled local application acceptance testing reported
nine findings in the vulnerable laboratory and zero
findings in the fixed laboratory.

Basic isolated Docker testing reported six findings
in the vulnerable laboratory and zero in the fixed
laboratory. Authenticated checks were skipped in that run.

These results are laboratory-specific and do not establish
universal detection accuracy or complete security.

## Documentation

- [Deployment Guide](docs/DEPLOYMENT.md)
- [Research Methodology](docs/METHODOLOGY.md)
- [Known Limitations](docs/LIMITATIONS.md)
- [Validation Summary](docs/PUBLICATION_VALIDATION.md)
- [Security Policy](SECURITY.md)
- [Contribution Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Citation Metadata](CITATION.cff)

## Security and Responsible Use

APIShield is intended exclusively for authorized security
testing, education and research.

The initial release is designed for local deployment.
It has not been validated for public internet-facing,
multi-tenant production operation.

Never scan systems without explicit authorization.

## Research

APIShield supports research on the systematic evaluation
of selected OWASP API Security Top 10 vulnerabilities,
including detection, risk assessment and mitigation.

## Author

Samiullah Samsoor

## Version

1.0.0

## Citation

Citation metadata is available in CITATION.cff.

## Research Evaluation

APIShield is a research-oriented API security assessment tool
covering selected OWASP API Security Top 10 (2023) categories.

A controlled synthetic laboratory evaluation established
18 ground-truth cases through direct HTTP verification.

The scanner classified 17 cases correctly, with one
inconclusive outcome. Conditional accuracy was 100% and
classification coverage was 94.44%.

Four positive findings were confirmed and five were possible.
These results do not establish universal detection accuracy.

See the [research evaluation](docs/evaluation/README.md)
and [publication validation](docs/PUBLICATION_VALIDATION.md)
for methodology, evidence and limitations.
