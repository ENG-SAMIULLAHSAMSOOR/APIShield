# Contributing to APIShield

Contributions to documentation, security controls,
testing and vulnerability detection are welcome.

## Development Requirements

- Python 3.12
- Git
- An isolated virtual environment
- Docker Desktop (optional)

## Contribution Workflow

1. Fork the repository.
2. Create a dedicated feature branch.
3. Install project dependencies.
4. Implement focused changes.
5. Add regression tests.
6. Run the existing test suite.
7. Submit a pull request describing the changes.

## Testing

Run:

    python -m pytest tests -q

Configure a temporary, randomly generated JWT secret
before running tests where required.

## Security Requirements

- Never commit real credentials or private databases.
- Use synthetic accounts and authorized local test targets.
- Preserve target validation and request limits.
- Do not weaken authentication or authorization controls.
- Distinguish confirmed findings from possible findings.
- Document detection limitations and assumptions.

Security vulnerabilities should be reported privately
according to SECURITY.md.
