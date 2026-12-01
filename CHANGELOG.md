# Changelog

## Version 1.0.1 - Research and Security Validation Update

- Improved authentication and authorization assessment.
- Anonymized synthetic laboratory account identifiers.
- Corrected dashboard behavior for unassessed targets.
- Added research classification results and evaluation metrics.
- Expanded security assessment and limitations documentation.
- Improved release validation and reproducibility documentation.

## Version 1.0.0 - Initial Release Candidate

### Application

- API security assessment dashboard.
- Selected OWASP API Security Top 10 (2023) checks.
- Vulnerability evidence and remediation guidance.
- Confirmed and possible finding classifications.
- CVSS v3.1 scoring where applicable.
- PDF, JSON and CSV report generation.
- Vulnerable and fixed local laboratory APIs.

### Security

- Argon2 password hashing.
- JWT authentication and claim validation.
- Refresh token rotation.
- Target allow-list and request limits.
- Sensitive evidence sanitization.
- Environment proxy isolation.
- JWT placeholder rejection.
- Security response headers.

### Validation

- 305 passing regression tests.
- Clean Python 3.12 installation tested.
- Windows application health verified.
- Linux Docker image successfully built.
- Non-root container execution verified.
- Basic isolated Docker scanner integration passed.

### Limitations

See docs/LIMITATIONS.md and SECURITY.md.

This release does not claim complete OWASP API Top 10
coverage or universal vulnerability detection accuracy.

## Final Release Preparation

- Hardened container dependency installation.
- Added image-specific vulnerability assessment documentation.
- Validated authenticated Docker scanner integration.
- Verified database persistence across container replacement.
- Added direct HTTP ground-truth evaluation evidence.
- Added classification coverage and uncertainty reporting.
- Improved empty-dashboard posture presentation.
- Added explicit authentication-result metadata while
  retaining existing scanner status compatibility.
