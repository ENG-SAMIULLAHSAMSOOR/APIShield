# APIShield v1.0.1

## Overview

APIShield is a research-oriented API security assessment platform covering selected OWASP API Security Top 10 (2023) categories.

## Features

- API security assessment dashboard.
- Authentication and authorization testing.
- BOLA and BFLA assessment.
- Sensitive response-property detection.
- Security misconfiguration checks.
- Bounded rate-limit assessment.
- Dedicated local JWT control validation.
- Vulnerability evidence and risk assessment.
- JSON and PDF reporting.
- Persistent SQLite storage.
- Docker deployment.
- Vulnerable and fixed synthetic laboratories.

## Software Validation

| Metric | Result |
|---|---:|
| Source regression tests passed | 305 |
| Failed tests | 0 |
| Deprecation warnings | 2 |
| Regression runtime | 43.74 seconds |
| Runtime health | Passed |
| OpenAPI validation | Passed |
| Security headers verified | 5 |
| Runtime user UID | 999 |
| Missing JWT secret rejection | Verified |
| Dependency consistency | Passed |

## Earlier Controlled Research Evaluation

| Metric | Result |
|---|---:|
| Ground-truth cases | 18 |
| Classified cases | 17 |
| Unresolved cases | 1 |
| True positives | 9 |
| True negatives | 8 |
| False positives | 0 |
| False negatives | 0 |
| Conditional accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1 score | 1.00 |
| Classification coverage | 94.44% |
| Confirmed positive findings | 4 |
| Possible positive findings | 5 |

These results describe an earlier controlled synthetic laboratory evaluation, not a new independent evaluation of the v1.0.1 release image.

Metrics include possible positive findings and exclude one unresolved case from classified-case calculations.

These results do not establish universal vulnerability detection accuracy.

## Container Security

| Severity | Docker Scout findings |
|---|---:|
| Critical | 0 |
| High | 1 |
| Medium | 2 |
| Low | 28 |
| Total | 31 |

Docker Scout indexed 225 packages and reported findings in 14 packages.

CVE-2025-47273 was reported against setuptools metadata version 70.3.0.

The active setuptools version was 84.1.0. Targeted inspection did not identify the affected package_index.py code in the inspected locations.

The proposed non-applicability assessment is limited to this image and has not been independently confirmed.

Other reported findings remain unresolved.

The maintainer subsequently accepted the documented residual risks for controlled research use.

APIShield is not claimed to be vulnerability-free or production-ready.

## Published Image

Docker Hub: samiullahsamsoor/apishield:1.0.1

Verified image identifier and published OCI index digest:

sha256:271fd565a9adb88bb5517907a3c36d9c0d76754ca8990fcfd18c0e9f59dd1106

Platform: linux/amd64

## Documentation Correction

The original v1.0.1 release notes contained historical validation details from v1.0.0.

This correction records the verified v1.0.1 validation results and residual security findings.

The original release tag and published Docker image remain unchanged.

## Responsible Use

Use APIShield only against systems for which explicit authorization has been obtained.

This release is intended for research, education and controlled security testing.

## Documentation

- docs/PUBLICATION_VALIDATION.md
- docs/LIMITATIONS.md
- docs/evaluation/README.md
- docs/security/CVE-2025-47273.md
