# APIShield v1.0.0

## Overview

APIShield is a research-oriented API security assessment
platform covering selected OWASP API Security Top 10
(2023) categories.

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
| Regression tests passed | 305 |
| Failed tests | 0 |
| Deprecation warnings | 2 |
| Regression runtime | 40.57 seconds |
| Security headers verified | 5 |

## Controlled Research Evaluation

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

The evaluation used controlled synthetic laboratories.
It is not an external benchmark and does not establish
universal vulnerability detection accuracy.

## Container Security

Docker Scout reported zero critical and one high finding.

See the image-specific security assessment for targeted
code inspection and applicability limitations.

Local image ID:

sha256:6b7a516e5167baeba5be097991c6b6d92b19db9673c480094bf0cc62b0239034

## Responsible Use

Use APIShield only against systems for which explicit
authorization has been obtained.

## Documentation

- docs/PUBLICATION_VALIDATION.md
- docs/LIMITATIONS.md
- docs/evaluation/README.md
- docs/security/CVE-2025-47273.md
