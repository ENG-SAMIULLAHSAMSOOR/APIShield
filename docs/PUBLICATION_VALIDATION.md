# Publication Validation Summary



Version: 1.0.0



## Regression Testing



- Tests passed: 305

- Tests failed: 0

- Deprecation warnings: 2

- Recorded earlier clean-environment runtime: 51.17 seconds



## Security Control Verification



- Invalid JWT secret rejection: passed

- Secure JWT secret acceptance: passed

- Environment proxy isolation: passed

- Blocked target validation: passed

- Authorized loopback validation: passed



## Docker Validation



- Operating system: Linux

- Architecture: amd64

- Container user: apishield

- User ID: 999

- Dependency consistency: passed

- Application health: passed

- Security headers: 5 of 5 passed

- Potential private files detected by pattern check: 0



## Basic Docker Scanner Integration



| Metric | Vulnerable Lab | Fixed Lab |

|--------|----------------|-----------|

| Reported findings | 6 | 0 |

| Assessment errors | 0 | 0 |



Authenticated checks requiring test accounts were skipped.



## Interpretation



These results demonstrate controlled laboratory behavior.

They do not establish universal detection accuracy,

complete vulnerability coverage or production security.



Subsequent dependency scanning, authenticated Docker integration and persistence validation are documented under Extended Validation Evidence.



## Extended Validation Evidence



The pre-final-correction validation snapshot recorded:



- Regression suite: 305 passed, zero failed, two warnings.

- Regression runtime: 40.67 seconds.

- Authenticated Docker integration: completed.

- Dedicated local JWT control validation: completed.

- Database persistence across container replacement: passed.

- SQLite integrity verification: passed.

- Non-root container execution: passed.

- Dependency consistency: passed.

- Five application security response headers: verified.

- Independent direct HTTP verification: 18 cases completed.

- Classification: 17 resolved cases and one inconclusive case.

- Conditional accuracy: 100%.

- Classification coverage: 94.44%.



Docker Scout reported zero critical and one high finding.

The high finding received a targeted non-applicability

assessment for the inspected image.



See:



- [Research evaluation](evaluation/README.md)

- [Classification results](evaluation/classification_results.csv)

- [Research metrics](evaluation/research_metrics.json)

- [CVE assessment](security/CVE-2025-47273.md)



A final regression and image-specific security assessment

are required after subsequent source or image changes.

## Final Release Validation

- Application version: 1.0.0
- Regression tests passed: 305
- Failed tests: 0
- Deprecation warnings: 2
- Regression runtime: 40.57 seconds
- Container health endpoint: passed
- OpenAPI endpoint: passed
- Security response headers: five verified
- SQLite integrity: passed
- Non-root execution: passed
- Dependency consistency: passed
- Targeted CVE inspection: passed
- Final image ID: sha256:6b7a516e5167baeba5be097991c6b6d92b19db9673c480094bf0cc62b0239034

The research evaluation describes the earlier controlled
experimental snapshot.

Browser verification and public distribution verification
remain separate release checks.


## APIShield v1.0.1 Final Validation

- Source regression tests: 305 passed, 0 failed.
- Deprecation warnings: 2.
- Regression runtime: 43.74 seconds.
- Vulnerable and fixed laboratory startup: passed.
- Runtime health: passed.
- OpenAPI validation: passed.
- Security headers verified: 5.
- Runtime UID: 999.
- Dependency consistency: passed.
- Missing JWT secret rejection: verified.
- Docker Scout findings: 31.
- SBOM packages indexed: 225.
- Image identifier: sha256:271fd565a9adb88bb5517907a3c36d9c0d76754ca8990fcfd18c0e9f59dd1106
- Earlier research evaluation results remain historical.
- Residual security risks accepted after publication for controlled research use.
- Original release tag and Docker image preserved.
