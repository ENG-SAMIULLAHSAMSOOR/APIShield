# Publication Validation Summary

Version: 1.0.0

## Regression Testing

- Tests passed: 305
- Tests failed: 0
- Deprecation warnings: 2
- Latest clean-environment runtime: 51.17 seconds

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

Container dependency vulnerability scanning,
authenticated Docker integration and deployment persistence
remain additional validation tasks.
