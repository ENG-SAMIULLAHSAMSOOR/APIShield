# Security Policy

## Supported Versions

| Version | Status |
|---------|--------|
| 1.0.x | Initial release series |

## Intended Deployment

APIShield is a locally deployed API security assessment
application intended for research, education and authorized testing.

It is not currently validated for public internet-facing,
multi-tenant production deployment.

## Responsible Disclosure

Report suspected security vulnerabilities privately through
the repository's private vulnerability reporting feature,
when enabled.

Do not publish credentials, personal information,
private scan reports or sensitive reproduction data.

Include the affected version, impact, reproduction conditions
and suggested remediation where possible.

## Security Controls

- Argon2 password hashing
- JWT signature and claim validation
- Refresh token rotation
- Target allow-list validation
- Loopback-only scanning by default
- Request budgets and timeouts
- Redirect prevention
- Environment proxy isolation
- Sensitive evidence sanitization
- Security response headers
- Non-root Docker execution

## Known Limitations

DNS resolution and connection are not atomically bound.
Response-size limits and concurrent scan limits require
further hardening.

Authentication rate limiting is process-local.
Concurrent refresh-token behavior requires further validation.

The optional legacy API key grants administrative identity
and should remain disabled unless explicitly required.

## Authorized Use

Only scan systems for which you have explicit authorization.
Never expose deliberately vulnerable laboratory services
to public networks.
