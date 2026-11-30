# Methodology and supported checks

## Standards
* **OWASP API Security Top 10 — 2023** for categorisation (`backend/risk/catalog.py`).
* **FIRST CVSS v3.1** base-score formula for scoring (`backend/risk/scoring.py`), verified against reference vectors in `tests/test_scoring.py`.

## Supported checks
| Check ID | OWASP | How it is detected | Needs test accounts |
|---|---|---|---|
| AUTH-MISSING | API2 | Operator-declared protected paths called with no token and an invalid token; any 2xx is a finding | No |
| BOLA | API1 | User A requests an object owned by user B (controls prove each owner can read their own object first) | 2 accounts |
| BOPLA-EXPOSURE | API3 | Response property names matched against secret/PII patterns (values are never stored) | 1 account |
| BFLA | API5 | Non-admin account calls the declared admin endpoint | 1 account |
| RATE-LIMIT | API4 | 25 rapid failed logins; flags if no 429/423 appears | No |
| CORS-MISCONFIG | API8 | Sends `Origin: https://evil.example`; flags reflection or `*` | No |
| ERROR-VERBOSE | API8 | Invalid request; flags stack-trace / path / SQL-error signatures in the body | No |
| BANNER | API8 | `Server` / `X-Powered-By` containing version numbers | No |
| HEADERS-MISSING / HSTS-MISSING | API8 | Absence of recommended hardening headers (HSTS only for HTTPS) | No |
| ZAP-* (optional) | — | OWASP ZAP spider + passive alerts, always treated as *possible* | No |

## Severity and confidence rules
1. **Confirmed** = we observed the behaviour directly (and, where relevant, passed a control request). A CVSS v3.1 vector from the catalog is scored; **severity follows the CVSS band** (Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0+).
2. **Possible** = an indicator that needs manual verification (e.g. no rate limit seen in a short burst, any ZAP passive alert). **No CVSS is assigned** and severity is **capped at Medium**.
3. Findings are de-duplicated on *(check, endpoint, method)* and sorted by severity.
4. Posture score = 100 − 2 × Σ(weights: critical 10, high 7, medium 4, low 1), floored at 0; overall level = highest severity present.

## Safety controls
Loopback-only allow-list · explicit-host override · link-local/multicast/unspecified always blocked · only http(s) · no embedded credentials · path validation · every request re-validated · redirects not followed · 150-request budget · 5 s timeout · ZAP only receives validated targets.

## Validation
Ground-truth lab: `lab/lab_api.py --mode vulnerable` contains exactly the 9 weaknesses above; `--mode fixed` remediates each. Tests assert the scanner reports exactly the planted set on one and nothing on the other.
