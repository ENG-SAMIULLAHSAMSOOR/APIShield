# Known limitations (be upfront about these in your viva)

* **Narrow coverage.** Six of the ten OWASP categories are touched; API6, API7, API9, API10 are not tested. Injection, business-logic flaws, mass assignment, GraphQL, and JWT cryptographic weaknesses are out of scope.
* **Convention-driven.** Checks use configurable paths and identifiers (defaults match the lab). Pointing at another API means supplying its login path, protected paths, resource template and IDs via the scan `options`.
* **Rate-limit check is a probe**, not proof. A limit above 25 requests/burst, or one keyed on something other than the client IP, will not be seen — hence "possible".
* **Header and banner checks are hygiene findings**, low severity by design.
* **Absence of findings ≠ security.** A clean scan only means these checks found nothing.
* **Authorization tests require correct test data.** If a control request fails, the check is skipped and logged rather than guessed.
* **Single-process task runner.** Scans run as FastAPI background tasks; there is no distributed queue and a server restart abandons a running scan.
* **Access control:** The application supports user authentication and JWT-based access controls. Internet-facing and multi-tenant deployments require additional deployment-specific security assessment.
* **ZAP integration is untested in CI** (needs a running ZAP daemon) and only reports passive alerts as *possible*.
* **Front end** draws every chart as inline SVG (no chart library or external CDN) and uses system font fallbacks, so the interface works offline.

## Experimental and Deployment Boundaries

- Possible findings require contextual verification.
- Inconclusive and skipped checks are not true negatives.
- Finding-based posture scores are not measures of complete
  security coverage.
- The current JWT control assessment is restricted to
  the dedicated local JWT laboratory.
- The controlled benchmark is not an independent external
  benchmark.
- Authentication-control records retain legacy status values
  for compatibility and expose authentication_result
  separately.
- The fixed BFLA case was inconclusive in the recorded
  baseline experiment.
- The inspected Docker image's CVE assessment must not be
  transferred automatically to a different image.
