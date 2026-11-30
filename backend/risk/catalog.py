"""Finding catalog: OWASP API Top 10 (2023) mapping, CVSS vectors, remediation text.

Severity rules
  * confirmed  -> CVSS v3.1 base score is calculated from `vector`; severity follows the score.
  * possible   -> no CVSS (evidence is insufficient); severity = `base_severity` capped at medium.
"""

OWASP_2023 = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}

CATALOG = {
    "AUTH-MISSING": dict(
        title="Protected endpoint accessible without valid authentication", owasp="API2",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", base_severity="high",
        description="An endpoint declared as protected returned a successful response when no token, or an invalid token, was sent.",
        remediation="Enforce authentication in a central middleware/dependency so every protected route rejects missing or invalid tokens with 401. Deny by default and add automated tests for unauthenticated access."),
    "BOLA": dict(
        title="Broken object level authorization (BOLA / IDOR)", owasp="API1",
        vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", base_severity="high",
        description="An authenticated user could read an object that belongs to a different user by changing the object identifier.",
        remediation="Check on the server that the authenticated principal owns, or is permitted to access, the requested object on every request. Prefer unguessable identifiers as defence in depth, never as the only control."),
    "BOPLA-EXPOSURE": dict(
        title="Excessive data exposure: sensitive properties in response", owasp="API3",
        vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", base_severity="medium",
        description="A response contained properties whose names indicate secrets or personal data (for example password hashes or national IDs).",
        remediation="Return explicit response schemas (allow-lists) instead of serialising database records. Remove secrets and unneeded personal data from API responses."),
    "BFLA": dict(
        title="Broken function level authorization: admin function reachable by a normal user", owasp="API5",
        vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", base_severity="high",
        description="A non-administrative account successfully called an administrative endpoint.",
        remediation="Apply role checks on every privileged function server-side, deny by default, and keep administrative routes behind a dedicated authorization policy with tests per role."),
    "RATE-LIMIT": dict(
        title="No rate limiting observed on login endpoint", owasp="API4",
        vector=None, base_severity="medium",
        description="A burst of failed login attempts was never throttled (no HTTP 429 or lockout observed). Absence of a limit inside a short probe is an indicator, not proof.",
        remediation="Add per-IP and per-account rate limiting with exponential back-off or temporary lockout, return 429 with Retry-After, and alert on credential-stuffing patterns."),
    "CORS-MISCONFIG": dict(
        title="Permissive CORS policy reflects untrusted origins", owasp="API8",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", base_severity="medium",
        description="The API echoed an arbitrary Origin in Access-Control-Allow-Origin, allowing untrusted websites to read responses (more serious when credentials are allowed).",
        remediation="Replace reflection/wildcards with an explicit allow-list of trusted origins; never combine permissive origins with Access-Control-Allow-Credentials."),
    "ERROR-VERBOSE": dict(
        title="Verbose error response discloses internal details", owasp="API8",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", base_severity="medium",
        description="An invalid request produced a response containing a stack trace or internal file paths.",
        remediation="Return generic error messages to clients, log details server-side only, and disable debug mode in production."),
    "BANNER": dict(
        title="Server banner discloses software and version", owasp="API8",
        vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", base_severity="low",
        description="The Server header reveals product and version information that helps attackers choose known exploits.",
        remediation="Remove or genericise the Server and X-Powered-By headers at the web server or reverse proxy."),
    "HEADERS-MISSING": dict(
        title="Recommended security response headers are missing", owasp="API8",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", base_severity="low",
        description="One or more hardening headers (X-Content-Type-Options, X-Frame-Options, Content-Security-Policy, Cache-Control) were not returned.",
        remediation="Set the missing headers globally in middleware: X-Content-Type-Options: nosniff, X-Frame-Options: DENY, a restrictive Content-Security-Policy, and Cache-Control: no-store for sensitive responses."),
    "HSTS-MISSING": dict(
        title="HTTP Strict-Transport-Security header missing on HTTPS endpoint", owasp="API8",
        vector=None, base_severity="low",
        description="The HTTPS API does not send Strict-Transport-Security, so clients may be downgraded to plain HTTP.",
        remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains once HTTPS is fully deployed."),
}

CATALOG["JWT-SIGNATURE"] = dict(
    title="Improper JWT signature validation",
    owasp="API2",
    vector=None,
    base_severity="medium",
    description="The API may accept a JWT with an invalid cryptographic signature.",
    remediation="Enforce JWT signature verification using trusted keys and explicitly permitted algorithms. Validate issuer, audience and expiration claims."
)
