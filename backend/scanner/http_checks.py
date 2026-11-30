"""Passive/low-impact checks on HTTP responses and configuration (no credentials needed)."""
import re
from backend.scanner.findings import build_finding

STACK_PATTERNS = re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+|at [\w.$]+\([\w.]+\.java:\d+\)|"
                            r"System\.\w+Exception|SQLSTATE|ORA-\d{5}", re.I)
VERSION_RE = re.compile(r"\d+\.\d+")


def check_headers_and_banner(c, cfg):
    out = []
    r = c.request("GET", cfg.root_path)
    if r is None:
        return out
    h = {k.lower(): v for k, v in r.headers.items()}
    missing = []
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.append("X-Frame-Options (or CSP frame-ancestors)")
    if "content-security-policy" not in h:
        missing.append("Content-Security-Policy")
    if "cache-control" not in h:
        missing.append("Cache-Control")
    if missing:
        out.append(build_finding("HEADERS-MISSING", cfg.root_path, "GET",
                                 "Missing in response: " + ", ".join(missing)))
    if c.base_url.startswith("https://") and "strict-transport-security" not in h:
        out.append(build_finding("HSTS-MISSING", cfg.root_path, "GET",
                                 "No Strict-Transport-Security header on HTTPS response", "possible"))
    banner = h.get("server", "") + " " + h.get("x-powered-by", "")
    if VERSION_RE.search(banner):
        out.append(build_finding("BANNER", cfg.root_path, "GET", f"Server/X-Powered-By: {banner.strip()}"))
    return out


def check_cors(c, cfg):
    evil = "https://evil.example"
    r = c.request("GET", cfg.root_path, headers={"Origin": evil})
    if r is None:
        return []
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == evil or acao == "*":
        return [build_finding("CORS-MISCONFIG", cfg.root_path, "GET",
                              f"Origin: {evil} -> Access-Control-Allow-Origin: {acao}; "
                              f"Allow-Credentials: {'true' if acac else 'not set'}")]
    return []


def check_verbose_errors(c, cfg, token=None):
    r = c.request("GET", cfg.error_probe_path, token=token)
    if r is not None and r.status_code >= 400 and STACK_PATTERNS.search(r.text or ""):
        m = STACK_PATTERNS.search(r.text)
        return [build_finding("ERROR-VERBOSE", cfg.error_probe_path, "GET",
                              f"HTTP {r.status_code}; response body contains internal detail matching: '{m.group(0)[:80]}'")]
    return []
