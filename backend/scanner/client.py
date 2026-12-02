"""Guarded HTTP client: allow-list on every request, timeouts, request budget, no redirects, logging."""
import time
import requests
from backend.deployment import is_interactive
from backend.cloud_policy import CLOUD_POLICY


class ResponseSizeExceeded(requests.RequestException):
    pass


def read_bounded_response(response, limit):
    with response:
        content = bytearray()

        for chunk in response.iter_content(chunk_size=8192):
            if len(content) + len(chunk) > limit:
                raise ResponseSizeExceeded(
                    "Response exceeded cloud safety limit"
                )

            content.extend(chunk)

        response._content = bytes(content)
        response._content_consumed = True

    return response


from backend.scanner.auth_checks import _sensitive_keys
from backend.scanner.http_checks import STACK_PATTERNS

from backend.scanner.validators import validate_target_url, validate_path


class RequestBudgetExceeded(RuntimeError):
    pass


class ScanClient:
    def __init__(self, base_url: str, max_requests: int = 150, timeout: float = 5.0, log=None):
        self.base_url = validate_target_url(base_url)
        self.max_requests = max_requests
        self.timeout = timeout
        self.count = 0
        self.request_records = []
        self._log = log or (lambda m: None)
        self.session = requests.Session()
        # Do not inherit proxy or netrc credentials.
        self.session.trust_env = False
        self.session.headers["User-Agent"] = "APIShield/1.0 (authorized-security-scan)"

    def log(self, msg: str):
        self._log(msg)

    def request(self, method: str, path: str, token: str = None, **kw):
        validate_path(path)
        validate_target_url(self.base_url)           # re-validate (guards DNS changes mid-scan)
        if self.count >= self.max_requests:
            raise RequestBudgetExceeded(f"Request limit of {self.max_requests} reached")
        headers = dict(kw.pop("headers", {}) or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.count += 1
        t0 = time.time()
        try:
            if is_interactive():
                kw.pop("stream", None)
                headers["Accept-Encoding"] = "identity"

                r = self.session.request(
                    method, self.base_url + path,
                    headers=headers,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                    **kw
                )

                r = read_bounded_response(
                    r, CLOUD_POLICY.max_response_bytes
                )
            else:
                r = self.session.request(
                    method, self.base_url + path,
                    headers=headers,
                    timeout=self.timeout,
                    allow_redirects=False,
                    **kw
                )
            self.log(f"{method} {path} -> {r.status_code} ({(time.time() - t0) * 1000:.0f} ms)")
            json_valid = False
            json_structure_valid = False
            json_nonempty = False
            sensitive_properties_detected = None

            try:
                payload = r.json()
                json_valid = True
                json_structure_valid = isinstance(payload, (dict, list))
                json_nonempty = json_structure_valid and bool(payload)

                if json_structure_valid and path != "/api/login":
                    sensitive_properties_detected = bool(
                        _sensitive_keys(payload)
                    )

            except (ValueError, RecursionError):
                pass

            stack_trace_detected = bool(
                STACK_PATTERNS.search(r.text or "")
            )

            self.request_records.append({
                "method": method,
                "path": path,
                "status_code": r.status_code,
                "security_headers": {
                    name: r.headers.get(name)
                    for name in (
                        "X-Content-Type-Options",
                        "X-Frame-Options",
                        "Content-Security-Policy",
                        "Cache-Control",
                        "Strict-Transport-Security",
                        "Access-Control-Allow-Origin",
                        "Access-Control-Allow-Credentials",
                        "Server",
                        "X-Powered-By"
                    )
                },
                "content_type": r.headers.get("Content-Type"),
                "response_size": len(r.content),
                "json_valid": json_valid,
                "json_structure_valid": json_structure_valid,
                "json_nonempty": json_nonempty,
                "sensitive_properties_detected": sensitive_properties_detected,
                "stack_trace_detected": stack_trace_detected,
                "outcome": "RESPONSE",
                "error": None
            })
            return r
        except requests.RequestException as e:
            self.log(f"{method} {path} -> ERROR {type(e).__name__}")
            self.request_records.append({
                "method": method,
                "path": path,
                "status_code": None,
                "outcome": "ERROR",
                "error": type(e).__name__
            })
            return None
