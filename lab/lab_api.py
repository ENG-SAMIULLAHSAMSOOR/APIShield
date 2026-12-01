#!/usr/bin/env python3
"""
APIShield Lab — a deliberately vulnerable API for LOCAL testing only.

    python lab/lab_api.py --mode vulnerable --port 8001
    python lab/lab_api.py --mode fixed      --port 8002

"vulnerable" contains known weaknesses (the answer key for the scanner).
"fixed" is the same API with each weakness remediated, so you can prove the
scanner reports problems when they exist AND stays quiet when they don't.
Binds to 127.0.0.1 only. Standard library only.
"""
import argparse
import json
import re
import secrets
import time
import traceback
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    1: {"id": 1, "username": "labuser1", "password": "labuser1-test123", "role": "user",
        "email": "labuser1@example.test", "ssn": "111-22-3333", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
    2: {"id": 2, "username": "labuser2", "password": "labuser2-test123", "role": "user",
        "email": "labuser2@example.test", "ssn": "444-55-6666", "password_hash": "e10adc3949ba59abbe56e057f20f883e"},
    3: {"id": 3, "username": "admin", "password": "admin123", "role": "admin",
        "email": "admin@example.test", "ssn": "777-88-9999", "password_hash": "0192023a7bbd73250516f069df18b500"},
}
ORDERS = {
    1: {"id": 1, "owner_id": 1, "item": "Laptop", "total": 1200},
    2: {"id": 2, "owner_id": 2, "item": "Phone", "total": 800},
    3: {"id": 3, "owner_id": 1, "item": "Monitor", "total": 300},
}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}
ALLOWED_ORIGIN = "http://localhost:3000"


class LabHandler(BaseHTTPRequestHandler):
    @property
    def secure(self):
        return self.server.mode == "fixed"

    def version_string(self):
        return "api" if self.secure else "ApiLab/1.0 Python/3.12.3"

    def log_message(self, *a):  # keep console quiet
        pass

    # ---- helpers -------------------------------------------------------
    def _send(self, status, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        origin = self.headers.get("Origin")
        if origin:
            if not self.secure:  # VULN: reflects any origin with credentials
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            elif origin == ALLOWED_ORIGIN:
                self.send_header("Access-Control-Allow-Origin", origin)
        if self.secure:
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _user(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            uid = self.server.tokens.get(h[7:])
            return USERS.get(uid)
        return None

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    # ---- routing -------------------------------------------------------
    def do_OPTIONS(self):
        self._send(204, {})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _route(self, method):
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path == "/" and method == "GET":
            return self._send(200, {"service": "apishield-lab", "mode": self.server.mode, "status": "ok"})
        if path == "/health" and method == "GET":
            return self._send(200, {"service": "apishield-lab", "status": "ok"})
        if path == "/api/login" and method == "POST":
            return self._login()
        if path == "/api/users/me" and method == "GET":
            return self._me()
        if path == "/api/admin/users" and method == "GET":
            return self._admin()
        m = re.fullmatch(r"/api/users/([^/]+)", path)
        if m and method == "GET":
            return self._user_by_id(m.group(1))
        m = re.fullmatch(r"/api/orders/([^/]+)", path)
        if m and method == "GET":
            return self._order(m.group(1))
        self._send(404, {"error": "not found"})

    # ---- endpoints -----------------------------------------------------
    def _login(self):
        if self.secure:  # FIX: rate limit — 10 attempts / 60 s per client
            ip, now = self.client_address[0], time.time()
            q = self.server.hits[ip]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= 10:
                return self._send(429, {"error": "too many attempts"}, {"Retry-After": "60"})
            q.append(now)
        b = self._json_body()
        for u in USERS.values():
            if u["username"] == b.get("username") and u["password"] == b.get("password"):
                tok = secrets.token_hex(16)
                self.server.tokens[tok] = u["id"]
                return self._send(200, {"token": tok})
        self._send(401, {"error": "invalid credentials"})

    def _me(self):
        u = self._user()
        if not u:
            if self.secure:  # FIX
                return self._send(401, {"error": "authentication required"})
            return self._send(200, {"username": "guest", "role": "anonymous"})  # VULN
        self._send(200, {"id": u["id"], "username": u["username"], "role": u["role"]})

    def _user_by_id(self, raw):
        u = self._user()
        if not u:
            return self._send(401, {"error": "authentication required"})
        try:
            uid = int(raw)
        except ValueError:
            return self._send(400, {"error": "invalid id"})
        target = USERS.get(uid)
        if not target:
            return self._send(404, {"error": "not found"})
        if self.secure:  # FIX: ownership + field filtering
            if u["id"] != uid and u["role"] != "admin":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {k: target[k] for k in ("id", "username", "email")})
        rec = dict(target)  # VULN: returns every field incl. secrets
        rec.pop("password", None)
        self._send(200, rec)

    def _order(self, raw):
        try:
            oid = int(raw)
        except ValueError:
            if self.secure:  # FIX: generic error
                return self._send(400, {"error": "invalid id"})
            try:  # VULN: leaks a stack trace
                int(raw)
            except Exception:
                return self._send(500, {"error": "internal error", "trace": traceback.format_exc()})
        u = self._user()
        if not u:
            return self._send(401, {"error": "authentication required"})
        o = ORDERS.get(oid)
        if not o:
            return self._send(404, {"error": "not found"})
        if self.secure and o["owner_id"] != u["id"] and u["role"] != "admin":
            return self._send(404, {"error": "not found"})  # FIX: object-level authorization
        self._send(200, o)

    def _admin(self):
        u = self._user()
        if not u:
            return self._send(401, {"error": "authentication required"})
        if self.secure and u["role"] != "admin":  # FIX: function-level authorization
            return self._send(403, {"error": "forbidden"})
        self._send(200, {"users": [{"id": x["id"], "username": x["username"], "role": x["role"]} for x in USERS.values()]})


def make_server(mode="vulnerable", host="127.0.0.1", port=0):
    assert host in ("127.0.0.1", "localhost", "::1"), "lab binds to loopback only"
    srv = ThreadingHTTPServer((host, port), LabHandler)
    srv.mode = mode
    srv.tokens = {}
    srv.hits = defaultdict(deque)
    return srv


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "fixed"], default="vulnerable")
    ap.add_argument("--port", type=int, default=8001)
    a = ap.parse_args()
    s = make_server(a.mode, "127.0.0.1", a.port)
    print(f"APIShield Lab [{a.mode}] on http://127.0.0.1:{a.port}  (Ctrl+C to stop)")
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
