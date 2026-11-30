"""Target validation: the SSRF / unauthorized-scanning guard.

Default policy: only loopback addresses (127.0.0.0/8, ::1) may be scanned.
Operators may explicitly allow extra hostnames they own via the environment variable
APISHIELD_ALLOWED_HOSTS="staging.example.com,api.internal.test". Link-local
(cloud metadata, 169.254.0.0/16), multicast and unspecified addresses are ALWAYS blocked.
"""
import ipaddress
import os
import socket
from urllib.parse import urlsplit


class TargetNotAllowed(ValueError):
    pass


def _extra_hosts():
    return {h.strip().lower() for h in os.getenv("APISHIELD_ALLOWED_HOSTS", "").split(",") if h.strip()}


def _resolve(host: str):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise TargetNotAllowed(f"Host '{host}' could not be resolved") from e
    return {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}


def validate_target_url(url: str) -> str:
    """Return a normalized base URL (scheme://host[:port][/base]) or raise TargetNotAllowed."""
    if not url or len(url) > 2048:
        raise TargetNotAllowed("URL is empty or too long")
    p = urlsplit(url.strip())
    if p.scheme not in ("http", "https"):
        raise TargetNotAllowed("Only http and https URLs are allowed")
    if p.username or p.password:
        raise TargetNotAllowed("URLs with embedded credentials are not allowed")
    if not p.hostname:
        raise TargetNotAllowed("URL has no host")
    try:
        p.port  # raises ValueError on bad port
    except ValueError as e:
        raise TargetNotAllowed("Invalid port") from e
    host = p.hostname.lower()
    ips = _resolve(host)
    for ip in ips:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise TargetNotAllowed(f"Address {ip} is blocked (link-local/multicast/unspecified)")
    if host not in _extra_hosts() and not all(ip.is_loopback for ip in ips):
        raise TargetNotAllowed(
            "Target is not on the allow-list. Only loopback (127.0.0.1 / localhost) targets are scanned by default; "
            "add hosts you are authorized to test to APISHIELD_ALLOWED_HOSTS.")
    base = f"{p.scheme}://{p.netloc}{p.path.rstrip('/')}"
    return base


def validate_path(path: str) -> str:
    if not path.startswith("/") or path.startswith("//") or "://" in path or "\\" in path or "\n" in path or "\r" in path:
        raise TargetNotAllowed(f"Illegal request path: {path!r}")
    return path
