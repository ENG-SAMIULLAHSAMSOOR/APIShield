"""Scan orchestration: runs checks, normalizes and de-duplicates findings."""
from dataclasses import dataclass, field
from typing import List

from backend.risk.scoring import SEVERITY_ORDER
from backend.scanner.client import ScanClient, RequestBudgetExceeded
from backend.scanner.config import ScanConfig
from backend.scanner import http_checks, auth_checks
from backend.scanner.findings import Finding
from backend.scanner.outcomes import negative_verified
from backend.scanner.zap_integration import run_zap


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    logs: List[str] = field(default_factory=list)
    requests_made: int = 0
    check_records: List[dict] = field(default_factory=list)
    request_records: List[dict] = field(default_factory=list)


def dedupe(findings):
    seen, out = {}, []
    for f in findings:
        k = (f.check_id, f.endpoint, f.method)
        if k not in seen:
            seen[k] = f
            out.append(f)
        elif (
            f.confidence == "confirmed"
            and seen[k].confidence != "confirmed"
        ):
            previous = seen[k]
            out[out.index(previous)] = f
            seen[k] = f
    out.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.title))
    return out


def run_scan(cfg: ScanConfig) -> ScanResult:
    res = ScanResult()
    log = lambda m: res.logs.append(m)
    client = ScanClient(cfg.base_url, cfg.max_requests, cfg.timeout, log)   # raises TargetNotAllowed
    log(f"Scan started for {client.base_url} (request budget {cfg.max_requests})")

    def safe(name, fn, *a):
        before = len(client.request_records)
        status = "INCONCLUSIVE"
        findings = []
        error = None

        try:
            findings = fn(*a)
            records = client.request_records[before:]

            if any(r["outcome"] == "ERROR" for r in records):
                status = "ERROR"
            elif findings:
                status = "DETECTED"
            elif negative_verified(name, records, cfg):
                status = "NOT_DETECTED"
            else:
                status = "INCONCLUSIVE"

        except RequestBudgetExceeded as e:
            status = "ERROR"
            error = str(e)
            log(f"{name}: {e}")

        except Exception as e:
            status = "ERROR"
            error = type(e).__name__
            log(f"{name}: internal error {type(e).__name__}: {e}")

        res.check_records.append({
            "check": name,
            "status": status,
            "finding_ids": sorted({f.check_id for f in findings}),
            "requests": len(client.request_records) - before,
            "error": error
        })

        return findings

    def skipped(name, reason):
        res.check_records.append({
            "check": name,
            "status": "SKIPPED",
            "finding_ids": [],
            "requests": 0,
            "error": None,
            "reason": reason
        })

    found = []
    t1 = t2 = None
    if cfg.username and cfg.password:
        t1 = auth_checks.login(client, cfg, cfg.username, cfg.password)
        log("User 1 login " + ("succeeded" if t1 else "FAILED"))
    if cfg.username2 and cfg.password2:
        t2 = auth_checks.login(client, cfg, cfg.username2, cfg.password2)
        log("User 2 login " + ("succeeded" if t2 else "FAILED"))

    login_requests = len(client.request_records)
    if login_requests:
        res.check_records.append({
            "check": "test-account-login",
            "assessment_type": "authentication_control",
            "authentication_result": (
                "SUCCESSFUL"
                if (not cfg.username or t1)
                and (not cfg.username2 or t2)
                and not any(
                    r.get("outcome") == "ERROR"
                    for r in client.request_records
                )
                else "UNSUCCESSFUL_OR_INCONCLUSIVE"
            ),
            "status": "ERROR" if any(r.get("outcome") == "ERROR" for r in client.request_records) else (
                "NOT_DETECTED" if (not cfg.username or t1) and (not cfg.username2 or t2) else "INCONCLUSIVE"
            ),
            "finding_ids": [], "requests": login_requests, "error": None,
        })

    found += safe("headers", http_checks.check_headers_and_banner, client, cfg)
    found += safe("cors", http_checks.check_cors, client, cfg)
    found += safe("errors", http_checks.check_verbose_errors, client, cfg, t1)
    found += safe("auth-missing", auth_checks.check_unauthenticated, client, cfg, t1)
    if t1:
        found += safe("data-exposure", auth_checks.check_data_exposure, client, cfg, t1)
        if cfg.admin_username and cfg.admin_password:
            before = len(client.request_records)
            role_findings = []

            try:
                status, role_findings = auth_checks.assess_bfla_roles(
                    client, cfg, t1
                )

                records = client.request_records[before:]

                if any(r.get("outcome") == "ERROR" for r in records):
                    status = "ERROR"

                found.extend(role_findings)

            except Exception as exc:
                status = "ERROR"
                log("BFLA role assessment error: " + type(exc).__name__)

            res.check_records.append({
                "check": "bfla",
                "status": status,
                "finding_ids": [
                    finding.check_id for finding in role_findings
                ],
                "requests": len(client.request_records) - before,
                "error": None,
                "assessment": {
                    key: value for record in client.request_records[before:]
                    for key, value in record.get("role_assessment", {}).items()
                },
            })

        else:
            found += safe("bfla", auth_checks.check_bfla, client, cfg, t1)
    else:
        log("Authenticated checks skipped: no valid test account supplied")
        skipped("data-exposure", "No valid first test account")
        skipped("bfla", "No valid first test account")
    if t1 and t2:
        found += safe("bola", auth_checks.check_bola, client, cfg, t1, t2)
    else:
        log("BOLA check skipped: needs two valid test accounts")
        skipped("bola", "Two valid test accounts required")
    # Local JWT authentication control assessment
    from backend.scanner.jwt_checks import assess_jwt_controls

    if t1 and cfg.base_url.rstrip("/") == "http://127.0.0.1:8003":
        before = len(client.request_records)

        try:
            assessment = assess_jwt_controls(client, cfg, t1)
            status = assessment["status"]

            if status == "CONTROLS_PASSED":
                status = "NOT_DETECTED"

            jwt_findings = []

            if status == "DETECTED":
                from backend.scanner.findings import build_finding

                jwt_findings.append(build_finding(
                    "JWT-SIGNATURE",
                    cfg.protected_paths[0],
                    "GET",
                    "Local synthetic validation: matching protected "
                    "profile returned despite failed signature control.",
                    confidence="confirmed",
                ))

                found.extend(jwt_findings)

            res.check_records.append({
                "check": "jwt-auth-controls",
                "status": status,
                "finding_ids": [
                    finding.check_id for finding in jwt_findings
                ],
                "requests": len(client.request_records) - before,
                "error": None,
                "assessment": assessment
            })

            log("JWT authentication controls: " + status)

        except Exception as exc:
            res.check_records.append({
                "check": "jwt-auth-controls",
                "status": "ERROR",
                "finding_ids": [],
                "requests": len(client.request_records) - before,
                "error": type(exc).__name__
            })

    else:
        skipped(
            "jwt-auth-controls",
            "Dedicated local JWT lab and valid test account required"
        )

    if cfg.enable_rate_limit_testing:
        found += safe("rate-limit", auth_checks.check_rate_limit, client, cfg)
    else:
        skipped("rate-limit", "Disabled by cloud safety policy")   # last: it is the noisiest
    if cfg.use_zap:
        found += run_zap(client.base_url, log)

    res.findings = dedupe(found)
    res.requests_made = client.count
    res.request_records = list(client.request_records)
    log(f"Scan finished: {len(res.findings)} findings, {client.count} requests")
    return res
