import csv
import io
import json
import os
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from backend.database import (
    MAX_EVIDENCE_LENGTH,
    MAX_SCAN_LOG_LENGTH,
    SessionLocal,
    as_utc,
    get_db,
    sanitize_persisted_text,
)
from backend.models import Finding, Scan, Target, User
from backend.reports.pdf_report import build_pdf
from backend.risk.activity import build_activity
from backend.risk.assessment import assessment_health, assessment_score, assessment_risk
from backend.risk.graph import build_graph
from backend.risk.stats import build_stats
from backend.risk.scoring import SEVERITY_ORDER, risk_level, risk_score
from backend.scanner.config import ScanConfig
from backend.scanner.engine import run_scan
from backend.scanner.validators import (
    TargetNotAllowed,
    validate_target_url,
    validate_path,
)
from backend.schemas import ScanCreate, ScanDetail, ScanSummary
from backend.security import require_user
from backend.cloud_security import require_isolated_scanner
from backend.deployment import is_interactive

router = APIRouter(prefix="/api")


def _counts(findings):
    c = Counter(f.severity for f in findings)
    return {k: c.get(k, 0) for k in reversed(SEVERITY_ORDER)}


def _summary(scan: Scan) -> dict:
    sev = [f.severity for f in scan.findings]
    return dict(id=scan.id, name=scan.name, target_url=scan.target.url, status=scan.status,
                created_at=as_utc(scan.created_at), started_at=as_utc(scan.started_at), finished_at=as_utc(scan.finished_at),
                requests_made=scan.requests_made or 0, error=scan.error, counts=_counts(scan.findings),
                risk_level=assessment_risk(scan), risk_score=assessment_score(scan),
                assessment_health=assessment_health(scan))


def _get_scan(db: Session, scan_id: int, user: User = None) -> Scan:
    query = db.query(Scan).options(joinedload(Scan.findings), joinedload(Scan.target)).filter(Scan.id == scan_id)
    if isinstance(user, User):
        query = query.filter(Scan.user_id == user.id)
    scan = query.first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


def assessment_data(scan):
    try:
        data = json.loads(
            getattr(scan, "assessment_records", None) or "[]"
        )
        return data if isinstance(data, list) else []
    except (TypeError, ValueError):
        return []


def serialize_assessments(records, secrets=()):
    output = []

    allowed_statuses = {
        "DETECTED", "NOT_DETECTED", "INCONCLUSIVE",
        "ERROR", "SKIPPED"
    }

    for record in records[:100]:
        status = record.get("status")

        item = {
            "check": sanitize_persisted_text(
                str(record.get("check", "")), secrets
            )[:80],
            "status": status if status in allowed_statuses
                      else "INCONCLUSIVE",
            "requests": max(0, int(record.get("requests", 0))),
        }

        from backend.risk.catalog import CATALOG

        item["finding_ids"] = [
            finding_id
            for finding_id in record.get("finding_ids", [])
            if isinstance(finding_id, str)
            and finding_id in CATALOG
        ]

        assessment = record.get("assessment")

        if isinstance(assessment, dict):
            evidence = {}

            for key in (
                "valid_token_status",
                "anonymous_status",
                "malformed_token_status",
                "signature_status",
                "ordinary_identity_status",
                "admin_identity_status",
                "admin_control_status",
                "ordinary_access_status",
            ):
                value = assessment.get(key)

                if type(value) is int and 100 <= value <= 599:
                    evidence[key] = value

            control = assessment.get("signature_control")

            if control in ("PASSED", "REVIEW_REQUIRED"):
                evidence["signature_control"] = control

            role_control = assessment.get("role_control")
            if role_control in allowed_statuses:
                evidence["role_control"] = role_control
            item["assessment"] = evidence

        output.append(item)

    return json.dumps(output)


def execute_scan(scan_id: int, cfg_dict: dict):
    """Runs in a background task with its own DB session. Test-account passwords live only in memory."""
    require_isolated_scanner()
    if os.getenv("APISHIELD_CLOUD_MODE", "0") != "0":
        raise RuntimeError("Scanner execution is disabled in cloud mode.")

    db = SessionLocal()
    secret_keys = ("password", "token", "api_key", "secret")
    secrets = [
        value for key, value in cfg_dict.items()
        if any(secret_key in key.lower() for secret_key in secret_keys)
    ]
    secrets.extend((os.getenv("ZAP_API_KEY"), os.getenv("APISHIELD_API_KEY")))
    try:
        scan = db.get(Scan, scan_id)
        scan.status, scan.started_at = "running", datetime.now(timezone.utc)
        db.commit()
        try:
            res = run_scan(ScanConfig.from_dict(cfg_dict))
            for f in res.findings:
                finding = {
                    key: sanitize_persisted_text(value, secrets) if isinstance(value, str) else value
                    for key, value in f.dict().items()
                }
                finding["evidence"] = finding["evidence"][:MAX_EVIDENCE_LENGTH]
                db.add(Finding(scan_id=scan_id, **finding))
            log_text = sanitize_persisted_text("\n".join(res.logs), secrets)
            scan.log = log_text[:MAX_SCAN_LOG_LENGTH]
            scan.assessment_records = serialize_assessments(
                res.check_records, secrets
            )
            scan.requests_made, scan.status = res.requests_made, "completed"
        except Exception as e:
            error = sanitize_persisted_text(f"{type(e).__name__}: {e}", secrets)
            scan.status, scan.error = "failed", error[:500]
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


def validate_advanced_options(options, url):
    import ipaddress
    from urllib.parse import urlsplit

    def reject(message):
        raise HTTPException(422, message)

    from dataclasses import fields

    allowed_options = {
        field.name for field in fields(ScanConfig)
    } - {
        "base_url", "username", "password",
        "username2", "password2", "use_zap"
    }

    if set(options) - allowed_options:
        reject("Unsupported scanner configuration option")

    if "verify_ownership" in options:
        if type(options["verify_ownership"]) is not bool:
            reject("Ownership verification must be a boolean")

    for key in ("identity_path", "admin_path"):
        if key not in options:
            continue

        path = options[key]

        if not isinstance(path, str) or not 1 <= len(path) <= 300:
            reject("Invalid authorization endpoint")

        if any(char in path for char in ("?", "#", "{", "}")):
            reject("Authorization endpoint must be a plain path")

        try:
            validate_path(path)
        except TargetNotAllowed:
            reject("Invalid authorization endpoint")

    from string import Formatter
    for key in ("login_path", "root_path", "error_probe_path"):
        if key in options:
            path = options[key]
            if not isinstance(path, str) or not 1 <= len(path) <= 300:
                reject("Invalid scanner path")
            try:
                validate_path(path)
            except TargetNotAllowed:
                reject("Invalid scanner path")
    if "protected_paths" in options:
        paths = options["protected_paths"]
        if not isinstance(paths, list) or not 1 <= len(paths) <= 20:
            reject("Invalid protected paths")
        for path in paths:
            if not isinstance(path, str) or not 1 <= len(path) <= 300:
                reject("Invalid protected path")
            try:
                validate_path(path)
            except TargetNotAllowed:
                reject("Invalid protected path")
    for key in ("resource_template", "user_path_template"):
        if key in options:
            template = options[key]
            if not isinstance(template, str) or len(template) > 300:
                reject("Invalid resource template")
            try:
                fields = [(name, spec, conv) for _, name, spec, conv in Formatter().parse(template) if name is not None]
                if fields != [("id", "", None)]:
                    reject("Resource template requires one plain id placeholder")
                validate_path(template.format(id="test-id"))
            except (ValueError, KeyError, IndexError):
                reject("Invalid resource template")
    for key in ("user1_resource_id", "user2_resource_id", "user1_id"):
        if key in options:
            value = options[key]
            import re
            if type(value) not in (int, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", str(value)):
                reject("Invalid resource identifier")
    for key in ("login_identifier_field", "login_token_field"):
        if key in options:
            import re
            value = options[key]
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", value):
                reject("Invalid authentication field")
    properties = options.get("forbidden_properties", [])

    if not isinstance(properties, list) or len(properties) > 50:
        reject("Forbidden properties must be a list of up to 50 names")

    if any(
        not isinstance(item, str)
        or not item.strip()
        or len(item) > 100
        or any(ord(char) < 32 for char in item)
        for item in properties
    ):
        reject("Invalid forbidden property name")

    username = options.get("admin_username")
    password = options.get("admin_password")

    if username is not None:
        if not isinstance(username, str) or not 1 <= len(username) <= 100:
            reject("Invalid administrator username")

    if password is not None:
        if not isinstance(password, str) or not 1 <= len(password) <= 200:
            reject("Invalid administrator password")

    if bool(username) != bool(password):
        reject("Supply both administrator control credentials")

    if username and password:
        host = urlsplit(url).hostname

        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host == "localhost"

        if not local:
            reject("Administrator controls require a loopback target")

    for key, lower, upper in (
        ("max_requests", 1, 150),
        ("rate_limit_probe", 1, 25),
        ("timeout", 1, 30),
    ):
        if key not in options:
            continue

        value = options[key]

        allowed_types = (
            (int, float) if key == "timeout" else (int,)
        )

        if type(value) not in allowed_types or not lower <= value <= upper:
            reject("Invalid scanner request or timeout limit")


@router.post("/scans", response_model=ScanSummary, status_code=201)
def create_scan(body: ScanCreate, bg: BackgroundTasks, db: Session = Depends(get_db), user: User = Depends(require_user)):
    if os.getenv("APISHIELD_CLOUD_MODE", "0") != "0":
        raise HTTPException(
            status_code=403,
            detail="Live scanning is disabled in the public cloud demo."
        )

    if is_interactive():
        raise HTTPException(503, "Isolated scanner is not ready.")

    if not body.authorized:
        raise HTTPException(422, "You must confirm you are authorized to test this target")
    try:
        url = validate_target_url(body.base_url)
    except TargetNotAllowed as e:
        raise HTTPException(400, str(e))
    validate_advanced_options(body.options, url)

    target = db.query(Target).filter(Target.url == url, Target.user_id == user.id).first() or Target(url=url, user_id=user.id)
    db.add(target)
    db.flush()
    scan = Scan(name=body.name or f"Scan of {url}", target_id=target.id, status="queued", user_id=user.id)
    db.add(scan)
    db.commit()
    cfg = {**body.options, "base_url": url, "username": body.username, "password": body.password,
           "username2": body.username2, "password2": body.password2, "use_zap": body.use_zap}
    bg.add_task(execute_scan, scan.id, cfg)
    return _summary(_get_scan(db, scan.id))


@router.get("/scans", response_model=list[ScanSummary])
def list_scans(q: str = Query(None, max_length=100), status: str = Query(None, pattern="^(queued|running|completed|failed)$"),
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
               db: Session = Depends(get_db), user: User = Depends(require_user)):
    query = db.query(Scan).options(joinedload(Scan.findings), joinedload(Scan.target)).order_by(Scan.id.desc())
    if isinstance(user, User):
        query = query.filter(Scan.user_id == user.id)
    if status:
        query = query.filter(Scan.status == status)
    if q:
        pattern = f"%{q}%"
        query = query.join(Scan.target).filter(or_(Scan.name.ilike(pattern), Target.url.ilike(pattern)))
    scans = query.offset(offset).limit(limit).all()
    return [_summary(scan) for scan in scans]


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def scan_detail(scan_id: int, db: Session = Depends(get_db), user: User = Depends(require_user)):
    s = _get_scan(db, scan_id, user)
    order = {k: i for i, k in enumerate(reversed(SEVERITY_ORDER))}
    findings = sorted(s.findings, key=lambda f: (order.get(f.severity, 9), f.title))
    return {
        **_summary(s),
        "log": s.log or "",
        "findings": findings,
        "assessment_records": assessment_data(s)
    }


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(require_user)):
    db.delete(_get_scan(db, scan_id, user))
    db.commit()


@router.get("/scans/{scan_id}/report.pdf")
def report_pdf(scan_id: int, db: Session = Depends(get_db), user: User = Depends(require_user)):
    s = _get_scan(db, scan_id, user)
    if s.status != "completed":
        raise HTTPException(409, "Report is available once the scan has completed")
    order = {k: i for i, k in enumerate(reversed(SEVERITY_ORDER))}
    fs = sorted(s.findings, key=lambda f: order.get(f.severity, 9))
    sev = [f.severity for f in fs]
    if assessment_score(s) is None:
        raise HTTPException(409, "Assessment incomplete. Download JSON evidence or rerun the assessment.")
    pdf = build_pdf(s, fs, _counts(fs), assessment_risk(s), assessment_score(s))
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="apishield-scan-{s.id}.pdf"'})


@router.get("/scans/{scan_id}/export.{fmt}")
def export(scan_id: int, fmt: str, db: Session = Depends(get_db), user: User = Depends(require_user)):
    if fmt not in ("json", "csv"):
        raise HTTPException(404, "Unsupported format")
    s = _get_scan(db, scan_id, user)
    cols = ["check_id", "severity", "confidence", "cvss_score", "owasp_id", "title", "method", "endpoint", "evidence", "remediation"]
    rows = [{c: getattr(f, c) for c in cols} for f in s.findings]
    if fmt == "json":
        return Response(json.dumps({
            "scan": s.name,
            "scan_id": s.id,
            "target": s.target.url,
            "status": s.status,
            "requests_made": s.requests_made or 0,
            "created_at": as_utc(s.created_at).isoformat() if s.created_at else None,
            "finished_at": as_utc(s.finished_at).isoformat() if s.finished_at else None,
            "findings": rows,
            "assessment_records": assessment_data(s)
        }, indent=2),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="apishield-scan-{s.id}.json"'})
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=cols)
    w.writeheader()
    for r in rows:   # neutralise spreadsheet formula injection
        w.writerow({k: ("'" + str(v) if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in r.items()})
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="apishield-scan-{s.id}.csv"'})


@router.get("/stats")
def stats(db: Session = Depends(get_db), user: User = Depends(require_user)):
    scans = db.query(Scan).options(joinedload(Scan.findings), joinedload(Scan.target)).filter(Scan.user_id == user.id).order_by(Scan.id.desc()).all()
    return build_stats(scans)


@router.get("/activity")
def activity(db: Session = Depends(get_db), user: User = Depends(require_user)):
    scans = db.query(Scan).options(joinedload(Scan.findings), joinedload(Scan.target)).filter(Scan.user_id == user.id).order_by(Scan.id.desc()).all()
    return build_activity(scans)


@router.get("/graph")
def graph(db: Session = Depends(get_db), user: User = Depends(require_user)):
    scans = db.query(Scan).options(joinedload(Scan.findings), joinedload(Scan.target)).filter(Scan.user_id == user.id).order_by(Scan.id.desc()).all()
    return build_graph(scans)
