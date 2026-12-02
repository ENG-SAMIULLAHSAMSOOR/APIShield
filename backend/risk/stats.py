"""Dashboard statistics (pure functions: no web framework needed, easy to test)."""
from collections import Counter
from backend.risk.assessment import assessment_health, assessment_score, assessment_risk

from backend.risk.catalog import CATALOG, OWASP_2023
from backend.risk.scoring import SEVERITY_ORDER, WEIGHTS, risk_level, risk_score

TESTED = {c["owasp"] for c in CATALOG.values()}
GRADES = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")]


def grade(score: int) -> str:
    return next((g for t, g in GRADES if score >= t), "F")


def sev_counts(findings) -> dict:
    c = Counter(f.severity for f in findings)
    return {k: c.get(k, 0) for k in reversed(SEVERITY_ORDER)}


def build_stats(scans) -> dict:
    """`scans` must be ordered newest first."""
    done = [s for s in scans if s.status == "completed"]
    latest = {}
    for s in done:                                  # newest completed scan per target = current posture
        latest.setdefault(s.target_id, s)
    current = [f for s in latest.values() for f in s.findings]
    titles = Counter(f.title for f in current)
    owasp = Counter(f.owasp_id for f in current)
    trend = []
    seen_targets = set()
    for scan in reversed(done[:12]):
        seen_targets.add(scan.target_id)
        trend.append({
            "id": scan.id,
            "name": scan.name,
            "score": assessment_score(scan),
            "targets": len(seen_targets),
            "open_findings": len(scan.findings),
            "confirmed": sum(1 for f in scan.findings if f.confidence == "confirmed"),
            **sev_counts(scan.findings),
        })
    target_rows = []
    for s in latest.values():
        sev = [f.severity for f in s.findings]
        target_rows.append({"scan_id": s.id, "url": s.target.url, "findings": len(sev),
                            "risk_level": assessment_risk(s), "score": assessment_score(s)})
    target_rows.sort(key=lambda t: (
        -SEVERITY_ORDER.index(t["risk_level"])
        if t["risk_level"] in SEVERITY_ORDER else 1,
        t["score"] if t["score"] is not None else 101,
        -t["findings"],
    ))
    posture = max(0, 100 - 2 * sum(WEIGHTS.get(f.severity, 0) for f in current))
    valid_targets = [s for s in latest.values() if assessment_health(s)["valid"]]
    posture_valid = bool(latest) and len(valid_targets) == len(latest)
    return {
        "valid_assessments": len(valid_targets),
        "incomplete_assessments": len(latest) - len(valid_targets),
        "total_scans": len(scans), "running": sum(1 for s in scans if s.status in ("queued", "running")),
        "targets": len(latest), "open_findings": len(current),
        "confirmed": sum(1 for f in current if f.confidence == "confirmed"),
        "severity": sev_counts(current),
        "critical_risks": sum(1 for f in current if f.severity == "critical"),
        "high_risks": sum(1 for f in current if f.severity == "high"),
        "secure_apis": sum(1 for s in valid_targets if not s.findings),
        "risk_level": risk_level([f.severity for f in current]) if current or posture_valid else "unknown",
        "posture": posture if posture_valid else None, "grade": grade(posture) if posture_valid else "N/A",
        "top_issues": [{"title": t, "count": n} for t, n in titles.most_common(6)],
        "owasp": [{"id": k, "name": v, "count": owasp.get(k, 0), "tested": k in TESTED} for k, v in OWASP_2023.items()],
        "trend": trend,
        "vulnerable_targets": target_rows[:5],
    }
