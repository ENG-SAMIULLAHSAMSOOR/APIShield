"""Dashboard statistics (pure functions: no web framework needed, easy to test)."""
from collections import Counter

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
            "score": risk_score([f.severity for f in scan.findings]),
            "targets": len(seen_targets),
            "open_findings": len(scan.findings),
            "confirmed": sum(1 for f in scan.findings if f.confidence == "confirmed"),
            **sev_counts(scan.findings),
        })
    target_rows = []
    for s in latest.values():
        sev = [f.severity for f in s.findings]
        target_rows.append({"scan_id": s.id, "url": s.target.url, "findings": len(sev),
                            "risk_level": risk_level(sev), "score": risk_score(sev)})
    target_rows.sort(key=lambda t: t["score"])
    posture = max(0, 100 - 2 * sum(WEIGHTS.get(f.severity, 0) for f in current))
    return {
        "total_scans": len(scans), "running": sum(1 for s in scans if s.status in ("queued", "running")),
        "targets": len(latest), "open_findings": len(current),
        "confirmed": sum(1 for f in current if f.confidence == "confirmed"),
        "severity": sev_counts(current),
        "critical_risks": sum(1 for f in current if f.severity == "critical"),
        "high_risks": sum(1 for f in current if f.severity == "high"),
        "secure_apis": sum(1 for target in target_rows if target["findings"] == 0),
        "risk_level": risk_level([f.severity for f in current]),
        "posture": posture, "grade": grade(posture),
        "top_issues": [{"title": t, "count": n} for t, n in titles.most_common(6)],
        "owasp": [{"id": k, "name": v, "count": owasp.get(k, 0), "tested": k in TESTED} for k, v in OWASP_2023.items()],
        "trend": trend,
        "vulnerable_targets": target_rows[:5],
    }
