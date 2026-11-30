"""Build a recent activity stream from persisted scans and findings."""
from datetime import datetime, timezone

from backend.risk.scoring import SEVERITY_ORDER


def _event_time(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None, 0.0
    if not isinstance(value, datetime):
        return None, 0.0
    normalized = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return normalized.isoformat(), normalized.timestamp()


def build_activity(scans, limit: int = 30) -> list[dict]:
    """Return newest scan and finding events, using each scan's creation time."""
    events = []
    for scan in scans:
        target_url = scan.target.url
        timestamp, sort_time = _event_time(scan.created_at)
        scan_id = scan.id
        findings = list(scan.findings)
        severities = [finding.severity for finding in findings if finding.severity in SEVERITY_ORDER]
        severity = max(severities, key=SEVERITY_ORDER.index) if severities else None
        events.append({
            "id": f"scan-{scan_id}",
            "kind": "scan",
            "severity": severity,
            "title": f"Scan {scan.status}: {scan.name}",
            "target": target_url,
            "time": timestamp,
            "scan_id": scan_id,
            "_sort": (sort_time, scan_id, 0),
        })
        for finding in findings:
            events.append({
                "id": f"finding-{finding.id}",
                "kind": "finding",
                "severity": finding.severity,
                "title": finding.title,
                "target": target_url,
                "time": timestamp,
                "scan_id": scan_id,
                "_sort": (sort_time, scan_id, 1, getattr(finding, "id", 0)),
            })
    events.sort(key=lambda event: event["_sort"], reverse=True)
    selected = events[:max(0, min(limit, 30))]
    return [{key: value for key, value in event.items() if key != "_sort"} for event in selected]
