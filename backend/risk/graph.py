"""Build an attack-surface graph from each target's latest completed scan."""
from datetime import datetime, timezone

from backend.risk.catalog import OWASP_2023
from backend.risk.scoring import SEVERITY_ORDER


def _scan_order(scan):
    created_at = scan.created_at
    if isinstance(created_at, str):
        try:
            created_at = datetime.fromisoformat(created_at)
        except ValueError:
            created_at = None
    if not isinstance(created_at, datetime):
        return 0.0, scan.id
    normalized = created_at.replace(tzinfo=timezone.utc) if created_at.tzinfo is None else created_at.astimezone(timezone.utc)
    return normalized.timestamp(), scan.id


def _worst(severities):
    valid = [severity for severity in severities if severity in SEVERITY_ORDER]
    return max(valid, key=SEVERITY_ORDER.index) if valid else None


def build_graph(scans) -> dict:
    """Return target/category nodes and finding-count links based on current scans."""
    targets = {}
    latest = {}
    ordered = sorted(scans, key=_scan_order, reverse=True)
    for scan in ordered:
        target_id = scan.target_id
        target_url = scan.target.url
        targets.setdefault(target_id, {
            "id": f"target-{target_id}",
            "label": target_url,
            "url": target_url,
            "scan_id": scan.id,
            "findings": 0,
            "severity": None,
        })
        if scan.status == "completed":
            latest.setdefault(target_id, scan)

    category_counts = {}
    links_by_pair = {}
    for target_id, scan in latest.items():
        findings = list(scan.findings)
        target_severities = [finding.severity for finding in findings]
        targets[target_id].update({
            "scan_id": scan.id,
            "findings": len(findings),
            "severity": _worst(target_severities),
        })
        for finding in findings:
            category_id = finding.owasp_id
            if category_id not in OWASP_2023:
                continue
            category = category_counts.setdefault(category_id, {
                "owasp_id": category_id,
                "label": OWASP_2023[category_id],
                "name": OWASP_2023[category_id],
                "findings": 0,
                "severity": None,
            })
            category["findings"] += 1
            category["severity"] = _worst([category["severity"], finding.severity])
            pair = (target_id, category_id)
            link = links_by_pair.setdefault(pair, {
                "source": f"target-{target_id}",
                "target": f"category-{category_id}",
                "count": 0,
                "severity": None,
            })
            link["count"] += 1
            link["severity"] = _worst([link["severity"], finding.severity])

    return {
        "targets": list(targets.values()),
        "categories": [
            {"id": f"category-{key}", **category}
            for key, category in category_counts.items()
        ],
        "links": list(links_by_pair.values()),
    }
