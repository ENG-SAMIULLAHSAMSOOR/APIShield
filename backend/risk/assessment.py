"""Shared assessment validity and coverage."""
import json
from backend.risk.scoring import risk_level, risk_score


def assessment_health(scan):
    try:
        records = json.loads(
            getattr(scan, "assessment_records", None) or "[]"
        )
    except (ValueError, TypeError):
        records = []

    if not isinstance(records, list):
        records = []

    statuses = [
        str(r.get("status", "")).upper()
        for r in records if isinstance(r, dict)
    ]

    executed = sum(
        s in ("DETECTED", "NOT_DETECTED")
        for s in statuses
    )

    valid = (
        scan.status == "completed"
        and executed > 0
        and all(
            s in ("DETECTED", "NOT_DETECTED", "SKIPPED")
            for s in statuses
        )
    )

    return {
        "valid": valid,
        "executed": executed,
        "errors": statuses.count("ERROR"),
        "skipped": statuses.count("SKIPPED"),
        "inconclusive": statuses.count("INCONCLUSIVE"),
        "coverage": round(
            100 * executed / len(statuses), 1
        ) if statuses else 0,
    }


def assessment_score(scan):
    if not assessment_health(scan)["valid"]:
        return None

    return risk_score([f.severity for f in scan.findings])


def assessment_risk(scan):
    severities = [f.severity for f in scan.findings]

    if severities:
        return risk_level(severities)

    if not assessment_health(scan)["valid"]:
        return "unknown"

    return "none"
