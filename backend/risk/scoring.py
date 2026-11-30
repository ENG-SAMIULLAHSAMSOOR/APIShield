"""CVSS v3.1 base-score calculator and severity rules (FIRST specification)."""
import math

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    parts = vector.replace("CVSS:3.1/", "").split("/")
    m = dict(p.split(":") for p in parts)
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError(f"CVSS vector missing metric {k}")
    return m


def cvss_base(vector: str) -> float:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (_PR_C if changed else _PR_U)[m["PR"]]
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + expl) if changed else impact + expl
    return _roundup(min(total, 10))


def severity_from_score(score: float) -> str:
    if score == 0:
        return "info"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def cap_severity(sev: str, cap: str) -> str:
    return sev if SEVERITY_ORDER.index(sev) <= SEVERITY_ORDER.index(cap) else cap


WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}


def risk_level(severities) -> str:
    """Overall level = highest severity present."""
    present = [s for s in severities if s in SEVERITY_ORDER]
    if not present:
        return "none"
    return max(present, key=SEVERITY_ORDER.index)


def risk_score(severities) -> int:
    """0-100 posture score: 100 = nothing found. Weighted, floored at 0."""
    penalty = sum(WEIGHTS.get(s, 0) for s in severities)
    return max(0, 100 - penalty * 2)
