from dataclasses import dataclass, asdict
from typing import Optional

from backend.risk.catalog import CATALOG, OWASP_2023
from backend.risk.scoring import cvss_base, severity_from_score, cap_severity


@dataclass
class Finding:
    check_id: str
    title: str
    owasp_id: str
    owasp_name: str
    severity: str
    confidence: str            # "confirmed" | "possible"
    cvss_vector: Optional[str]
    cvss_score: Optional[float]
    endpoint: str
    method: str
    description: str
    evidence: str
    remediation: str

    def dict(self):
        return asdict(self)


def build_finding(check_id: str, endpoint: str, method: str, evidence: str,
                  confidence: str = "confirmed") -> Finding:
    c = CATALOG[check_id]
    vector, score = None, None
    if confidence == "confirmed" and c["vector"]:
        vector = c["vector"]
        score = cvss_base(vector)
        severity = severity_from_score(score)
    else:
        severity = cap_severity(c["base_severity"], "medium")
        confidence = "possible" if confidence != "confirmed" else "confirmed"
    return Finding(check_id, c["title"], c["owasp"], OWASP_2023[c["owasp"]], severity, confidence,
                   vector, score, endpoint, method, c["description"], evidence[:1200], c["remediation"])
