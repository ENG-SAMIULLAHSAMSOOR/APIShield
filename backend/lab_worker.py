
import json
import sys
from backend.lab_runner import run_lab_scan
from backend.routes.scans import serialize_assessments
from backend.database import (
    sanitize_persisted_text,
    MAX_EVIDENCE_LENGTH
)

def main():
    if len(sys.argv) != 2:
        raise SystemExit(2)

    mode = sys.argv[1]

    if mode not in ("vulnerable", "fixed"):
        raise SystemExit(2)

    result = run_lab_scan(mode)

    secrets = (
        "labuser1-test123",
        "labuser2-test123",
        "admin123"
    )

    findings = []

    for item in result.findings:
        finding = {
            key: sanitize_persisted_text(value, secrets)
            if isinstance(value, str) else value
            for key, value in item.dict().items()
        }

        finding["evidence"] = finding["evidence"][:MAX_EVIDENCE_LENGTH]
        findings.append(finding)

    print(json.dumps({
        "requests_made": result.requests_made,
        "findings": findings,
        "check_records": json.loads(
            serialize_assessments(result.check_records, secrets)
        )
    }))

if __name__ == "__main__":
    main()
