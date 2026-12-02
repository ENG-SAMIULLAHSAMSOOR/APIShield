
import json
import subprocess
import sys
from datetime import datetime, timezone
from threading import Lock
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict

from backend.database import SessionLocal
from backend.models import Scan, Target, Finding
from backend.deployment import is_interactive
from backend.security import require_user
from backend.cloud_policy import CLOUD_POLICY
from backend.lab_quota import reserve_scan

router = APIRouter(
    prefix="/api/lab-scans",
    tags=["Interactive Laboratory"]
)

_lock = Lock()

class LabScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["vulnerable", "fixed"]

def utc_now():
    return datetime.now(timezone.utc)

@router.post("")
def create_lab_scan(
    body: LabScanRequest,
    user=Depends(require_user)
):
    if not is_interactive():
        raise HTTPException(403, "Interactive mode is disabled")

    if not _lock.acquire(blocking=False):
        raise HTTPException(429, "Another scan is running")

    try:
        user_id = int(user.id)

        try:
            allowed = reserve_scan(user_id)
        except Exception:
            raise HTTPException(503, "Scan quota service unavailable")

        if not allowed:
            raise HTTPException(429, "Daily scan limit reached")

        started = utc_now()

        try:
            process = subprocess.run(
                [sys.executable, "-m", "backend.lab_worker", body.mode],
                capture_output=True,
                text=True,
                timeout=CLOUD_POLICY.max_scan_seconds,
                check=True
            )

            result = json.loads(process.stdout)

        except subprocess.TimeoutExpired:
            raise HTTPException(504, "Scan deadline exceeded")
        except Exception:
            raise HTTPException(500, "Laboratory execution failed")

        target_url = (
            f"http://{body.mode}.laboratory.invalid"
        )

        try:
            with SessionLocal.begin() as db:

                target = db.query(Target).filter_by(
                    user_id=user_id,
                    url=target_url
                ).first()

                if target is None:
                    target = Target(
                        url=target_url,
                        user_id=user_id
                    )
                    db.add(target)
                    db.flush()

                scan = Scan(
                    name=f"LAB - {body.mode.capitalize()} API Assessment",
                    target_id=target.id,
                    user_id=user_id,
                    status="completed",
                    created_at=started,
                    started_at=started,
                    finished_at=utc_now(),
                    requests_made=result["requests_made"],
                    log=(
                        "Real HTTP security checks against a controlled "
                        "synthetic laboratory API. The displayed target "
                        "is a logical laboratory identifier. "
                        "External APIs were not tested. "
                        "Rate-limit testing is disabled."
                    ),
                    assessment_records=json.dumps(
                        result["check_records"]
                    )
                )

                db.add(scan)
                db.flush()

                scan_id = scan.id

                for finding in result["findings"]:
                    db.add(Finding(
                        scan_id=scan_id,
                        **finding
                    ))

        except Exception:
            raise HTTPException(500, "Scan result persistence failed")

        return {
            "scan_id": scan_id,
            "status": "completed",
            "mode": body.mode,
            "environment": "isolated-synthetic-lab",
            "requests_made": result["requests_made"],
            "findings": [
                {
                    "check_id": f["check_id"],
                    "title": f["title"],
                    "severity": f["severity"]
                }
                for f in result["findings"]
            ],
            "assessments": result["check_records"]
        }

    finally:
        _lock.release()
