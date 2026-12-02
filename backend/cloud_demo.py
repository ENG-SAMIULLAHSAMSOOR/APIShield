import os
import json
from datetime import datetime, timezone, timedelta

from backend.database import SessionLocal
from backend.models import User, Target, Scan, Finding
from backend.security import hash_password


def initialize_demo():
    if os.getenv("APISHIELD_CLOUD_MODE") != "1":
        return

    password = os.environ.get("APISHIELD_DEMO_PASSWORD", "")
    if len(password) < 16:
        raise RuntimeError("Configure APISHIELD_DEMO_PASSWORD")

    with SessionLocal.begin() as db:

        db.query(User).filter(
            User.email != "demo@apishield.example"
        ).update(
            {User.is_active: False},
            synchronize_session=False
        )

        user = db.query(User).filter_by(
            email="demo@apishield.example"
        ).first()

        if user is None:
            user = User(
                email="demo@apishield.example",
                password_hash=hash_password(password),
                role="user",
                is_active=True
            )
            db.add(user)
            db.flush()

        samples = [
            ("API1", "Broken Object Level Authorization", "medium", "Object ownership bypass"),
            ("API2", "Broken Authentication", "medium", "Authentication enforcement"),
            ("API3", "Broken Object Property Level Authorization", "medium", "Sensitive property exposure"),
            ("API4", "Unrestricted Resource Consumption", "medium", "Insufficient rate limiting"),
            ("API5", "Broken Function Level Authorization", "medium", "Administrative access control"),
            ("API8", "Security Misconfiguration", "medium", "Permissive CORS"),
            ("API8", "Security Misconfiguration", "medium", "Verbose errors"),
            ("API8", "Security Misconfiguration", "low", "Missing security headers"),
            ("API8", "Security Misconfiguration", "low", "Server information disclosure")
        ]

        scenarios = [
            ("DEMO - Vulnerable Lab", "vulnerable", samples, 3),
            ("DEMO - Fixed Lab", "fixed", [], 2),
            ("DEMO - JWT Security Lab", "jwt", [samples[7]], 1)
        ]

        for name, host, findings, days in scenarios:
            if db.query(Scan).filter_by(
                user_id=user.id, name=name
            ).first():
                continue

            url = f"https://{host}.example.invalid"

            target = db.query(Target).filter_by(
                user_id=user.id, url=url
            ).first()

            if target is None:
                target = Target(url=url, user_id=user.id)
                db.add(target)
                db.flush()

            stamp = datetime.now(timezone.utc) - timedelta(days=days)

            scan = Scan(
                name=name,
                target_id=target.id,
                user_id=user.id,
                status="completed",
                created_at=stamp,
                started_at=stamp,
                finished_at=stamp + timedelta(seconds=5),
                requests_made=0,
                log="Synthetic demonstration. No live scan performed."
            )

            db.add(scan)
            db.flush()

            for index, item in enumerate(findings):
                api, category, severity, title = item

                db.add(Finding(
                    scan_id=scan.id,
                    check_id=f"demo_{api.lower()}_{index}",
                    title="[DEMO] " + title,
                    owasp_id=api,
                    owasp_name=category,
                    severity=severity,
                    confidence="confirmed",
                    cvss_score=5.3 if severity == "medium" else 3.1,
                    endpoint="/api/demo",
                    method="GET",
                    description="Synthetic demonstration only.",
                    evidence=json.dumps({"synthetic": True}),
                    remediation="Review and apply appropriate security controls."
                ))

    print("CLOUD DEMONSTRATION INITIALIZED")
