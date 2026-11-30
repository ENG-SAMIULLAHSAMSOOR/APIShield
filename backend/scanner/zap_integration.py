"""Optional OWASP ZAP integration (spider + passive alerts) via the ZAP REST API.

Start ZAP in daemon mode first, e.g.:
    zap.sh -daemon -port 8090 -config api.key=changeme
Then set ZAP_API_URL=http://127.0.0.1:8090 and ZAP_API_KEY=changeme and tick "Use OWASP ZAP" in the UI.
Only targets that already passed the allow-list are ever handed to ZAP.
"""
import os
import time
import requests

from backend.risk.scoring import cap_severity
from backend.scanner.findings import Finding

_RISK = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}


def run_zap(base_url: str, log, max_wait: int = 120):
    api = os.getenv("ZAP_API_URL")
    key = os.getenv("ZAP_API_KEY", "")
    if not api:
        log("ZAP skipped: ZAP_API_URL is not set")
        return []
    try:
        def call(path, **params):
            params["apikey"] = key
            r = requests.get(api + path, params=params, timeout=15)
            r.raise_for_status()
            return r.json()

        sid = call("/JSON/spider/action/scan/", url=base_url, maxChildren=30)["scan"]
        t0 = time.time()
        while time.time() - t0 < max_wait:
            if int(call("/JSON/spider/view/status/", scanId=sid)["status"]) >= 100:
                break
            time.sleep(2)
        time.sleep(2)  # let passive scanner drain
        alerts = call("/JSON/core/view/alerts/", baseurl=base_url, start=0, count=200)["alerts"]
    except Exception as e:  # ZAP down/misconfigured must never break the scan
        log(f"ZAP skipped: {type(e).__name__}: {e}")
        return []
    out = []
    for a in alerts:
        sev = cap_severity(_RISK.get(a.get("risk"), "info"), "medium")  # passive only => possible
        out.append(Finding(
            check_id=f"ZAP-{a.get('pluginId')}", title=a.get("alert", "ZAP alert"), owasp_id="—",
            owasp_name="Not mapped (ZAP alert)", severity=sev, confidence="possible", cvss_vector=None,
            cvss_score=None, endpoint=a.get("url", base_url)[:300].replace(base_url, "") or "/",
            method=a.get("method", "GET"), description=(a.get("description") or "")[:600],
            evidence=(a.get("evidence") or a.get("other") or "")[:300],
            remediation=(a.get("solution") or "See ZAP documentation for this alert.")[:600]))
    log(f"ZAP returned {len(out)} alerts")
    return out
