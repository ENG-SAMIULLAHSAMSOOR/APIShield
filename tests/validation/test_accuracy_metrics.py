import csv
import threading
from pathlib import Path

from backend.scanner.engine import run_scan
from backend.scanner.config import ScanConfig
from lab.lab_api import make_server

EXPECTED_VULNERABLE = {
    "AUTH-MISSING", "BOLA", "BOPLA-EXPOSURE",
    "BFLA", "RATE-LIMIT", "CORS-MISCONFIG",
    "ERROR-VERBOSE", "BANNER", "HEADERS-MISSING",
}

def start_lab(mode):
    server = make_server(mode)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"

def scan_config(url):
    return ScanConfig(
        base_url=url,
        username="labuser1",
        password="labuser1-test123",
        username2="labuser2",
        password2="labuser2-test123",
    )

def test_accuracy_metrics():
    vulnerable_server, vulnerable_url = start_lab("vulnerable")
    fixed_server, fixed_url = start_lab("fixed")

    try:
        vulnerable = run_scan(scan_config(vulnerable_url))
        fixed = run_scan(scan_config(fixed_url))

        vulnerable_ids = {f.check_id for f in vulnerable.findings}
        fixed_ids = {f.check_id for f in fixed.findings}

        tp = len(vulnerable_ids & EXPECTED_VULNERABLE)
        fn = len(EXPECTED_VULNERABLE - vulnerable_ids)
        fp = len(fixed_ids) + len(vulnerable_ids - EXPECTED_VULNERABLE)

        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

        print("\n=== APISHIELD ACCURACY EVALUATION ===")
        print(f"True Positives: {tp}")
        print(f"False Positives: {fp}")
        print(f"False Negatives: {fn}")
        print(f"Precision: {precision:.2%}")
        print(f"Recall: {recall:.2%}")
        print(f"F1-score: {f1:.2%}")

        output = Path("reports/accuracy_metrics.csv")
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["TP", "FP", "FN", "Precision", "Recall", "F1"])
            writer.writerow([tp, fp, fn, precision, recall, f1])

        assert tp + fn == len(EXPECTED_VULNERABLE)
        assert tp == len(EXPECTED_VULNERABLE), 'Expected findings were missed'
        assert fn == 0, 'False negatives detected'
        assert fp == 0, 'False positives detected'

    finally:
        vulnerable_server.shutdown()
        fixed_server.shutdown()
        vulnerable_server.server_close()
        fixed_server.server_close()
