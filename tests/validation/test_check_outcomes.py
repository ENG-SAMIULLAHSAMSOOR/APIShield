import threading
import pytest

from backend.scanner.engine import run_scan
from backend.scanner.config import ScanConfig
from backend.scanner.outcomes import negative_verified
from lab.lab_api import make_server


def test_missing_credentials():
    server = make_server("fixed")
    thread = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    thread.start()

    try:
        cfg = ScanConfig(
            base_url=f"http://127.0.0.1:{server.server_address[1]}"
        )

        result = run_scan(cfg)

        statuses = {
            r["check"]: r["status"]
            for r in result.check_records
        }

        assert statuses["data-exposure"] == "SKIPPED"
        assert statuses["bfla"] == "SKIPPED"
        assert statuses["bola"] == "SKIPPED"

    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_empty_evidence():
    assert negative_verified("bola", [], None) is False


def test_network_error():
    records = [
        {
            "outcome": "ERROR",
            "status_code": None
        }
    ]

    assert negative_verified("bola", records, None) is False


def test_failed_bola_controls():
    records = [
        {"outcome": "RESPONSE", "status_code": code}
        for code in (401, 200, 404, 404)
    ]

    assert negative_verified("bola", records, None) is False


def test_valid_bola_negative():
    from backend.scanner.config import ScanConfig

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002",
        user1_resource_id=1,
        user2_resource_id=2,
    )

    records = [
        {
            "outcome": "RESPONSE",
            "status_code": code,
            "json_valid": True,
            "json_structure_valid": True,
            "json_nonempty": True,
        }
        for code in [200, 200, 404, 404]
    ]

    assert negative_verified("bola", records, cfg) is True

    records[0]["json_nonempty"] = False

    assert negative_verified("bola", records, cfg) is False



def test_invalid_json_evidence():
    records = [{
        "outcome": "RESPONSE",
        "status_code": 200,
        "json_structure_valid": False,
        "sensitive_properties_detected": None
    }]

    assert negative_verified(
        "data-exposure", records, None
    ) is False
