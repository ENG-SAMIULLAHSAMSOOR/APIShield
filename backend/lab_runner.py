from threading import Thread, Lock

from lab.lab_api import make_server
from backend.scanner.config import ScanConfig
from backend.scanner.engine import run_scan
from backend.cloud_policy import CLOUD_POLICY


_SCAN_LOCK = Lock()


def run_lab_scan(mode: str):

    if mode not in ("vulnerable", "fixed"):
        raise ValueError("Invalid laboratory mode")

    if not _SCAN_LOCK.acquire(blocking=False):
        raise RuntimeError("Another laboratory scan is running")

    server = None
    worker = None

    try:
        server = make_server(
            mode=mode,
            host="127.0.0.1",
            port=0
        )

        worker = Thread(
            target=server.serve_forever,
            daemon=True
        )
        worker.start()

        port = server.server_address[1]

        config = ScanConfig(
            base_url=f"http://127.0.0.1:{port}",
            username="labuser1",
            password="labuser1-test123",
            username2="labuser2",
            password2="labuser2-test123",
            admin_username="admin",
            admin_password="admin123",
            verify_ownership=True,
            max_requests=CLOUD_POLICY.max_requests,
            timeout=CLOUD_POLICY.request_timeout,
            rate_limit_probe=1,
            enable_rate_limit_testing=False,
            use_zap=False
        )

        return run_scan(config)

    finally:
        try:
            if server is not None:
                if worker is not None and worker.is_alive():
                    server.shutdown()

                server.server_close()

            if worker is not None:
                worker.join(timeout=5)

        finally:
            _SCAN_LOCK.release()
