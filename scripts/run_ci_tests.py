import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

processes = []

def wait_for_lab(process, port):
    url = f"http://127.0.0.1:{port}/health"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError(
                f"Lab process exited on port {port}"
            )

        try:
            with opener.open(url, timeout=2) as response:
                if response.status == 200:
                    print(
                        f"Lab ready on port {port}",
                        flush=True
                    )
                    return
        except OSError:
            time.sleep(0.5)

    raise RuntimeError(
        f"Lab failed to start on port {port}"
    )

def main():
    env = os.environ.copy()

    env["APISHIELD_JWT_SECRET"] = secrets.token_hex(48)
    env.pop("APISHIELD_API_KEY", None)
    env["APISHIELD_ALLOWED_HOSTS"] = ""
    env["PYTHONPATH"] = str(ROOT)

    with tempfile.TemporaryDirectory(
        prefix="apishield_ci_"
    ) as temp:

        db = Path(temp) / "ci_test.db"

        env["DATABASE_URL"] = (
            "sqlite:///" + db.as_posix()
        )

        try:
            for mode, port in [
                ("vulnerable", 8001),
                ("fixed", 8002)
            ]:
                print(
                    f"Starting {mode} lab on {port}",
                    flush=True
                )

                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-u",
                        str(ROOT / "lab/lab_api.py"),
                        "--mode",
                        mode,
                        "--port",
                        str(port)
                    ],
                    cwd=ROOT,
                    env=env,
                    stdout=subprocess.DEVNULL
                )

                processes.append(process)
                wait_for_lab(process, port)

            print(
                "Both labs ready. Running regression tests.",
                flush=True
            )

            subprocess.check_call(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "tests",
                    "-q"
                ],
                cwd=ROOT,
                env=env
            )

            print(
                "CI REGRESSION TESTS PASSED",
                flush=True
            )

        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()

                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

            print(
                "CI lab processes cleaned up.",
                flush=True
            )

if __name__ == "__main__":
    main()
