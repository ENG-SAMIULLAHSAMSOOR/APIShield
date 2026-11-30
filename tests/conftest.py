import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

TEST_DATABASE_DIR = Path(tempfile.mkdtemp(prefix="apishield_test_"))
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DATABASE_DIR / 'test.db'}"
os.environ["APISHIELD_ENV"] = "testing"
os.environ["APISHIELD_API_KEY"] = ""

import pytest


@pytest.fixture(autouse=True, scope="class")
def isolate_rate_limit_state():
    from backend.security import _rate_state, _rate_lock

    with _rate_lock:
        _rate_state.clear()

    yield

    with _rate_lock:
        _rate_state.clear()
