import httpx
import pytest

TARGETS = {
    "vulnerable": "http://127.0.0.1:8001",
    "fixed": "http://127.0.0.1:8002",
}

@pytest.mark.parametrize("target_name", ["vulnerable", "fixed"])
def test_lab_is_reachable(target_name):
    url = TARGETS[target_name]
    with httpx.Client(timeout=10.0) as client:
        response = client.get(url)

    assert response.status_code < 500, (
        f"{target_name} lab returned HTTP {response.status_code}"
    )
