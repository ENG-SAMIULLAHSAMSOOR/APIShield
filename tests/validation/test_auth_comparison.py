import httpx

VULNERABLE = "http://127.0.0.1:8001"
FIXED = "http://127.0.0.1:8002"

def test_broken_authentication_vulnerable():
    response = httpx.get(
        f"{VULNERABLE}/api/users/me",
        timeout=10
    )
    assert response.status_code == 200

def test_broken_authentication_fixed():
    response = httpx.get(
        f"{FIXED}/api/users/me",
        timeout=10
    )
    assert response.status_code == 401
