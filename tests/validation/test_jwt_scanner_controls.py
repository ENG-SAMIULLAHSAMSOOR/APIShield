from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from backend.scanner.jwt_checks import assess_jwt_controls
from backend.scanner.config import ScanConfig


def make_client(codes):
    client = Mock()
    client.request.side_effect = [
        None if code is None
        else SimpleNamespace(status_code=code)
        for code in codes
    ]
    return client


def config():
    return ScanConfig(
        base_url="http://127.0.0.1:8003"
    )


def test_secure_jwt_controls():
    client = make_client([200, 401, 401, 401])
    result = assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert result["status"] == "CONTROLS_PASSED"
    assert result["signature_control"] == "PASSED"
    assert client.request.call_count == 4


def test_missing_token():
    client = make_client([])
    result = assess_jwt_controls(
        client, config(), None
    )

    assert result["status"] == "SKIPPED"
    client.request.assert_not_called()


def test_invalid_token_format():
    client = make_client([])
    result = assess_jwt_controls(
        client, config(), "invalid"
    )

    assert result["status"] == "SKIPPED"
    client.request.assert_not_called()


def test_missing_protected_endpoint():
    cfg = config()
    cfg.protected_paths = []

    client = make_client([])
    result = assess_jwt_controls(
        client, cfg, "a.b.c"
    )

    assert result["status"] == "SKIPPED"


def test_nonlocal_target_skipped():
    cfg = ScanConfig(
        base_url="https://example.com"
    )

    client = make_client([])
    result = assess_jwt_controls(
        client, cfg, "a.b.c"
    )

    assert result["status"] == "SKIPPED"
    client.request.assert_not_called()


@pytest.mark.parametrize("codes", [
    [None, 401, 401],
    [200, None, 401],
    [200, 401, None],
])
def test_request_failure(codes):
    client = make_client(codes)

    result = assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert result["status"] == "ERROR"


def test_signature_request_failure():
    client = make_client([200, 401, 401, None])

    result = assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert result["status"] == "ERROR"


def test_valid_token_rejected():
    client = make_client([401, 401, 401])

    result = assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert result["status"] == "INCONCLUSIVE"


def test_unexpected_signature_acceptance():
    client = make_client([200, 401, 401, 200])

    result = assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert result["status"] == "INCONCLUSIVE"
    assert result["signature_control"] == "REVIEW_REQUIRED"


def test_cookie_cleanup():
    client = make_client([200, 401, 401, 401])

    assess_jwt_controls(
        client, config(), "a.b.c"
    )

    assert client.session.cookies.clear.call_count >= 5
