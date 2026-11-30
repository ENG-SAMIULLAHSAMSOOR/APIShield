import pytest

from backend.scanner.authentication_validation import (
    classify_authentication
)

PROFILE = {
    "id": 1,
    "username": "synthetic-user",
    "role": "user",
}

@pytest.mark.parametrize(
    "control_status,control,anonymous_status,anonymous,expected",
    [
        (200, PROFILE, 401, {}, "NOT_DETECTED"),
        (200, PROFILE, 403, {}, "NOT_DETECTED"),
        (200, PROFILE, 200, PROFILE, "DETECTED"),
        (200, PROFILE, 200, {
            "role": "guest"
        }, "INCONCLUSIVE"),
        (200, PROFILE, 200, {
            "role": "anonymous"
        }, "INCONCLUSIVE"),
        (200, PROFILE, 200, {}, "INCONCLUSIVE"),
        (200, PROFILE, 200, [], "INCONCLUSIVE"),
        (401, {}, 200, PROFILE, "INCONCLUSIVE"),
        (200, PROFILE, 500, {}, "INCONCLUSIVE"),
        (200, PROFILE, None, None, "ERROR"),
        (None, None, 200, PROFILE, "ERROR"),
        (200, PROFILE, 200, {
            "id": 2,
            "role": "user"
        }, "INCONCLUSIVE"),
        (200, {}, 401, {}, "INCONCLUSIVE"),
        (200, PROFILE, 302, {}, "INCONCLUSIVE"),
        (200, PROFILE, 200, {
            "id": 1,
            "role": "user"
        }, "INCONCLUSIVE"),
    ]
)
def test_authentication_controls(
    control_status,
    control,
    anonymous_status,
    anonymous,
    expected,
):
    assert classify_authentication(
        control_status,
        control,
        anonymous_status,
        anonymous,
    ) == expected
