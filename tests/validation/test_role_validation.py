import pytest

from backend.scanner.role_validation import classify_bfla

USER = {"id": 1, "role": "user"}
ADMIN = {"id": 3, "role": "admin"}

DATA = {
    "users": [
        {"id": 1, "role": "user"},
        {"id": 3, "role": "admin"},
    ]
}


@pytest.mark.parametrize(
    "ordinary,admin,admin_code,admin_body,user_code,user_body,expected",
    [
        (USER, ADMIN, 200, DATA, 200, DATA, "DETECTED"),
        (USER, ADMIN, 200, DATA, 403, {}, "NOT_DETECTED"),
        (USER, ADMIN, 200, DATA, 404, {}, "NOT_DETECTED"),
        (USER, ADMIN, 200, DATA, 401, {}, "INCONCLUSIVE"),
        (USER, ADMIN, 200, DATA, 200, {}, "INCONCLUSIVE"),
        (USER, ADMIN, 200, DATA, 200, [], "INCONCLUSIVE"),
        (USER, ADMIN, 200, DATA, 200, {"error": "denied"}, "INCONCLUSIVE"),
        (USER, ADMIN, 403, {}, 403, {}, "INCONCLUSIVE"),
        (USER, ADMIN, 200, {}, 403, {}, "INCONCLUSIVE"),
        (ADMIN, ADMIN, 200, DATA, 200, DATA, "INCONCLUSIVE"),
        (USER, USER, 200, DATA, 200, DATA, "INCONCLUSIVE"),
        (None, ADMIN, 200, DATA, 200, DATA, "INCONCLUSIVE"),
        (USER, None, 200, DATA, 403, {}, "INCONCLUSIVE"),
        (USER, ADMIN, None, None, 403, {}, "ERROR"),
        (USER, ADMIN, 200, DATA, None, None, "ERROR"),
        (
            USER,
            {"id": 1, "role": "admin"},
            200, DATA, 200, DATA,
            "INCONCLUSIVE",
        ),
        (
            {"id": True, "role": "user"},
            ADMIN,
            200, DATA, 200, DATA,
            "INCONCLUSIVE",
        ),
        (
            USER, ADMIN,
            200, {"users": []},
            403, {},
            "INCONCLUSIVE",
        ),
    ],
)
def test_role_validation(
    ordinary,
    admin,
    admin_code,
    admin_body,
    user_code,
    user_body,
    expected,
):
    assert classify_bfla(
        ordinary,
        admin,
        admin_code,
        admin_body,
        user_code,
        user_body,
    ) == expected
