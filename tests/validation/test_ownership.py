import pytest

from backend.scanner.ownership import verify_owner_controls


@pytest.mark.parametrize(
    "account1, account2, object1, object2, rid1, rid2, expected",
    [
        (
            {"id": 1}, {"id": 2},
            {"id": 10, "owner_id": 1},
            {"id": 20, "owner_id": 2},
            10, 20, "VERIFIED"
        ),
        (
            {"id": "a"}, {"id": "b"},
            {"id": "x", "owner_id": "a"},
            {"id": "y", "owner_id": "b"},
            "x", "y", "VERIFIED"
        ),
        (
            {"id": 1}, {"id": 1},
            {"id": 10, "owner_id": 1},
            {"id": 20, "owner_id": 1},
            10, 20, "INCONCLUSIVE"
        ),
        (
            {"id": 1}, {"id": 2},
            {"id": 10, "owner_id": 2},
            {"id": 20, "owner_id": 1},
            10, 20, "INCONCLUSIVE"
        ),
        (
            {"id": 1}, {"id": 2},
            {"id": 10},
            {"id": 20, "owner_id": 2},
            10, 20, "INCONCLUSIVE"
        ),
        (
            {"id": 1}, {"id": 2},
            {"id": 99, "owner_id": 1},
            {"id": 20, "owner_id": 2},
            10, 20, "INCONCLUSIVE"
        ),
        (
            {}, {"id": 2},
            {"id": 10, "owner_id": 1},
            {"id": 20, "owner_id": 2},
            10, 20, "INCONCLUSIVE"
        ),
        (
            None, {"id": 2},
            {"id": 10, "owner_id": 1},
            {"id": 20, "owner_id": 2},
            10, 20, "INCONCLUSIVE"
        ),
        (
            {"id": 1}, {"id": 2},
            {"id": 10, "owner_id": 1},
            {"id": 10, "owner_id": 2},
            10, 10, "INCONCLUSIVE"
        ),
        (
            {"id": True}, {"id": 2},
            {"id": 10, "owner_id": 1},
            {"id": 20, "owner_id": 2},
            10, 20, "INCONCLUSIVE"
        ),
    ],
)
def test_ownership_validation(
    account1, account2, object1, object2,
    rid1, rid2, expected
):
    assert verify_owner_controls(
        account1, account2, object1, object2,
        rid1, rid2
    ) == expected
