"""Ownership evidence validation for authorized API testing."""


def valid_identifier(value):
    return (
        isinstance(value, (str, int))
        and not isinstance(value, bool)
        and bool(str(value).strip())
    )


def same_identifier(first, second):
    return (
        valid_identifier(first)
        and valid_identifier(second)
        and str(first) == str(second)
    )


def verify_owner_controls(
    account1,
    account2,
    object1,
    object2,
    resource1,
    resource2,
):
    values = (account1, account2, object1, object2)

    if not all(isinstance(v, dict) for v in values):
        return "INCONCLUSIVE"

    identity1 = account1.get("id")
    identity2 = account2.get("id")

    if not all(
        valid_identifier(v)
        for v in (identity1, identity2, resource1, resource2)
    ):
        return "INCONCLUSIVE"

    if same_identifier(identity1, identity2):
        return "INCONCLUSIVE"

    if same_identifier(resource1, resource2):
        return "INCONCLUSIVE"

    if not same_identifier(object1.get("id"), resource1):
        return "INCONCLUSIVE"

    if not same_identifier(object2.get("id"), resource2):
        return "INCONCLUSIVE"

    if not same_identifier(object1.get("owner_id"), identity1):
        return "INCONCLUSIVE"

    if not same_identifier(object2.get("owner_id"), identity2):
        return "INCONCLUSIVE"

    return "VERIFIED"
