"""Classify function-level authorization evidence."""

from backend.scanner.ownership import (
    valid_identifier,
    same_identifier,
)


def valid_profile(profile, expected_role):
    return (
        isinstance(profile, dict)
        and valid_identifier(profile.get("id"))
        and profile.get("role") == expected_role
    )


def valid_admin_response(payload):
    if not isinstance(payload, dict):
        return False

    users = payload.get("users")

    if not isinstance(users, list) or not users:
        return False

    return all(
        isinstance(user, dict)
        and valid_identifier(user.get("id"))
        and user.get("role") in ("user", "admin")
        for user in users
    )


def classify_bfla(
    ordinary_profile,
    admin_profile,
    admin_status,
    admin_payload,
    ordinary_status,
    ordinary_payload,
):
    if admin_status is None or ordinary_status is None:
        return "ERROR"

    if not valid_profile(ordinary_profile, "user"):
        return "INCONCLUSIVE"

    if not valid_profile(admin_profile, "admin"):
        return "INCONCLUSIVE"

    if same_identifier(
        ordinary_profile["id"],
        admin_profile["id"],
    ):
        return "INCONCLUSIVE"

    if admin_status != 200:
        return "INCONCLUSIVE"

    if not valid_admin_response(admin_payload):
        return "INCONCLUSIVE"

    if ordinary_status in (403, 404):
        return "NOT_DETECTED"

    if ordinary_status == 200:
        if (
            valid_admin_response(ordinary_payload)
            and ordinary_payload == admin_payload
        ):
            return "DETECTED"

    return "INCONCLUSIVE"
