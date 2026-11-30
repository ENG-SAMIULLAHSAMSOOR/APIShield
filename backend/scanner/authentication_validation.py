from backend.scanner.ownership import valid_identifier, same_identifier


def classify_authentication(
    authenticated_status,
    authenticated_payload,
    anonymous_status,
    anonymous_payload,
):
    """Conservative authentication control comparison."""

    if authenticated_status is None or anonymous_status is None:
        return "ERROR"

    if authenticated_status != 200:
        return "INCONCLUSIVE"

    if not isinstance(authenticated_payload, dict):
        return "INCONCLUSIVE"

    if not authenticated_payload:
        return "INCONCLUSIVE"

    if anonymous_status in (401, 403):
        return "NOT_DETECTED"

    if anonymous_status != 200:
        return "INCONCLUSIVE"

    if not isinstance(anonymous_payload, dict):
        return "INCONCLUSIVE"

    if not anonymous_payload:
        return "INCONCLUSIVE"

    authenticated_id = authenticated_payload.get("id")
    anonymous_id = anonymous_payload.get("id")

    if not valid_identifier(authenticated_id):
        return "INCONCLUSIVE"

    if anonymous_payload.get("role") in (
        "guest", "anonymous", "public"
    ):
        return "INCONCLUSIVE"

    if (
        same_identifier(authenticated_id, anonymous_id)
        and authenticated_payload == anonymous_payload
        and authenticated_payload.get("role") in ("user", "admin")
    ):
        return "DETECTED"

    return "INCONCLUSIVE"
