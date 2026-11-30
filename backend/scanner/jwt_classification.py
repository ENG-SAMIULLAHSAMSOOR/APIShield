def classify_signature_response(
    valid_status,
    anonymous_status,
    malformed_status,
    signature_status,
    valid_body=None,
    signature_body=None,
):
    statuses = (
        valid_status,
        anonymous_status,
        malformed_status,
        signature_status,
    )

    if any(status is None for status in statuses):
        return "ERROR"

    if valid_status != 200:
        return "INCONCLUSIVE"

    if anonymous_status not in (401, 403):
        return "INCONCLUSIVE"

    if malformed_status not in (401, 403):
        return "INCONCLUSIVE"

    if signature_status in (401, 403):
        return "NOT_DETECTED"

    if signature_status == 200:
        if (
            isinstance(valid_body, dict)
            and isinstance(signature_body, dict)
            and valid_body
            and valid_body == signature_body
            and valid_body.get("environment") == "local-testing"
            and valid_body.get("id") == 1
            and valid_body.get("name") == "Synthetic Test User"
        ):
            return "DETECTED"

    return "INCONCLUSIVE"
