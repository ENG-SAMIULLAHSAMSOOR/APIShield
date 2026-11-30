from urllib.parse import urlsplit


def assess_jwt_controls(client, cfg, token):
    result = {
        "check": "JWT-AUTH-CONTROLS",
        "status": "INCONCLUSIVE",
        "valid_token_status": None,
        "anonymous_status": None,
        "malformed_token_status": None,
    }

    if urlsplit(cfg.base_url).hostname != "127.0.0.1":
        result["status"] = "SKIPPED"
        return result

    if not isinstance(token, str) or len(token.split(".")) != 3:
        result["status"] = "SKIPPED"
        return result

    if not cfg.protected_paths:
        result["status"] = "SKIPPED"
        return result

    path = cfg.protected_paths[0]

    try:
        client.session.cookies.clear()

        valid = client.request("GET", path, token=token)

        client.session.cookies.clear()

        anonymous = client.request("GET", path)

        client.session.cookies.clear()

        malformed = client.request(
            "GET", path, token="invalid-token"
        )

        if any(r is None for r in (valid, anonymous, malformed)):
            result["status"] = "ERROR"
            return result

        result["valid_token_status"] = valid.status_code
        result["anonymous_status"] = anonymous.status_code
        result["malformed_token_status"] = malformed.status_code

        if (
            valid.status_code == 200
            and anonymous.status_code in (401, 403)
            and malformed.status_code in (401, 403)
        ):
            result["status"] = "CONTROLS_PASSED"

            # Signature rejection check for the dedicated local lab.
            if cfg.base_url.rstrip("/") == "http://127.0.0.1:8003":
                import jwt
                import secrets
                from datetime import datetime, timedelta, timezone

                now = datetime.now(timezone.utc)

                claims = {
                    "sub": "1",
                    "iss": "apishield-local-lab",
                    "aud": "local-test-api",
                    "iat": now,
                    "exp": now + timedelta(minutes=5),
                }

                synthetic_token = jwt.encode(
                    claims,
                    secrets.token_hex(64),
                    algorithm="HS256",
                )

                client.session.cookies.clear()

                signature_response = client.request(
                    "GET", path, token=synthetic_token
                )

                result["signature_status"] = (
                    signature_response.status_code
                    if signature_response is not None
                    else None
                )

                from backend.scanner.jwt_classification import (
                    classify_signature_response,
                )

                def safe_json(response):
                    if response is None:
                        return None
                    try:
                        return response.json()
                    except (ValueError, AttributeError):
                        return None

                classification = classify_signature_response(
                    valid.status_code,
                    anonymous.status_code,
                    malformed.status_code,
                    result["signature_status"],
                    safe_json(valid),
                    safe_json(signature_response),
                )

                if classification == "NOT_DETECTED":
                    result["status"] = "CONTROLS_PASSED"
                    result["signature_control"] = "PASSED"
                elif classification == "DETECTED":
                    result["status"] = "DETECTED"
                    result["signature_control"] = "REVIEW_REQUIRED"
                elif classification == "ERROR":
                    result["status"] = "ERROR"
                else:
                    result["signature_control"] = "REVIEW_REQUIRED"
                    result["status"] = "INCONCLUSIVE"


        return result

    finally:
        client.session.cookies.clear()
