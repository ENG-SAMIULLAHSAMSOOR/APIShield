"""Controlled authentication and authorization test cases."""

import re
from backend.scanner.findings import build_finding


SENSITIVE_KEY = re.compile(
    r"pass(word)?(_?hash)?|secret|ssn|social|api_?key|token|"
    r"credit_?card|card_?number|private_?key",
    re.I
)


def login(c, cfg, username, password):
    payload = {
        cfg.login_identifier_field: username,
        "password": password
    }

    c.session.cookies.clear()

    try:
        r = c.request(
            "POST",
            cfg.login_path,
            json=payload
        )

        if r is None or r.status_code != 200:
            return None

        try:
            data = r.json()
        except (ValueError, RecursionError):
            return None

        if not isinstance(data, dict):
            return None

        token = data.get(cfg.login_token_field)

        if not isinstance(token, str):
            return None

        if not token.strip():
            return None

        if any(ch.isspace() for ch in token):
            return None

        return token

    finally:
        c.session.cookies.clear()


def _sensitive_keys(obj, found=None):
    found = found if found is not None else set()

    if isinstance(obj, dict):
        for k, v in obj.items():
            if SENSITIVE_KEY.search(str(k)) or str(k).lower() in {"pin", "pincode", "pin_code", "otp"}:
                found.add(str(k))

            _sensitive_keys(v, found)

    elif isinstance(obj, list):
        for v in obj:
            _sensitive_keys(v, found)

    return found


def check_unauthenticated(c, cfg, authenticated_token=None):
    out = []

    try:
        for path in cfg.protected_paths:
            control_status = None
            control_payload = None

            if authenticated_token:
                c.session.cookies.clear()

                control = c.request(
                    "GET", path, token=authenticated_token
                )

                if control is not None:
                    control_status = control.status_code

                    try:
                        control_payload = control.json()
                    except (ValueError, RecursionError):
                        pass

            for label, tok in (
                ("no token", None),
                ("invalid token", "invalid.token.value")
            ):
                c.session.cookies.clear()

                r = c.request("GET", path, token=tok)

                if r is None:
                    continue

                if 200 <= r.status_code < 300:
                    try:
                        payload = r.json()
                    except ValueError:
                        continue

                    if not isinstance(payload, (dict, list)) or not payload:
                        continue

                    from backend.scanner.authentication_validation import (
                        classify_authentication
                    )

                    assessment = classify_authentication(
                        control_status,
                        control_payload,
                        r.status_code,
                        payload,
                    )

                    evidence = (
                        f"Request with {label} returned HTTP "
                        f"{r.status_code} and nonempty JSON "
                        f"on a declared protected endpoint. "
                    )

                    if assessment == "DETECTED":
                        evidence += (
                            "Response matched the authenticated "
                            "identity profile. Values not stored."
                        )
                    else:
                        evidence += (
                            "Protected identity equivalence not "
                            "established. Manual verification required."
                        )

                    out.append(
                        build_finding(
                            "AUTH-MISSING",
                            path,
                            "GET",
                            evidence,
                            "confirmed" if assessment == "DETECTED"
                            else "possible"
                        )
                    )
    finally:
        c.session.cookies.clear()

    return out


def check_rate_limit(c, cfg):
    statuses = []

    probe_identifier = (
        "apishield-probe@example.com"
        if cfg.login_identifier_field == "email"
        else "apishield-probe"
    )

    for _ in range(cfg.rate_limit_probe):
        payload = {
            cfg.login_identifier_field: probe_identifier,
            "password": "wrong-password"
        }

        r = c.request(
            "POST",
            cfg.login_path,
            json=payload
        )

        if r is None:
            break

        statuses.append(r.status_code)

        if r.status_code in (429, 423):
            return []

    if (
        len(statuses) >= cfg.rate_limit_probe
        and all(s in (400, 401, 403) for s in statuses)
    ):
        return [
            build_finding(
                "RATE-LIMIT",
                cfg.login_path,
                "POST",
                f"{len(statuses)} failed login probes; "
                f"status codes seen: {sorted(set(statuses))}; "
                f"no 429/lockout observed.",
                "possible"
            )
        ]

    return []


def check_bola(c, cfg, t1, t2):
    """
    Controlled two-account BOLA validation.
    Supports numeric IDs and UUID strings.
    """

    out = []
    tpl = cfg.resource_template

    def get_json(response):
        if response is None or response.status_code != 200:
            return None

        try:
            data = response.json()

            if isinstance(data, (dict, list)) and data:
                return data

        except ValueError:
            pass

        return None

    if not t1 or not t2 or t1 == t2:
        c.log("BOLA: distinct authenticated accounts required")
        return out

    if str(cfg.user1_resource_id) == str(cfg.user2_resource_id):
        c.log("BOLA: distinct resource IDs required")
        return out

    try:
        c.session.cookies.clear()

        own1 = c.request(
            "GET",
            tpl.format(id=cfg.user1_resource_id),
            token=t1
        )

        c.session.cookies.clear()

        own2 = c.request(
            "GET",
            tpl.format(id=cfg.user2_resource_id),
            token=t2
        )

        data1 = get_json(own1)
        data2 = get_json(own2)

        if data1 is None or data2 is None or data1 == data2:
            c.log("BOLA: distinct owner controls not verified")
            return out

        if getattr(cfg, "verify_ownership", False):
            from backend.scanner.ownership import verify_owner_controls

            c.session.cookies.clear()
            account1 = get_json(
                c.request("GET", cfg.identity_path, token=t1)
            )

            c.session.cookies.clear()
            account2 = get_json(
                c.request("GET", cfg.identity_path, token=t2)
            )

            verified = verify_owner_controls(
                account1,
                account2,
                data1,
                data2,
                cfg.user1_resource_id,
                cfg.user2_resource_id,
            )

            if verified != "VERIFIED":
                c.log("BOLA: explicit ownership inconclusive")
                return out

            if (
                account1.get("role") != "user"
                or account2.get("role") != "user"
            ):
                c.log("BOLA: expected ordinary user roles")
                return out

            c.log("BOLA: explicit ownership verified")

        c.log("BOLA: both owner controls verified")

        cross = [
            (
                "user 1",
                t1,
                cfg.user2_resource_id,
                data2
            ),
            (
                "user 2",
                t2,
                cfg.user1_resource_id,
                data1
            )
        ]

        for who, token, rid, expected in cross:
            c.session.cookies.clear()

            response = c.request(
                "GET",
                tpl.format(id=rid),
                token=token
            )

            actual = get_json(response)

            if actual is not None and actual == expected:
                out.append(
                    build_finding(
                        "BOLA",
                        tpl,
                        "GET",
                        (
                            f"{who} accessed another test account's "
                            f"object {rid}. HTTP 200 and JSON content "
                            f"matched the owner's control response."
                            if cfg.verify_ownership else
                            f"{who} received matching cross-account "
                            f"content for object {rid}. Explicit "
                            f"ownership policy requires verification."
                        ),
                        confidence=(
                            "confirmed" if cfg.verify_ownership
                            else "possible"
                        )
                    )
                )

                c.log(
                    f"BOLA: cross-account content matched "
                    f"for {who}"
                )

            elif (
                response is not None
                and response.status_code in (403, 404)
            ):
                c.log(
                    f"BOLA: cross-account access denied "
                    f"for {who}"
                )

            else:
                c.log(
                    f"BOLA: inconclusive response for {who}"
                )

    finally:
        c.session.cookies.clear()

    return out


def property_names(payload):
    names = set()
    pending = [payload]

    while pending:
        current = pending.pop()

        if isinstance(current, dict):
            names.update(str(key) for key in current)
            pending.extend(current.values())

        elif isinstance(current, list):
            pending.extend(current)

    return names


def check_data_exposure(c, cfg, t1):
    r = c.request(
        "GET",
        cfg.user_path_template.format(id=cfg.user1_id),
        token=t1
    )

    if r is None or r.status_code != 200:
        return []

    try:
        payload = r.json()

        if not isinstance(payload, (dict, list)) or not payload:
            return []

        keys = _sensitive_keys(payload)

        policy = getattr(cfg, "forbidden_properties", [])

        if isinstance(policy, list):
            observed = property_names(payload)

            forbidden = {
                name for name in policy
                if isinstance(name, str) and name in observed
            }

            if getattr(c, "request_records", None):
                if isinstance(c.request_records, list):
                    c.request_records[-1]["configured_properties_detected"] = bool(forbidden)

            if forbidden:
                return [
                    build_finding(
                        "BOPLA-EXPOSURE",
                        cfg.user_path_template,
                        "GET",
                        "Configured forbidden properties present: "
                        + ", ".join(sorted(forbidden))
                        + ". Property values not stored.",
                        "possible"
                    )
                ]

    except ValueError:
        return []

    if keys:
        return [
            build_finding(
                "BOPLA-EXPOSURE",
                cfg.user_path_template,
                "GET",
                "Sensitive-looking properties in response: "
                + ", ".join(sorted(keys))
                + " (values not stored). Verify property authorization policy.",
                "possible"
            )
        ]

    return []


def check_bfla(c, cfg, t1):
    try:
        c.session.cookies.clear()

        r = c.request(
            "GET",
            cfg.admin_path,
            token=t1
        )

        if r is None or r.status_code != 200:
            return []

        try:
            payload = r.json()
        except (ValueError, RecursionError):
            return []

        if not isinstance(payload, (dict, list)) or not payload:
            return []

        if isinstance(payload, dict) and (
            "error" in payload or payload.get("success") is False
        ):
            return []

        return [
            build_finding(
                "BFLA",
                cfg.admin_path,
                "GET",
                "Administrative endpoint returned nonempty JSON. "
                "Verify account role and privileged response policy.",
                "possible"
            )
        ]

    finally:
        c.session.cookies.clear()


def assess_bfla_roles(c, cfg, ordinary_token):
    """Explicit role-policy assessment for compatible test APIs."""

    from backend.scanner.role_validation import classify_bfla
    from urllib.parse import urlsplit
    import ipaddress

    # Restrict administrator control credentials to loopback.
    host = urlsplit(cfg.base_url).hostname

    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host == "localhost"

    if not local:
        return "INCONCLUSIVE", []

    if not cfg.admin_username or not cfg.admin_password:
        return "INCONCLUSIVE", []

    def get(path, token):
        c.session.cookies.clear()
        response = c.request("GET", path, token=token)

        if response is None:
            return None, None

        try:
            payload = response.json()
        except (ValueError, RecursionError):
            payload = None

        return response.status_code, payload

    try:
        admin_token = login(
            c,
            cfg,
            cfg.admin_username,
            cfg.admin_password
        )

        if not admin_token or admin_token == ordinary_token:
            return "INCONCLUSIVE", []

        ordinary_code, ordinary_profile = get(
            cfg.identity_path,
            ordinary_token
        )

        admin_code, admin_profile = get(
            cfg.identity_path,
            admin_token
        )

        if ordinary_code is None or admin_code is None:
            return "ERROR", []

        if ordinary_code != 200 or admin_code != 200:
            return "INCONCLUSIVE", []

        control_code, control_payload = get(
            cfg.admin_path,
            admin_token
        )

        test_code, test_payload = get(
            cfg.admin_path,
            ordinary_token
        )

        status = classify_bfla(
            ordinary_profile,
            admin_profile,
            control_code,
            control_payload,
            test_code,
            test_payload
        )

        if getattr(c, "request_records", None):
            c.request_records[-1]["role_assessment"] = {
                "ordinary_identity_status": ordinary_code,
                "admin_identity_status": admin_code,
                "admin_control_status": control_code,
                "ordinary_access_status": test_code,
                "role_control": status,
            }
        c.log("BFLA role assessment: " + status)

        if status == "DETECTED":
            finding = build_finding(
                "BFLA",
                cfg.admin_path,
                "GET",
                "Distinct ordinary and administrator roles verified. "
                "Ordinary account received the same privileged JSON "
                "response as the administrator control. "
                "Response values not stored.",
                "confirmed"
            )

            return status, [finding]

        return status, []

    finally:
        c.session.cookies.clear()
