"""Evidence-based negative outcome validation."""

import re


def negative_verified(name, records, cfg):
    if not records:
        return False

    if any(r.get("outcome") != "RESPONSE" for r in records):
        return False

    codes = [r.get("status_code") for r in records]
    last = records[-1]
    h = last.get("security_headers", {})

    if name == "headers":
        if codes != [200]:
            return False

        required = (
            "X-Content-Type-Options",
            "Content-Security-Policy",
            "Cache-Control"
        )

        headers_ok = all(h.get(k) for k in required)

        frame_ok = bool(
            h.get("X-Frame-Options")
            or "frame-ancestors" in
            (h.get("Content-Security-Policy") or "")
        )

        banner = (
            (h.get("Server") or "") + " " +
            (h.get("X-Powered-By") or "")
        )

        banner_ok = not re.search(r"\d+\.\d+", banner)

        https_ok = (
            not cfg.base_url.startswith("https://")
            or bool(h.get("Strict-Transport-Security"))
        )

        return headers_ok and frame_ok and banner_ok and https_ok

    if name == "cors":
        return (
            codes == [200]
            and h.get("Access-Control-Allow-Origin")
            not in ("*", "https://evil.example")
        )

    if name == "errors":
        return (
            codes == [400]
            and last.get("stack_trace_detected") is False
        )

    if name == "auth-missing":
        paths = len(cfg.protected_paths)

        if not paths:
            return False

        if len(codes) == 3 * paths:
            return all(
                codes[i] == 200
                and records[i].get("json_nonempty") is True
                and codes[i + 1] in (401, 403)
                and codes[i + 2] in (401, 403)
                for i in range(0, len(codes), 3)
            )

        return (
            len(codes) == 2 * paths
            and all(x in (401, 403) for x in codes)
        )

    if name == "data-exposure":
        return (
            codes == [200]
            and last.get("json_nonempty") is True
            and last.get("json_structure_valid") is True
            and last.get("sensitive_properties_detected") is False
            and (
                not getattr(cfg, "forbidden_properties", [])
                or last.get("configured_properties_detected") is False
            )
        )

    if name == "bfla":
        # Denial alone does not establish a valid role control.
        return False

    if name == "bola":
        if cfg is None:
            return False

        if getattr(cfg, "verify_ownership", False):
            # Six requests imply both identity checks completed
            # and the cross-account checks were reached.
            if len(codes) != 6 or codes[:4] != [200] * 4:
                return False

            return (
                all(
                    r.get("json_nonempty") is True
                    for r in records[:4]
                )
                and all(x in (403, 404) for x in codes[4:])
            )

        return (
            len(codes) == 4
            and codes[:2] == [200, 200]
            and all(
                r.get("json_structure_valid") is True
                and r.get("json_valid") is True
                and r.get("json_nonempty") is True
                for r in records[:2]
            )
            and str(cfg.user1_resource_id)
                != str(cfg.user2_resource_id)
            and all(x in (403, 404) for x in codes[2:])
        )

    if name == "rate-limit":
        return (
            len(codes) >= 2
            and all(x in (400, 401, 403) for x in codes[:-1])
            and codes[-1] in (429, 423)
        )

    return False
