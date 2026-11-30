import os
import unittest
import tests.conftest  # noqa: F401
from backend.scanner.validators import validate_target_url, validate_path, TargetNotAllowed


class TestSSRFGuard(unittest.TestCase):
    def test_loopback_allowed(self):
        self.assertEqual(validate_target_url("http://127.0.0.1:8001/"), "http://127.0.0.1:8001")
        self.assertEqual(validate_target_url("http://localhost:8001/api"), "http://localhost:8001/api")

    def test_blocked(self):
        for bad in ["http://169.254.169.254/latest/meta-data", "http://8.8.8.8", "http://10.0.0.5",
                    "http://192.168.1.1", "file:///etc/passwd", "ftp://127.0.0.1", "gopher://127.0.0.1",
                    "http://user:pw@127.0.0.1", "http://0.0.0.0", "", "http://", "http://127.0.0.1:99999",
                    "http://224.0.0.1"]:
            with self.assertRaises(TargetNotAllowed, msg=bad):
                validate_target_url(bad)

    def test_unresolvable_host(self):
        with self.assertRaises(TargetNotAllowed):
            validate_target_url("http://definitely-not-a-real-host.invalid")

    def test_explicit_allowlist(self):
        os.environ["APISHIELD_ALLOWED_HOSTS"] = "8.8.8.8"
        try:
            self.assertEqual(validate_target_url("http://8.8.8.8"), "http://8.8.8.8")
            with self.assertRaises(TargetNotAllowed):          # metadata range is never allowed
                os.environ["APISHIELD_ALLOWED_HOSTS"] = "169.254.169.254"
                validate_target_url("http://169.254.169.254")
        finally:
            os.environ.pop("APISHIELD_ALLOWED_HOSTS")

    def test_paths(self):
        self.assertEqual(validate_path("/api/x"), "/api/x")
        for bad in ["api/x", "//evil.com/x", "/a://b", "/a\r\nHost: x", "\\\\x"]:
            with self.assertRaises(TargetNotAllowed, msg=bad):
                validate_path(bad)


if __name__ == "__main__":
    unittest.main()
