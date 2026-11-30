import unittest
from types import SimpleNamespace as NS
import tests.conftest  # noqa: F401
from backend.risk.stats import build_stats, grade


def scan(i, tid, sevs, status="completed"):
    return NS(id=i, name=f"s{i}", status=status, target_id=tid, target=NS(url=f"http://127.0.0.1:{tid}"),
              findings=[NS(severity=s, confidence="confirmed", title=f"t-{s}", owasp_id="API1") for s in sevs])


class TestStats(unittest.TestCase):
    def test_grades(self):
        self.assertEqual([grade(x) for x in (100, 90, 89, 80, 70, 60, 50, 49, 0)], list("AABCDEEFF")[:0] or ["A", "A", "B", "B", "C", "D", "E", "F", "F"])

    def test_empty(self):
        s = build_stats([])
        self.assertEqual((s["posture"], s["grade"], s["open_findings"]), (100, "A", 0))

    def test_latest_scan_per_target_is_current(self):
        s = build_stats([scan(2, 1, []), scan(1, 1, ["high", "high"])])   # newest first: target fixed since
        self.assertEqual(s["open_findings"], 0)
        self.assertEqual(len(s["trend"]), 2)

    def test_posture_uses_weighted_severity_penalty(self):
        s = build_stats([scan(2, 1, ["critical", "high", "medium", "low"])])
        self.assertEqual(s["posture"], 56)
        self.assertEqual(s["grade"], "E")
        self.assertEqual((s["critical_risks"], s["high_risks"], s["secure_apis"]), (1, 1, 0))

    def test_posture_floors_at_zero(self):
        s = build_stats([scan(1, 1, ["critical"] * 8)])
        self.assertEqual(s["posture"], 0)
        self.assertEqual(s["grade"], "F")

    def test_secure_api_counts_latest_clean_scan(self):
        s = build_stats([scan(3, 1, []), scan(2, 2, ["high"])])
        self.assertEqual(s["secure_apis"], 1)

    def test_running_and_failed_excluded_from_posture(self):
        s = build_stats([scan(3, 1, [], "running"), scan(2, 1, ["high"], "failed"), scan(1, 1, ["low"])])
        self.assertEqual((s["running"], s["open_findings"]), (1, 1))

    def test_owasp_tiles_mark_untested(self):
        tiles = {o["id"]: o for o in build_stats([scan(1, 1, ["high"])])["owasp"]}
        self.assertTrue(tiles["API1"]["tested"] and tiles["API1"]["count"] == 1)
        self.assertFalse(tiles["API7"]["tested"])

    def test_vulnerable_targets_sorted_worst_first(self):
        s = build_stats([scan(2, 2, []), scan(1, 1, ["high", "medium"])])
        self.assertEqual(s["vulnerable_targets"][0]["url"], "http://127.0.0.1:1")


if __name__ == "__main__":
    unittest.main()
