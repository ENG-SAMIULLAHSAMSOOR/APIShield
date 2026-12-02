import unittest
import json
from types import SimpleNamespace as NS
import tests.conftest  # noqa: F401
from backend.risk.stats import build_stats, grade


def scan(i, tid, sevs, status="completed", assessments=None):
    if assessments is None:
        assessments = ["DETECTED"] if sevs else ["NOT_DETECTED"]
    return NS(id=i, name=f"s{i}", status=status, target_id=tid, target=NS(url=f"http://127.0.0.1:{tid}"),
              assessment_records=json.dumps([
                  {"status": value} for value in assessments
              ]),
              findings=[NS(severity=s, confidence="confirmed", title=f"t-{s}", owasp_id="API1") for s in sevs])


class TestStats(unittest.TestCase):
    def test_grades(self):
        self.assertEqual([grade(x) for x in (100, 90, 89, 80, 70, 60, 50, 49, 0)], list("AABCDEEFF")[:0] or ["A", "A", "B", "B", "C", "D", "E", "F", "F"])

    def test_empty(self):
        s = build_stats([])
        self.assertEqual((s["posture"], s["grade"], s["open_findings"]), (None, "N/A", 0))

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



class TestAssessmentValidity(unittest.TestCase):

    def test_new_user_has_unknown_risk(self):
        s = build_stats([])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["risk_level"], "unknown")
        self.assertEqual(s["secure_apis"], 0)

    def test_missing_assessment_evidence(self):
        s = build_stats([scan(1, 1, [], assessments=[])])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["secure_apis"], 0)
        self.assertEqual(s["incomplete_assessments"], 1)

    def test_failed_checks_are_not_secure(self):
        s = build_stats([
            scan(1, 1, [], assessments=["ERROR"])
        ])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["risk_level"], "unknown")
        self.assertEqual(s["secure_apis"], 0)

    def test_skipped_only_is_not_secure(self):
        s = build_stats([
            scan(1, 1, [], assessments=["SKIPPED"])
        ])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["secure_apis"], 0)

    def test_inconclusive_checks_are_not_secure(self):
        s = build_stats([
            scan(1, 1, [], assessments=["INCONCLUSIVE"])
        ])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["secure_apis"], 0)

    def test_partial_failure_preserves_findings(self):
        s = build_stats([
            scan(1, 1, ["high"],
                 assessments=["DETECTED", "ERROR"])
        ])
        self.assertIsNone(s["posture"])
        self.assertEqual(s["risk_level"], "high")
        self.assertEqual(s["open_findings"], 1)

    def test_valid_clean_assessment(self):
        s = build_stats([
            scan(1, 1, [], assessments=["NOT_DETECTED"])
        ])
        self.assertEqual(s["posture"], 100)
        self.assertEqual(s["valid_assessments"], 1)
        self.assertEqual(s["secure_apis"], 1)

    def test_known_vulnerability_precedes_unknown_target(self):
        s = build_stats([
            scan(2, 2, [], assessments=["ERROR"]),
            scan(1, 1, ["critical"])
        ])
        self.assertEqual(
            s["vulnerable_targets"][0]["url"],
            "http://127.0.0.1:1"
        )
        self.assertIsNone(s["posture"])


if __name__ == "__main__":
    unittest.main()
