import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import tests.conftest  # noqa: F401
from backend.risk.activity import build_activity
from backend.risk.graph import build_graph


def finding(identifier, severity="high", owasp_id="API1", title=None):
    return NS(
        id=identifier,
        severity=severity,
        owasp_id=owasp_id,
        title=title or f"Finding {identifier}",
    )


def scan(identifier, target_id=1, url="http://127.0.0.1:8001", findings=None,
         status="completed", created_at=None, name=None):
    return NS(
        id=identifier,
        target_id=target_id,
        target=NS(url=url),
        findings=findings or [],
        status=status,
        created_at=created_at or datetime.now(timezone.utc),
        name=name or f"Scan {identifier}",
    )


class TestDashboardData(unittest.TestCase):
    def test_activity_empty(self):
        self.assertEqual(build_activity([]), [])

    def test_activity_contains_scan_and_finding_events_newest_first(self):
        now = datetime.now(timezone.utc)
        events = build_activity([
            scan(1, findings=[finding(10, "critical")], created_at=now - timedelta(hours=1)),
            scan(2, target_id=2, url="http://127.0.0.1:8002", status="failed", created_at=now),
        ])
        self.assertEqual([event["kind"] for event in events], ["scan", "finding", "scan"])
        self.assertEqual(events[1]["severity"], "critical")
        self.assertEqual(events[1]["target"], "http://127.0.0.1:8001")
        self.assertIn("time", events[1])

    def test_activity_is_capped_at_thirty(self):
        scans = [scan(i, findings=[finding(i)]) for i in range(20)]
        self.assertEqual(len(build_activity(scans)), 30)

    def test_graph_empty(self):
        self.assertEqual(build_graph([]), {"targets": [], "categories": [], "links": []})

    def test_graph_uses_latest_completed_scan_per_target(self):
        now = datetime.now(timezone.utc)
        graph = build_graph([
            scan(3, 1, findings=[], created_at=now),
            scan(2, 1, findings=[finding(20, "critical")], created_at=now - timedelta(days=1)),
            scan(1, 2, "http://127.0.0.1:8002",
                 findings=[finding(10, "medium", "API3")], created_at=now - timedelta(days=2)),
        ])
        targets = {target["id"]: target for target in graph["targets"]}
        self.assertEqual(targets["target-1"]["findings"], 0)
        self.assertIsNone(targets["target-1"]["severity"])
        self.assertEqual(targets["target-1"]["scan_id"], 3)
        self.assertEqual(len(graph["categories"]), 1)
        self.assertEqual(graph["categories"][0]["id"], "category-API3")
        self.assertEqual(graph["links"], [{
            "source": "target-2",
            "target": "category-API3",
            "count": 1,
            "severity": "medium",
        }])


if __name__ == "__main__":
    unittest.main()
