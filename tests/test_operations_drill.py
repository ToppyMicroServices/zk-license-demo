"""Storage-only checks. No network, proof generation or elapsed-time pass gates."""
import json
import unittest
from unittest.mock import patch

from operations_drill import run


class DrillTests(unittest.TestCase):
    def test_provider_failure_restart_and_quarantine(self):
        report = run(count=6, workers=2)
        self.assertFalse(report["production_approved"])
        self.assertEqual(report["provider_failures"],
                         {"outage": 1, "timeout": 1, "invalid_proof": 2})
        self.assertEqual(report["storage"]["completed"], 6)
        self.assertEqual(report["storage"]["workers"], 2)
        self.assertLessEqual(report["storage"]["p50_ms"], report["storage"]["p95_ms"])
        for key in ("restart_retained_consumption", "stale_snapshot_quarantined",
                    "pre_recovery_request_refused", "fresh_request_consumed"):
            self.assertIs(report["recovery"][key], True)
        for term in ("example.invalid", "synthetic-only", "nonce", "request_id", ".sqlite"):
            self.assertNotIn(term, json.dumps(report))

    def test_failure_prevents_success_report(self):
        with patch("operations_drill._backup", side_effect=OSError):
            with self.assertRaises(OSError):
                run(count=1, workers=1)
        with patch("operations_drill._exercise", return_value="consumed"):
            with self.assertRaises(RuntimeError):
                run(count=1, workers=1)

    def test_workload_bounds(self):
        for count, workers in ((0, 1), (2, 3), (10, 9), (257, 1), (True, 1), (5, 0)):
            with self.subTest(count=count, workers=workers):
                with self.assertRaises(ValueError):
                    run(count=count, workers=workers)
