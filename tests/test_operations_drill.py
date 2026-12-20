"""Storage-only checks. No network, proof generation or elapsed-time pass gates."""
from contextlib import closing
from functools import partial
import json
import multiprocessing
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from operations_drill import NOW, SCOPE, run
from request_store import Challenge, Rejected, RequestStore


def _consume_until(path, request_id, checkpoint, pipe):
    """Run in a disposable child. The parent stops it before any reply."""
    def pause(stage):
        pipe.send((stage, os.getpid()))
        pipe.recv()
        raise AssertionError("unexpected release of the paused worker")

    class PauseBeforeCommit(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            if sql.strip().upper() == "COMMIT":
                row = super().execute("SELECT used FROM requests WHERE request_id=?",
                                      (request_id,)).fetchone()
                if not self.in_transaction or row != (1,):
                    raise AssertionError("expected a pending consumption")
                pause("before_commit")
            return super().execute(sql, *args, **kwargs)

    store = RequestStore(path)
    consume = partial(store.consume, request_id, **SCOPE, verify=lambda _: True, now=NOW + 1)
    if checkpoint == "before_commit":
        # Only this child gets the observation point. SQLite handles the write.
        connect = partial(sqlite3.connect, factory=PauseBeforeCommit)
        with patch("request_store.sqlite3.connect", connect):
            consume()
    else:
        consume()
    pause("after_commit")


class RequestRecoveryTests(unittest.TestCase):
    def check_interruption(self, checkpoint, expected_used):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requests.sqlite"
            item = Challenge.new(**SCOPE, service_day="2033-05-18", now=NOW, ttl=60)
            RequestStore(path).add(item)
            context = multiprocessing.get_context("spawn")
            parent, child = context.Pipe()
            worker = context.Process(target=_consume_until,
                                     args=(path, item.request_id, checkpoint, child))
            query = "SELECT used FROM requests WHERE request_id=?"
            try:
                worker.start()
                child.close()
                self.assertTrue(parent.poll(20), "worker did not reach the checkpoint")
                self.assertEqual(parent.recv(), (checkpoint, worker.pid))
                with closing(sqlite3.connect(path, timeout=3)) as reader:
                    self.assertEqual(reader.execute(query, (item.request_id,)).fetchone(),
                                     (expected_used,))
                worker.kill()
                worker.join(10)
                self.assertFalse(worker.is_alive())
                self.assertNotEqual(worker.exitcode, 0)
                if os.name == "posix":
                    self.assertEqual(worker.exitcode, -signal.SIGKILL)
            finally:
                if worker.is_alive():
                    worker.kill()
                    worker.join(10)
                parent.close()
                child.close()
                worker.close()

            with closing(sqlite3.connect(path)) as reader:
                self.assertEqual(reader.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertEqual(reader.execute(query, (item.request_id,)).fetchone(),
                                 (expected_used,))
            reopened = RequestStore(path)
            verify = Mock(return_value=True)
            if not expected_used:
                reopened.consume(item.request_id, **SCOPE, verify=verify, now=NOW + 2)
                verify.assert_called_once_with(item)
                verify.reset_mock()
            with self.assertRaisesRegex(Rejected, "^already_used$"):
                reopened.consume(item.request_id, **SCOPE, verify=verify, now=NOW + 3)
            verify.assert_not_called()

    def test_interruption_before_commit_rolls_back(self):
        self.check_interruption("before_commit", 0)

    def test_interruption_after_commit_preserves_consumption_without_reply(self):
        self.check_interruption("after_commit", 1)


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
