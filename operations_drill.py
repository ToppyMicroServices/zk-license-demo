"""Run an offline recovery rehearsal against disposable synthetic request stores.

No provider credentials, licence material, real sessions or deployment state.
The provider is simulated. Never use this program to authorize a request.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from math import ceil
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from request_store import Challenge, Rejected, RequestStore


NOW = 2_000_000_000
SCOPE = dict(audience="example.invalid", session="synthetic-only")


def _new(store):
    item = Challenge.new(**SCOPE, service_day="2033-05-18", now=NOW, ttl=60)
    store.add(item)
    return item


def _exercise(store, item, kind):
    def provider(_challenge):
        if kind == "timeout":
            raise TimeoutError
        if kind == "outage":
            raise ConnectionError
        if kind == "denied":
            return False
        if kind == "unknown":
            return None
        if kind == "ok":
            return True
        raise ValueError("unknown synthetic outcome")

    try:
        store.consume(item.request_id, **SCOPE, verify=provider, now=NOW + 1)
    except TimeoutError:
        return "timeout"
    except ConnectionError:
        return "outage"
    except Rejected as exc:
        return str(exc)
    return "consumed"


def _expect(actual, expected):
    if actual != expected:
        raise RuntimeError("Unexpected outcome in the synthetic recovery drill")


def _backup(source, target):
    with closing(sqlite3.connect(source)) as src, closing(sqlite3.connect(target)) as dst:
        src.backup(dst)
        _expect(dst.execute("PRAGMA integrity_check").fetchall(), [("ok",)])


def _recovery(directory, store):
    old = _new(store)
    saved = directory / "snapshot.sqlite"
    _backup(store.path, saved)
    _expect(_exercise(store, old, "ok"), "consumed")
    _expect(_exercise(RequestStore(store.path), old, "ok"), "already_used")

    # A consistent backup may predate an acknowledged consume. Inspect it only
    # in quarantine. Do not promote request state to the restarted service.
    start = perf_counter_ns()
    quarantined = directory / "quarantined.sqlite"
    _backup(saved, quarantined)
    with closing(sqlite3.connect(quarantined)) as db:
        _expect(db.execute("SELECT used FROM requests WHERE request_id=?",
                           (old.request_id,)).fetchone(), (0,))
    restarted = RequestStore(directory / "fresh.sqlite")
    _expect(_exercise(restarted, old, "ok"), "unknown_request")
    _expect(_exercise(restarted, _new(restarted), "ok"), "consumed")
    return {"restart_retained_consumption": True, "stale_snapshot_quarantined": True,
            "pre_recovery_request_refused": True, "fresh_request_consumed": True,
            "rehearsal_ms": round((perf_counter_ns() - start) / 1e6, 3)}


def run(*, count=48, workers=4):
    if type(count) is not int or type(workers) is not int or not 1 <= workers <= 8 or not workers <= count <= 256:
        raise ValueError("Use 1..8 workers and between workers and 256 synthetic requests")
    with TemporaryDirectory(prefix="zkl-recovery-") as root:
        directory = Path(root)
        store = RequestStore(directory / "live.sqlite")
        outcomes = Counter()
        for scenario, expected in (("timeout", "timeout"), ("outage", "outage"),
                                   ("denied", "invalid_proof"), ("unknown", "invalid_proof")):
            item = _new(store)
            result = _exercise(store, item, scenario)
            _expect(result, expected)
            outcomes[result] += 1
            # Validation must have rolled back on both a failure and an exception.
            _expect(_exercise(store, item, "ok"), "consumed")
            _expect(_exercise(store, item, "ok"), "already_used")

        def transaction(_index):
            start = perf_counter_ns()
            _expect(_exercise(store, _new(store), "ok"), "consumed")
            return (perf_counter_ns() - start) / 1e6

        start = perf_counter_ns()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            durations = sorted(pool.map(transaction, range(count)))
        elapsed = (perf_counter_ns() - start) / 1e9
        result = {
            "scope": "synthetic SQLite add and consume only",
            "production_approved": False,
            "provider_failures": dict(outcomes),
            "storage": {
                "workers": workers, "completed": len(durations),
                "transactions_per_second": round(count / elapsed, 2),
                "p50_ms": round(durations[ceil(count * 0.5) - 1], 3),
                "p95_ms": round(durations[ceil(count * 0.95) - 1], 3),
                "max_ms": round(durations[-1], 3),
            },
            "recovery": _recovery(directory, store),
        }
    if directory.exists():
        raise RuntimeError("temporary drill state remains")
    return result


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2))
