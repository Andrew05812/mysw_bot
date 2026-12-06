"""Unit tests for metrics_store (pure logic, no bot import, no production access)."""
import os
import sqlite3
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import metrics_store  # noqa: E402
from metrics_store import MetricsStore, sparkline  # noqa: E402


@pytest.fixture
def store():
    d = tempfile.mkdtemp(prefix="metrics_test_")
    return MetricsStore(os.path.join(d, "metrics.db"))


def test_record_and_fetch(store):
    assert store.record(1000, {"cpu_percent": 10.0, "ram_percent": 50.0})
    rows = store.fetch(900, 1100)
    assert len(rows) == 1
    ts, vals = rows[0]
    assert ts == 1000 and vals["cpu_percent"] == 10.0 and vals["ram_percent"] == 50.0
    assert "temp_c" not in vals  # NULLs are omitted, not zero-filled


def test_record_rejects_unknown_keys_only(store):
    assert not store.record(1000, {"bogus": 1})  # nothing known -> False


def test_series_downsamples_and_skips_empty_buckets(store):
    now = 10_000
    for i in range(10):
        store.record(now + i * 60, {"cpu_percent": float(i)})
    points = store.series("cpu_percent", now, now + 600, max_points=5)
    # 10 min of data, 5 buckets -> 2 samples per bucket
    assert len(points) == 5
    assert all(abs(v - expected) < 1e-6 for (_, v), expected in zip(points, [0.5, 2.5, 4.5, 6.5, 8.5]))
    assert store.series("nope", now, now + 100) == []


def test_stats_min_max_avg(store):
    for i, v in enumerate([10.0, 20.0, 30.0]):
        store.record(1000 + i, {"disk_percent": v})
    s = store.stats("disk_percent", 0, 9999)
    assert s and s["min"] == 10.0 and s["max"] == 30.0 and s["avg"] == 20.0 and s["count"] == 3
    assert store.stats("disk_percent", 5000, 9999) is None  # empty window


def test_latest_and_outages(store):
    store.record(1000, {"cpu_percent": 1.0})
    store.record(10_000, {"cpu_percent": 2.0})
    latest = store.latest(("cpu_percent", "temp_c"))
    assert latest["cpu_percent"] == (10_000, 2.0)
    assert "temp_c" not in latest
    gaps = store.outages(0, 20_000, max_gap_sec=3600)
    assert gaps == [(1000, 10_000)]


def test_prune_retention_and_cap():
    d1 = tempfile.mkdtemp(prefix="metrics_prune_")
    store = MetricsStore(os.path.join(d1, "metrics.db"), retention_sec=495)
    for i in range(100):
        store.record(1000 + i * 10, {"cpu_percent": float(i)})
    deleted = store.prune(now=1990)  # cutoff 1495 -> removes i=0..49
    assert deleted == 50
    assert store.count() == 50

    small = MetricsStore(os.path.join(d1, "m2.db"), retention_sec=10**9, max_rows=20)
    for i in range(50):
        small.record(1000 + i, {"cpu_percent": 1.0})
    small.prune(now=10**9)  # only the row cap applies
    assert small.count() == 20


def test_corruption_recovers(store):
    store.record(1000, {"cpu_percent": 5.0})
    store.prune(now=0)  # checkpoint WAL into the main file first
    for suffix in ("-wal", "-shm"):
        try:
            os.remove(store.path + suffix)
        except OSError:
            pass
    with open(store.path, "r+b") as f:
        f.write(b"this is not a sqlite database, at all")
    # Operations must not raise; the corrupt file is quarantined and a fresh DB works.
    assert store.record(2000, {"cpu_percent": 6.0})
    assert store.fetch(0, 9999) == [(2000, {"cpu_percent": 6.0})]
    assert any(name.startswith("metrics.db.corrupt-") for name in os.listdir(os.path.dirname(store.path)))


def test_sparkline(store):
    assert sparkline([]) == "—"
    s = sparkline([(1, 0), (2, 50), (3, 100)])
    assert len(s) == 3
    assert sparkline([(1, 5), (2, 5)]) == "▄▄"  # flat range -> fixed mid bar