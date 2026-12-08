"""Unit tests for network_store.py (mysw_bot 3.8.1 §5).

Covers: empty-DB schema, atomic series+attempts write, retention prune in
small batches, history aggregates, downsampled sparkline data, latest row,
legacy-DB compatibility (existing tables untouched), corrupted-schema safety
(no quarantine of the shared metrics.db), and honest NULL handling for
UNKNOWN results (never fabricated 0% loss).
"""
import os
import sqlite3
import time

import network_store


def _store(tmp_path):
    return network_store.NetworkStore(os.path.join(str(tmp_path), "net.db"))


def _summary(**over):
    base = {
        "peer": "mysw-gw",
        "ok": True,
        "status": "ok",
        "attempts": 10,
        "attempts_done": 10,
        "replies": 9,
        "failures": 1,
        "unknown": 0,
        "latency_ms": 42.3,
        "min_latency_ms": 31.0,
        "max_latency_ms": 60.0,
        "jitter_ms": 5.2,
        "loss_pct": 10.0,
        "path": "direct",
        "direct_count": 9,
        "derp_count": 0,
        "path_changes": 0,
        "error": None,
        "ts": 1000000,
        "duration_ms": 11234.0,
        "stop_reason": None,
        "complete": True,
        "attempts_detail": [
            {"no": i + 1, "ts": 1000000 + i, "ok": True,
             "rtt_ms": 40.0 + i, "error": None, "path": "direct"}
            for i in range(9)
        ] + [
            {"no": 10, "ts": 1000009, "ok": False,
             "rtt_ms": None, "error": "timeout", "path": None},
        ],
    }
    base.update(over)
    return base


# ---- schema / empty DB ---------------------------------------------------

def test_empty_db_schema_and_count(tmp_path):
    s = _store(tmp_path)
    assert s.count() == 0
    assert s.latest("mysw-gw") is None
    assert s.history_stats("mysw-gw", 0, 2_000_000) is None


def test_reopen_is_idempotent(tmp_path):
    s1 = _store(tmp_path)
    s1.record_gateway_series(_summary())
    s2 = _store(tmp_path)  # re-init over existing schema
    assert s2.count() == 1


def test_legacy_metrics_db_compatible(tmp_path):
    """A pre-3.8.1 metrics.db (samples table only) gains the net tables and
    keeps its data (spec §5: old monitoring history is never deleted)."""
    path = os.path.join(str(tmp_path), "metrics.db")
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE samples (id INTEGER PRIMARY KEY, ts INTEGER, "
                  "metric TEXT, value REAL)")
        c.execute("INSERT INTO samples (ts, metric, value) VALUES (1, 'cpu', 7.0)")
    s = network_store.NetworkStore(path)
    assert s.record_gateway_series(_summary()) is not None
    with sqlite3.connect(path) as c:
        assert c.execute("SELECT value FROM samples WHERE metric='cpu'").fetchone()[0] == 7.0


# ---- record / read -------------------------------------------------------

def test_record_persists_series_and_attempts(tmp_path):
    s = _store(tmp_path)
    sid = s.record_gateway_series(_summary())
    assert sid is not None
    row = s.latest("mysw-gw")
    assert row["successes"] == 9
    assert row["failures"] == 1
    assert row["loss_pct"] == 10.0
    assert row["avg_rtt_ms"] == 42.3
    assert row["status"] == "ok"
    assert row["stop_reason"] is None
    with s._txn() as conn:  # noqa: SLF001 - test internals on purpose
        atts = conn.execute(
            "SELECT attempt_no, ok, rtt_ms, error, path FROM net_probe_attempts "
            "WHERE series_id = ? ORDER BY attempt_no", (sid,)).fetchall()
    assert len(atts) == 10
    assert atts[9] == (10, 0, None, "timeout", None)
    assert atts[0] == (1, 1, 40.0, None, "direct")


def test_unknown_attempt_is_null_not_zero(tmp_path):
    s = _store(tmp_path)
    detail = [{"no": 1, "ts": 1, "ok": None, "rtt_ms": None,
               "error": "no output", "path": None}]
    sid = s.record_gateway_series(_summary(
        attempts_detail=detail, replies=0, failures=0, unknown=1,
        ok=None, status="unknown", loss_pct=None, latency_ms=None))
    with s._txn() as conn:  # noqa: SLF001
        row = conn.execute(
            "SELECT ok, rtt_ms FROM net_probe_attempts WHERE series_id=?",
            (sid,)).fetchone()
    assert row == (None, None)


def test_record_missing_fields_safe(tmp_path):
    s = _store(tmp_path)
    sid = s.record_gateway_series({"peer": "mysw-gw"})
    assert sid is not None
    row = s.latest("mysw-gw")
    assert row["successes"] == 0
    assert row["loss_pct"] is None


def test_no_attempts_detail_still_records_series(tmp_path):
    s = _store(tmp_path)
    s.record_gateway_series(_summary(attempts_detail=None))
    assert s.count() == 1


# ---- history_stats / downsampled / latest --------------------------------

def test_history_stats_window(tmp_path):
    s = _store(tmp_path)
    s.record_gateway_series(_summary())
    s.record_gateway_series(_summary(ts=2000000, loss_pct=0.0, latency_ms=50.0,
                                     replies=10, failures=0, direct_count=0,
                                     attempts_detail=None))
    st = s.history_stats("mysw-gw", 1500000, 2500000)
    assert st["series_count"] == 1
    assert st["avg_loss_pct"] == 0.0
    assert st["avg_rtt_ms"] == 50.0
    full = s.history_stats("mysw-gw", 0, 3000000)
    assert full["series_count"] == 2
    assert full["direct_count"] == 9
    assert full["last_ts"] == 2000000
    assert s.history_stats("other", 0, 3000000) is None


def test_downsampled_omits_empty_buckets(tmp_path):
    s = _store(tmp_path)
    s.record_gateway_series(_summary())
    s.record_gateway_series(_summary(ts=2000000, attempts_detail=None))
    pts = s.downsampled("mysw-gw", 900000, 3000000, "avg_rtt_ms", max_points=8)
    assert pts  # non-empty
    assert all(v is not None for _, v in pts)
    assert s.downsampled("mysw-gw", 0, 100, "loss_pct") == []  # no rows in window
    assert s.downsampled("mysw-gw", 0, 100, "peer; DROP TABLE x") == []  # whitelist


def test_latest_returns_most_recent(tmp_path):
    s = _store(tmp_path)
    s.record_gateway_series(_summary(ts=1000000))
    s.record_gateway_series(_summary(ts=900000, loss_pct=99.0, attempts_detail=None))
    assert s.latest("mysw-gw")["ts"] == 1000000


# ---- retention prune -----------------------------------------------------

def test_prune_removes_old_keeps_new(tmp_path):
    s = _store(tmp_path)
    now = 10 * 86400
    s.record_gateway_series(_summary(ts=now - 40 * 86400))  # outside 30d
    s.record_gateway_series(_summary(ts=now - 5 * 86400))   # inside
    deleted = s.prune(now=now, retention_days=30)
    assert deleted == 1
    assert s.count() == 1
    with s._txn() as conn:  # noqa: SLF001
        assert conn.execute("SELECT COUNT(*) FROM net_probe_attempts").fetchone()[0] == 10


def test_prune_batches(tmp_path):
    s = _store(tmp_path)
    now = 10 * 86400
    for i in range(25):
        s.record_gateway_series(_summary(ts=now - 60 * 86400 + i, attempts_detail=None))
    deleted = s.prune(now=now, retention_days=30, batch_size=10)
    assert deleted == 25
    assert s.count() == 0


def test_prune_retention_clamped(tmp_path):
    s = _store(tmp_path)
    now = 10 * 86400
    s.record_gateway_series(_summary(ts=now - 3 * 86400, attempts_detail=None))
    s.prune(now=now, retention_days=0)  # clamped to >= 1 day -> still deletes
    assert s.count() == 0


# ---- failure safety ------------------------------------------------------

def test_corrupted_schema_disables_ops_without_quarantine(tmp_path):
    """Shared metrics.db must never be quarantined from NetworkStore: a
    broken net schema only disables net operations (spec §5/§10)."""
    path = os.path.join(str(tmp_path), "net.db")
    s = _store(tmp_path)
    s.record_gateway_series(_summary())
    # Simulate a wrong-shape table: schema DDL then fails on index creation.
    with s._txn() as conn:  # noqa: SLF001
        conn.execute("DROP TABLE net_probe_series")
        conn.execute("CREATE TABLE net_probe_series (oops TEXT)")
    s2 = network_store.NetworkStore(path)
    # CREATE TABLE IF NOT EXISTS sees the wrong-shape table; INSERT fails -> None
    assert s2.record_gateway_series(_summary()) is None
    assert s2.prune() == 0
    assert s2.count() == 0
    assert os.path.exists(path)  # file NOT renamed/quarantined
    assert not [p for p in os.listdir(str(tmp_path)) if "corrupt" in p]


def test_record_returns_none_on_write_error(tmp_path):
    s = _store(tmp_path)
    with s._txn() as conn:  # noqa: SLF001
        conn.execute("CREATE TRIGGER block_ins BEFORE INSERT ON net_probe_series "
                     "BEGIN SELECT RAISE(ABORT, 'blocked'); END")
    assert s.record_gateway_series(_summary()) is None


def test_sql_injection_target_is_data(tmp_path):
    s = _store(tmp_path)
    s.record_gateway_series(_summary(peer="x'; DROP TABLE net_probe_series; --"))
    assert s.count() == 1  # table survives: peer is a bound parameter


# ---- concurrency and scale (3.8.1 §11) ------------------------------------

def test_concurrent_writes_all_land(tmp_path):
    """Threads share one store; each record is its own transaction and SQLite
    busy-timeout serializes them. No lost series, no corruption."""
    import threading
    s = _store(tmp_path)
    errors = []

    def writer(idx):
        try:
            for i in range(5):
                ts = 1000000 + idx * 100 + i
                assert s.record_gateway_series(_summary(ts=ts)) is not None
        except Exception as e:  # pragma: no cover - failure path
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert not errors
    assert s.count() == 40
    conn = sqlite3.connect(s.path)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    conn.close()


def test_large_db_history_and_downsample(tmp_path):
    """§11 'большая БД': 1500 series must aggregate without pathological cost
    and keep counts honest."""
    s = _store(tmp_path)
    for i in range(1500):
        ts = 1000000 + i * 60
        assert s.record_gateway_series(
            _summary(ts=ts, loss_pct=10.0 if i % 2 else 0.0)) is not None
    assert s.count() == 1500
    stats = s.history_stats("mysw-gw", 999999, 2000000)
    assert stats["series_count"] == 1500
    assert stats["attempts_done"] == 15000
    pts = s.downsampled("mysw-gw", 999999, 2000000, "loss_pct", max_points=100)
    assert 0 < len(pts) <= 100
    assert all(isinstance(v, float) for _ts, v in pts)