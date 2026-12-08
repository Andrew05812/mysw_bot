"""Probe history storage for the Network Center (mysw_bot 3.8.1 §5).

Two new tables live in the SAME metrics.db file as server metrics and the
security store (spec: one database, no second DB). Migrations are purely
additive: CREATE TABLE IF NOT EXISTS, so pre-3.8.1 data (samples, security
tables) is never touched or deleted.

Design rules (spec 3.8.1 §5, §12):
  * Retention is time-based from network_config history.retention_days
    (default 30). Deletion runs in small batches (one transaction per batch)
    so it never blocks the monitoring loop; there is NO VACUUM.
  * A store/retention error must never crash the bot: every method returns a
    safe default (False / 0 / None / []) on sqlite3.Error.
  * This store must NOT quarantine metrics.db on corruption: the file is
    shared with metrics and security data. MetricsStore quarantines the whole
    file itself when IT detects corruption; here we only disable our own
    operations and let the next restart re-create the tables.
  * All methods are synchronous and cheap; bot.py calls them via
    asyncio.to_thread so the event loop is never blocked.
  * Nothing here is ever interpolated into SQL as a string: targets are bound
    parameters; schema DDL is static.
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

DEFAULT_RETENTION_DAYS = 30
_SERIES_COLS = (
    "ts", "target", "series_type", "attempts_planned", "attempts_done",
    "successes", "failures", "loss_pct", "avg_rtt_ms", "min_rtt_ms",
    "max_rtt_ms", "jitter_ms", "direct_count", "derp_count", "path",
    "status", "duration_ms", "error", "stop_reason",
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS net_probe_series (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    target TEXT NOT NULL,
    series_type TEXT NOT NULL,
    attempts_planned INTEGER NOT NULL DEFAULT 0,
    attempts_done INTEGER NOT NULL DEFAULT 0,
    successes INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    loss_pct REAL,
    avg_rtt_ms REAL,
    min_rtt_ms REAL,
    max_rtt_ms REAL,
    jitter_ms REAL,
    direct_count INTEGER NOT NULL DEFAULT 0,
    derp_count INTEGER NOT NULL DEFAULT 0,
    path TEXT,
    status TEXT,
    duration_ms REAL,
    error TEXT,
    stop_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_series_ts ON net_probe_series(ts);
CREATE INDEX IF NOT EXISTS idx_net_series_target_ts ON net_probe_series(target, ts);
CREATE TABLE IF NOT EXISTS net_probe_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    series_id INTEGER NOT NULL,
    attempt_no INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    ok INTEGER,
    rtt_ms REAL,
    error TEXT,
    path TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_attempts_series ON net_probe_attempts(series_id);
"""


class NetworkStore:
    """SQLite history for gateway probe series (and, later, other probes)."""

    def __init__(self, path: str):
        self.path = path
        self._schema_ok = True
        self._ensure_schema()

    # ---- internals -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except Exception:
            conn.close()
            raise
        return conn

    @contextmanager
    def _txn(self):
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        try:
            with self._txn() as conn:
                conn.executescript(_SCHEMA)
        except sqlite3.Error:
            # Shared DB: never quarantine metrics.db from here (see docstring).
            self._schema_ok = False

    # ---- writes ----------------------------------------------------------
    def record_gateway_series(self, summary: Dict[str, Any]) -> Optional[int]:
        """Persist one gateway ping series + its per-attempt rows atomically.

        ``summary`` is the dict returned by run_gateway_ping_series(). Series
        and attempts are written in ONE transaction. Returns the series id or
        None when the write failed (caller logs; monitoring continues).
        """
        if not self._schema_ok:
            return None
        try:
            ts = int(summary.get("ts") or time.time())
        except (TypeError, ValueError):
            ts = int(time.time())
        params = (
            ts,
            str(summary.get("peer") or "?")[:64],
            "gateway_ping",
            _as_int(summary.get("attempts")),
            _as_int(summary.get("attempts_done")),
            _as_int(summary.get("replies")),
            _as_int(summary.get("failures")),
            _as_float(summary.get("loss_pct")),
            _as_float(summary.get("latency_ms")),
            _as_float(summary.get("min_latency_ms")),
            _as_float(summary.get("max_latency_ms")),
            _as_float(summary.get("jitter_ms")),
            _as_int(summary.get("direct_count")),
            _as_int(summary.get("derp_count")),
            _as_str(summary.get("path"), 16),
            _as_str(summary.get("status"), 16),
            _as_float(summary.get("duration_ms")),
            _as_str(summary.get("error"), 200),
            _as_str(summary.get("stop_reason"), 32),
        )
        sql = ("INSERT INTO net_probe_series (" + ", ".join(_SERIES_COLS) +
               ") VALUES (" + ", ".join("?" * len(_SERIES_COLS)) + ")")
        try:
            with self._txn() as conn:
                cur = conn.execute(sql, params)
                series_id = cur.lastrowid
                detail = summary.get("attempts_detail")
                if isinstance(detail, list):
                    conn.executemany(
                        "INSERT INTO net_probe_attempts "
                        "(series_id, attempt_no, ts, ok, rtt_ms, error, path) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [(_attempt_row(series_id, a, ts)) for a in detail[:64]])
                return series_id
        except sqlite3.Error:
            return None

    def prune(self, now: Optional[int] = None,
              retention_days: int = DEFAULT_RETENTION_DAYS,
              batch_size: int = 500) -> int:
        """Delete series (and their attempts) older than retention.

        Small batches, one transaction each; the monitoring loop is never
        blocked by a long lock. No VACUUM (spec §5). Returns deleted count;
        0 on any error (a retention failure must not surface to the bot).
        """
        if not self._schema_ok:
            return 0
        now = now if now is not None else int(time.time())
        retention_days = max(1, min(365, int(retention_days)))
        cutoff = now - retention_days * 86400
        deleted = 0
        try:
            while True:
                with self._txn() as conn:
                    ids = [r[0] for r in conn.execute(
                        "SELECT id FROM net_probe_series WHERE ts < ? "
                        "ORDER BY id LIMIT ?", (cutoff, batch_size)).fetchall()]
                    if not ids:
                        break
                    marks = ",".join("?" * len(ids))
                    conn.execute(
                        f"DELETE FROM net_probe_attempts WHERE series_id IN ({marks})",
                        ids)
                    cur = conn.execute(
                        f"DELETE FROM net_probe_series WHERE id IN ({marks})", ids)
                    deleted += max(cur.rowcount, 0)
                if len(ids) < batch_size:
                    break
            # Checkpoint outside the write transactions (TRUNCATE fails inside).
            try:
                with self._txn() as conn:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            return deleted
        except sqlite3.Error:
            return 0

    # ---- reads -----------------------------------------------------------
    def history_stats(self, target: str, ts_from: int, ts_to: int) -> Optional[Dict[str, Any]]:
        """Aggregate window for the Network History screen, or None if empty.

        Loss/latency averages skip NULLs (SQL AVG does this naturally), so an
        UNKNOWN-heavy window never reports fabricated 0% loss.
        """
        if not self._schema_ok:
            return None
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(attempts_done), 0), "
                    "COALESCE(SUM(successes), 0), COALESCE(SUM(failures), 0), "
                    "AVG(loss_pct), AVG(avg_rtt_ms), MAX(max_rtt_ms), MAX(loss_pct), "
                    "COALESCE(SUM(direct_count), 0), COALESCE(SUM(derp_count), 0), "
                    "MAX(ts), "
                    "COALESCE(SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END), 0) "
                    "FROM net_probe_series WHERE target = ? AND ts >= ? AND ts <= ?",
                    (target, ts_from, ts_to)).fetchone()
        except sqlite3.Error:
            return None
        if not row or not row[0]:
            return None
        return {
            "series_count": row[0],
            "attempts_done": row[1],
            "successes": row[2],
            "failures": row[3],
            "avg_loss_pct": _r1(row[4]),
            "avg_rtt_ms": _r1(row[5]),
            "max_rtt_ms": _r1(row[6]),
            "max_loss_pct": _r1(row[7]),
            "direct_count": row[8],
            "derp_count": row[9],
            "last_ts": row[10],
            "degraded_count": row[11],
        }

    def downsampled(self, target: str, ts_from: int, ts_to: int,
                    column: str, max_points: int = 24) -> List[tuple]:
        """Bucketed averages of one REAL column: [(bucket_ts, avg), ...].

        Buckets without data are omitted (no fabricated points, spec §6).
        Only whitelisted columns are queryable.
        """
        if not self._schema_ok or column not in _NUMERIC_COLS:
            return []
        if ts_to <= ts_from or max_points < 1:
            return []
        width = (ts_to - ts_from) / max_points
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    f"SELECT ts, {column} FROM net_probe_series "
                    f"WHERE target = ? AND ts >= ? AND ts <= ? AND {column} IS NOT NULL "
                    "ORDER BY ts", (target, ts_from, ts_to)).fetchall()
        except sqlite3.Error:
            return []
        acc: Dict[int, List[float]] = {}
        for ts, val in rows:
            idx = min(int((ts - ts_from) / width), max_points - 1)
            acc.setdefault(idx, []).append(val)
        return [(ts_from + int(i * width), sum(v) / len(v)) for i, v in sorted(acc.items())]

    def latest(self, target: str) -> Optional[Dict[str, Any]]:
        """Most recent series row as a dict (for 'current state / last check')."""
        if not self._schema_ok:
            return None
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT " + ", ".join(_SERIES_COLS) + " FROM net_probe_series "
                    "WHERE target = ? ORDER BY ts DESC, id DESC LIMIT 1",
                    (target,)).fetchone()
        except sqlite3.Error:
            return None
        if not row:
            return None
        return dict(zip(_SERIES_COLS, row))

    def count(self) -> int:
        if not self._schema_ok:
            return 0
        try:
            with self._txn() as conn:
                return conn.execute("SELECT COUNT(*) FROM net_probe_series").fetchone()[0]
        except sqlite3.Error:
            return 0


_NUMERIC_COLS = ("loss_pct", "avg_rtt_ms", "min_rtt_ms", "max_rtt_ms", "jitter_ms", "duration_ms")


def _as_int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _as_float(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _as_str(v: Any, limit: int) -> Optional[str]:
    if v is None:
        return None
    return str(v)[:limit]


def _r1(v: Any) -> Optional[float]:
    f = _as_float(v)
    return None if f is None else round(f, 1)


def _attempt_row(series_id: int, attempt: Dict[str, Any], fallback_ts: int) -> tuple:
    """Map one attempts_detail dict to an INSERT tuple; ok True/False/None -> 1/0/NULL."""
    try:
        ts = int(attempt.get("ts") or fallback_ts)
    except (TypeError, ValueError):
        ts = fallback_ts
    ok = attempt.get("ok")
    ok_val = None if ok is None else (1 if ok else 0)
    return (
        series_id,
        _as_int(attempt.get("no")),
        ts,
        ok_val,
        _as_float(attempt.get("rtt_ms")),
        _as_str(attempt.get("error"), 200),
        _as_str(attempt.get("path"), 16),
    )