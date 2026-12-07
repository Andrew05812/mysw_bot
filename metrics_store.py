"""Time-series storage for server metrics (SQLite + WAL).

Design notes (mysw_bot 3.6.0):
  * One wide table `samples(ts, ...)`; missing values are stored as NULL so a
    partially failed collection never blocks the others.
  * WAL mode keeps the periodic writer from blocking readers (bot UI queries).
  * Retention is time-based (default 7 days) plus a hard row cap so a broken
    collector can never grow the DB without bound.
  * Corruption recovery: any sqlite3.DatabaseError quarantines the file
    (metrics.db.corrupt-<ts>) and re-initializes an empty database instead of
    crashing the bot. History is disposable data; availability is not.
  * All functions are synchronous and cheap; bot.py must call them via
    asyncio.to_thread so the event loop is never blocked.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager

# Metric columns we accept. Order defines SELECT order.
METRICS = (
    "cpu_percent",
    "ram_percent",
    "swap_percent",
    "temp_c",
    "disk_percent",
    "net_rx_bps",
    "net_tx_bps",
    "containers_running",
)

DEFAULT_RETENTION_SEC = 7 * 24 * 3600
DEFAULT_MAX_ROWS = 40000  # ~5min interval for 7 days is ~2000; cap is headroom.
_SPARK = " ▁▂▃▄▅▆▇█"


class MetricsStore:
    def __init__(self, path: str, retention_sec: int = DEFAULT_RETENTION_SEC,
                 max_rows: int = DEFAULT_MAX_ROWS):
        self.path = path
        self.retention_sec = retention_sec
        self.max_rows = max_rows
        self._ensure_schema()

    # ---- internals -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except Exception:
            # Close the handle before re-raising: an open fd on a corrupt file
            # would block quarantine rename on Windows.
            conn.close()
            raise
        return conn

    @contextmanager
    def _txn(self):
        """Transactional connection that is always closed on exit.

        ``with sqlite3.connect(...)`` only commits/rolls back; on Windows the
        still-open handle keeps the file locked and breaks quarantine-rename
        of a corrupt DB (os.replace fails while a connection is open).
        """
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
        cols = ",\n        ".join(f"{m} REAL" for m in METRICS)
        try:
            with self._txn() as conn:
                conn.execute(
                    f"CREATE TABLE IF NOT EXISTS samples (\n"
                    f"        ts INTEGER NOT NULL,\n        {cols}\n    )")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts)")
        except sqlite3.DatabaseError:
            self._quarantine_and_init(cols)

    def _quarantine_and_init(self, cols: str) -> None:
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.exists(self.path + suffix):
                    os.replace(self.path + suffix,
                               f"{self.path}.corrupt-{int(time.time())}{suffix}")
            except OSError:
                pass
        with self._txn() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS samples (\n"
                f"        ts INTEGER NOT NULL,\n        {cols}\n    )")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts)")

    # ---- writes ----------------------------------------------------------
    def record(self, ts: int, values: dict) -> bool:
        """Insert one sample. Unknown keys are ignored; missing ones are NULL.

        Returns True on success, False if the write failed (logged by caller).
        """
        cols = [m for m in METRICS if m in values]
        if not cols:
            return False
        sql = (f"INSERT INTO samples (ts, {', '.join(cols)}) "
               f"VALUES (?, {', '.join('?' * len(cols))})")
        params = [ts] + [values[m] for m in cols]
        try:
            with self._txn() as conn:
                conn.execute(sql, params)
            return True
        except sqlite3.DatabaseError:
            # Corrupt file: quarantine, re-init, retry once.
            self._quarantine_and_init(",\n        ".join(f"{m} REAL" for m in METRICS))
            try:
                with self._txn() as conn:
                    conn.execute(sql, params)
                return True
            except sqlite3.DatabaseError:
                return False

    def prune(self, now: int | None = None) -> int:
        """Drop rows older than retention and enforce the row cap. Returns deleted count."""
        now = now if now is not None else int(time.time())
        cutoff = now - self.retention_sec
        deleted = 0
        try:
            with self._txn() as conn:
                cur = conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
                deleted = cur.rowcount if cur.rowcount > 0 else 0
                total = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
                if total > self.max_rows:
                    # Keep the newest max_rows rows.
                    keep_before = conn.execute(
                        "SELECT ts FROM samples ORDER BY ts DESC LIMIT 1 OFFSET ?",
                        (self.max_rows - 1,)).fetchone()
                    if keep_before:
                        cur2 = conn.execute("DELETE FROM samples WHERE ts < ?", (keep_before[0],))
                        deleted += max(cur2.rowcount, 0)
            # Checkpoint outside the write transaction (TRUNCATE fails inside one).
            try:
                with self._txn() as conn:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            return deleted
        except sqlite3.DatabaseError:
            return 0

    # ---- reads -----------------------------------------------------------
    def fetch(self, ts_from: int, ts_to: int) -> list[tuple]:
        """Raw rows as (ts, {metric: value})."""
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT ts, " + ", ".join(METRICS) +
                    " FROM samples WHERE ts >= ? AND ts <= ? ORDER BY ts",
                    (ts_from, ts_to)).fetchall()
        except sqlite3.DatabaseError:
            return []
        out = []
        for row in rows:
            vals = {m: row[i + 1] for i, m in enumerate(METRICS) if row[i + 1] is not None}
            out.append((row[0], vals))
        return out

    def series(self, metric: str, ts_from: int, ts_to: int, max_points: int = 24) -> list[tuple]:
        """Downsampled average series: [(bucket_ts, avg_value), ...] (NULLs skipped).

        Buckets are equal-width across [ts_from, ts_to]. Buckets with no data
        are omitted so charts do not fabricate zeros for outages.
        """
        if metric not in METRICS or ts_to <= ts_from or max_points < 1:
            return []
        span = ts_to - ts_from
        width = span / max_points
        points: list[tuple] = []
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    f"SELECT ts, {metric} FROM samples WHERE ts >= ? AND ts <= ? AND {metric} IS NOT NULL ORDER BY ts",
                    (ts_from, ts_to)).fetchall()
        except sqlite3.DatabaseError:
            return []
        acc: dict[int, list] = {}
        for ts, val in rows:
            idx = min(int((ts - ts_from) / width), max_points - 1)
            acc.setdefault(idx, []).append(val)
        for idx in sorted(acc):
            vals = acc[idx]
            points.append((ts_from + int(idx * width), sum(vals) / len(vals)))
        return points

    def stats(self, metric: str, ts_from: int, ts_to: int) -> dict | None:
        """{min, max, avg, count} for a metric window, or None when no data."""
        if metric not in METRICS:
            return None
        try:
            with self._txn() as conn:
                row = conn.execute(
                    f"SELECT MIN({metric}), MAX({metric}), AVG({metric}), COUNT({metric}) "
                    f"FROM samples WHERE ts >= ? AND ts <= ?",
                    (ts_from, ts_to)).fetchone()
        except sqlite3.DatabaseError:
            return None
        if not row or not row[3]:
            return None
        return {"min": row[0], "max": row[1], "avg": row[2], "count": row[3]}

    def latest(self, metrics: tuple = METRICS) -> dict:
        """Most recent value per metric: {metric: (ts, value)}. Used for 'UNKNOWN when absent'."""
        result: dict = {}
        try:
            with self._txn() as conn:
                for m in metrics:
                    if m not in METRICS:
                        continue
                    row = conn.execute(
                        f"SELECT ts, {m} FROM samples WHERE {m} IS NOT NULL ORDER BY ts DESC LIMIT 1").fetchone()
                    if row:
                        result[m] = (row[0], row[1])
        except sqlite3.DatabaseError:
            pass
        return result

    def outages(self, ts_from: int, ts_to: int, max_gap_sec: int = 1800) -> list[tuple]:
        """Gaps longer than max_gap_sec with no samples: [(gap_start, gap_end), ...]."""
        try:
            with self._txn() as conn:
                rows = [r[0] for r in conn.execute(
                    "SELECT DISTINCT ts FROM samples WHERE ts >= ? AND ts <= ? ORDER BY ts",
                    (ts_from, ts_to)).fetchall()]
        except sqlite3.DatabaseError:
            return []
        if not rows:
            return [(ts_from, ts_to)]
        gaps = []
        prev = rows[0]
        for ts in rows[1:]:
            if ts - prev > max_gap_sec:
                gaps.append((prev, ts))
            prev = ts
        return gaps

    def count(self) -> int:
        try:
            with self._txn() as conn:
                return conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        except sqlite3.DatabaseError:
            return 0


def sparkline(points: list[tuple], low: float | None = None, high: float | None = None) -> str:
    """Render [(ts, value)] as a compact unicode bar string for Telegram."""
    if not points:
        return "—"
    values = [v for _, v in points]
    lo = low if low is not None else min(values)
    hi = high if high is not None else max(values)
    if hi <= lo:
        return _SPARK[4] * len(points)
    bars = "".join(_SPARK[min(8, max(1, int((v - lo) / (hi - lo) * 8) or 1))] for v in values)
    return bars