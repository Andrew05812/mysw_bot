"""Bot Health Center backend for 3.9.0 (spec §9, architecture A6).

Pure module: bot.py wires it (job registry record_run calls, one background
job for event-loop lag + SQLite freshness). No Telegram imports here.

Self-diagnosis rule (§9): the SQLite check opens its OWN connection - it
never trusts the store/connection the bot normally uses, so a broken shared
connection cannot hide as "healthy".
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
import time
from typing import Optional

import infra_model as im

INTEGRITY_INTERVAL_SEC = 24 * 3600   # PRAGMA integrity check is expensive: daily
SQLITE_CHECK_INTERVAL_SEC = 300      # cheap stat/SELECT-1 check: every 5 min

# Module state persists for the process lifetime; on restart the next check
# runs immediately (honest: "unknown until measured").
_last_integrity_ts: Optional[int] = None


class JobRegistry:
    """Tracks background job liveness. UNKNOWN until the first run."""

    def __init__(self):
        self._jobs: dict[str, dict] = {}

    def record_run(self, name: str, *, duration_sec: Optional[float] = None,
                   error: Optional[str] = None, ts: Optional[int] = None):
        now = int(ts or time.time())
        entry = self._jobs.get(name) or {
            "first_ts": now, "runs": 0, "errors": 0,
            "last_ts": None, "last_duration": None, "last_error": None,
        }
        entry["runs"] += 1
        entry["last_ts"] = now
        entry["last_duration"] = round(duration_sec, 3) if duration_sec is not None else None
        if error:
            entry["errors"] += 1
            entry["last_error"] = str(error)[:200]
        self._jobs[name] = entry

    def snapshot(self, now: Optional[float] = None,
                 expected_interval: float = 600.0) -> dict:
        """Per-job freshness. Stale = last run older than 2x expected interval."""
        now = now if now is not None else time.time()
        out = {}
        for name, e in self._jobs.items():
            age = (now - e["last_ts"]) if e["last_ts"] else None
            status = im.UNKNOWN if age is None else (
                im.WARNING if age > 2 * expected_interval else im.NORMAL)
            if e["last_error"] and age is not None and age <= 2 * expected_interval:
                status = im.worst_status([status, im.WARNING])
            out[name] = {
                "last_ts": e["last_ts"],
                "age_sec": int(age) if age is not None else None,
                "runs": e["runs"],
                "errors": e["errors"],
                "last_error": e["last_error"],
                "status": status,
            }
        return out


async def measure_loop_lag_ms(delay: float = 0.2, timeout: float = 6.0) -> Optional[float]:
    """Event-loop lag: how long a timer scheduled for `delay` really waited.

    Returns None if the loop is so stuck the timer never fired within timeout
    (honest UNKNOWN, never a fabricated small number).
    """
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    fut = loop.create_future()

    def _cb():
        if not fut.done():
            fut.set_result(None)

    loop.call_later(delay, _cb)
    try:
        await asyncio.wait_for(fut, timeout=timeout)
    except asyncio.TimeoutError:
        return None
    return max(0.0, loop.time() - t0 - delay) * 1000.0


def sqlite_health(path: str, now: Optional[int] = None,
                  run_integrity: Optional[bool] = None) -> dict:
    """Cheap freshness check + daily integrity on a PRIVATE connection.

    run_integrity=None -> auto: run when no check within INTEGRITY_INTERVAL_SEC.
    Keys: size_bytes, wal_present, latency_ms, integrity(OK|FAILED|
    SKIPPED_DAILY|UNKNOWN), error. Never raises.
    """
    global _last_integrity_ts
    now = now if now is not None else int(time.time())
    out = {"size_bytes": None, "wal_present": False, "latency_ms": None,
           "integrity": "UNKNOWN", "error": None}
    try:
        out["size_bytes"] = os.path.getsize(path)
        out["wal_present"] = os.path.exists(path + "-wal")
    except OSError as exc:
        out["error"] = f"stat_failed:{type(exc).__name__}"
        return out
    conn = None
    try:
        t0 = time.monotonic()
        conn = sqlite3.connect(path, timeout=5.0)
        conn.execute("SELECT 1").fetchone()
        out["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        due = (run_integrity if run_integrity is not None else
               (_last_integrity_ts is None or
                now - _last_integrity_ts >= INTEGRITY_INTERVAL_SEC))
        if due:
            cur = conn.execute("PRAGMA integrity_check").fetchone()
            ok = bool(cur) and cur[0] == "ok"
            out["integrity"] = "OK" if ok else "FAILED"
            _last_integrity_ts = now
        else:
            out["integrity"] = "SKIPPED_DAILY"
    except sqlite3.Error as exc:
        out["error"] = f"sqlite:{type(exc).__name__}"
        if out["integrity"] == "UNKNOWN":
            out["integrity"] = "FAILED"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return out


def outbox_stats(fetch_fn) -> Optional[dict]:
    """Wraps a callable returning outbox counters; failures are honest None."""
    try:
        stats = fetch_fn()
        return stats if isinstance(stats, dict) else None
    except Exception:
        return None