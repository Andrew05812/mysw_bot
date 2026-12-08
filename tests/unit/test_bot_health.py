"""Unit tests for bot_health (3.9.0 §9, architecture A6)."""
import asyncio
import os
import sqlite3

import pytest

import bot_health
import infra_model as im


class TestJobRegistry:
    def test_empty_registry(self):
        assert bot_health.JobRegistry().snapshot() == {}

    def test_first_run_fresh_is_normal(self):
        reg = bot_health.JobRegistry()
        reg.record_run("j1", ts=1000)
        snap = reg.snapshot(now=1060)
        assert snap["j1"]["status"] == im.NORMAL
        assert snap["j1"]["runs"] == 1
        assert snap["j1"]["age_sec"] == 60

    def test_stale_job_is_warning_not_unknown(self):
        reg = bot_health.JobRegistry()
        reg.record_run("j1", ts=1000)
        snap = reg.snapshot(now=1000 + 2 * 600 + 1)
        assert snap["j1"]["status"] == im.WARNING

    def test_recent_error_flags_warning(self):
        reg = bot_health.JobRegistry()
        reg.record_run("j1", ts=1000, error="TimeoutError")
        snap = reg.snapshot(now=1060)
        assert snap["j1"]["status"] == im.WARNING
        assert snap["j1"]["errors"] == 1

    def test_no_data_never_normal(self):
        reg = bot_health.JobRegistry()
        reg.record_run("j1", ts=1000)
        # a job the registry never saw is simply absent; a job seen once but
        # queried before... covered by runs bookkeeping
        assert "j2" not in reg.snapshot(now=1060)


class TestLoopLag:
    def test_idle_loop_small_lag(self):
        lag = asyncio.run(bot_health.measure_loop_lag_ms(delay=0.05))
        assert lag is not None
        assert lag < 500.0  # generous bound for CI machines

    def test_blocked_loop_returns_none_or_large(self):
        import time as _t

        async def _block():
            _t.sleep(1.0)  # blocks the loop deliberately
            return None

        async def _run():
            # schedule blocker then measure with tiny timeout
            task = asyncio.create_task(_block())
            lag = await bot_health.measure_loop_lag_ms(delay=0.05, timeout=0.2)
            await task
            return lag

        lag = asyncio.run(_run())
        assert lag is None or lag >= 900.0  # honest: None or big, never small


class TestSqliteHealth:
    def _make_db(self, tmp_path, rows=10):
        path = str(tmp_path / "h.db")
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE t(x)")
        conn.executemany("INSERT INTO t VALUES(?)", [(i,) for i in range(rows)])
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.close()
        return path

    def test_healthy_db(self, tmp_path):
        path = self._make_db(tmp_path)
        info = bot_health.sqlite_health(path, now=1000)
        assert info["error"] is None
        assert info["size_bytes"] > 0
        assert info["latency_ms"] is not None
        assert info["integrity"] == "OK"

    def test_missing_db_honest_error(self, tmp_path):
        info = bot_health.sqlite_health(str(tmp_path / "nope.db"), now=1000)
        assert info["error"] is not None or info["integrity"] == "FAILED"
        assert info["size_bytes"] is None

    def test_integrity_runs_once_per_day(self, tmp_path):
        path = self._make_db(tmp_path)
        bot_health._last_integrity_ts = None
        first = bot_health.sqlite_health(path, now=10_000)
        assert first["integrity"] == "OK"
        second = bot_health.sqlite_health(path, now=10_000 + 60)
        assert second["integrity"] == "SKIPPED_DAILY"
        third = bot_health.sqlite_health(path, now=10_000 + 25 * 3600)
        assert third["integrity"] == "OK"  # daily window elapsed

    def test_corrupt_db_detected(self, tmp_path):
        path = str(tmp_path / "bad.db")
        with open(path, "wb") as f:
            f.write(b"this is not a sqlite file" * 100)
        bot_health._last_integrity_ts = None
        info = bot_health.sqlite_health(path, now=1000)
        assert info["integrity"] == "FAILED"

    def test_never_raises(self, tmp_path):
        # directory instead of file
        info = bot_health.sqlite_health(str(tmp_path), now=1000)
        assert info["error"] is not None or info["integrity"] in ("FAILED", "UNKNOWN")


class TestOutboxStats:
    def test_ok(self):
        assert bot_health.outbox_stats(lambda: {"pending": 3}) == {"pending": 3}

    def test_failure_is_none(self):
        def boom():
            raise RuntimeError("db down")
        assert bot_health.outbox_stats(boom) is None

    def test_wrong_type_is_none(self):
        assert bot_health.outbox_stats(lambda: "nope") is None