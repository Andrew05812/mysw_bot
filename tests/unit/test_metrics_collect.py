"""Unit tests for bot.metrics_collect_job — no SSH, no Docker, no Telegram."""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import conftest  # noqa: F401,E402  (fake env + data dir redirect)
import bot  # noqa: E402


@pytest.fixture
def isolated_store(monkeypatch):
    d = tempfile.mkdtemp(prefix="collect_test_")
    monkeypatch.setattr(bot, "METRICS_DB_FILE", os.path.join(d, "metrics.db"))
    monkeypatch.setattr(bot, "_metrics_store", None)
    monkeypatch.setitem(bot._metrics_prune_counter, "n", 0)
    yield bot.get_metrics_store()


def _run(context=None):
    import asyncio
    asyncio.run(bot.metrics_collect_job(context))


def test_collect_records_full_sample(monkeypatch, isolated_store):
    monkeypatch.setattr(bot, "host_collect_system_metrics", lambda i: {
        "ok": True, "cpu_percent": 12.5, "ram_percent": 40.0, "swap_percent": 0.0,
        "temp_c": 55.0, "disk_percent": 61.0, "rx_speed_bps": 1000.0, "tx_speed_bps": 200.0,
    })

    class _C:
        def list(self, filters=None):
            return [1, 2, 3]
    monkeypatch.setattr(bot, "docker_client", type("X", (), {"containers": _C()})())
    _run()
    rows = isolated_store.fetch(0, 10**12)
    assert len(rows) == 1
    vals = rows[0][1]
    assert vals["cpu_percent"] == 12.5
    assert vals["containers_running"] == 3.0


def test_collect_host_failure_still_stores_docker_count(monkeypatch, isolated_store):
    monkeypatch.setattr(bot, "host_collect_system_metrics", lambda i: {"ok": False})

    class _C:
        def list(self, filters=None):
            return [1]
    monkeypatch.setattr(bot, "docker_client", type("X", (), {"containers": _C()})())
    _run()
    rows = isolated_store.fetch(0, 10**12)
    assert len(rows) == 1
    assert rows[0][1] == {"containers_running": 1.0}  # no fabricated zeros


def test_collect_total_failure_records_nothing(monkeypatch, isolated_store):
    monkeypatch.setattr(bot, "host_collect_system_metrics",
                        lambda i: (_ for _ in ()).throw(RuntimeError("ssh down")))
    monkeypatch.setattr(bot, "docker_client", None)
    _run()
    assert isolated_store.count() == 0  # UNKNOWN stays UNKNOWN


def test_prune_triggers_after_12_samples(monkeypatch, isolated_store):
    monkeypatch.setattr(bot, "host_collect_system_metrics",
                        lambda i: {"ok": True, "cpu_percent": 1.0})
    monkeypatch.setattr(bot, "docker_client", None)
    calls = []
    real_prune = isolated_store.prune
    monkeypatch.setattr(isolated_store, "prune",
                        lambda *a: (calls.append(1), real_prune(*a))[1])
    for _ in range(13):
        _run()
    assert len(calls) == 1  # fired at the 12th successful record