"""Bot-level integration tests for the alert engine wiring (no network/docker)."""
import json
import os

import pytest

import bot


@pytest.fixture
def isolated_engine(tmp_data_dir, monkeypatch):
    cfg = os.path.join(str(tmp_data_dir), "alert_config.json")
    st = os.path.join(str(tmp_data_dir), "alert_state.json")
    monkeypatch.setattr(bot, "ALERT_CONFIG_FILE", cfg)
    monkeypatch.setattr(bot, "ALERT_STATE_FILE", st)
    monkeypatch.setattr(bot, "_alert_engine", None)
    yield cfg, st
    monkeypatch.setattr(bot, "_alert_engine", None)


def test_lazy_engine_creation_and_persistence(isolated_engine):
    cfg_path, st_path = isolated_engine
    e1 = bot.get_alert_engine()
    assert os.path.exists(st_path) is False  # lazy: nothing written yet
    e1.evaluate("cpu", 90, 100)
    e1.evaluate("cpu", 90, 101)
    bot.save_json_file(bot.ALERT_STATE_FILE, e1.state)
    # new engine instance loads persisted state
    monkey_reset = bot._alert_engine
    bot._alert_engine = None
    e2 = bot.get_alert_engine()
    assert e2.rule_state("cpu")["level"] == 1
    assert e2.active_incidents() == ["cpu"]
    bot._alert_engine = monkey_reset


def test_engine_config_file_overrides(isolated_engine):
    cfg_path, _ = isolated_engine
    with open(cfg_path, "w") as f:
        json.dump({"maintenance": True, "rules": {"cpu": {"warn": 60.0}}}, f)
    e = bot.get_alert_engine()
    assert e.config.get("maintenance") is True
    assert e.rules["cpu"]["warn"] == 60.0
    # rule disabled via False
    with open(cfg_path, "w") as f:
        json.dump({"rules": {"ram": False}}, f)
    bot.reload_alert_config()
    e2 = bot.reload_alert_config()
    assert e2.rules["ram"]["enabled"] is False


def test_reload_alert_config_returns_fresh(isolated_engine):
    e1 = bot.get_alert_engine()
    e2 = bot.reload_alert_config()
    assert e2 is not e1


def test_format_alert_event():
    txt = bot.format_alert_event({"type": "alert", "rule": "cpu", "level": 2, "value": 97.3})
    assert "CPU" in txt and "97.3" in txt and "CRITICAL" in txt
    txt = bot.format_alert_event({"type": "alert", "rule": "ram", "level": 1, "value": 88.0})
    assert "WARNING" in txt
    txt = bot.format_alert_event({"type": "recovery", "rule": "disk", "value": 50.0})
    assert "восстановлено" in txt
    txt = bot.format_alert_event({"type": "alert", "rule": "internet", "level": 2, "value": False})
    assert "Интернет" in txt


def test_backup_config_has_last_run_ts():
    assert "last_run_ts" in bot.DEFAULT_BACKUP_CONFIG
    assert bot.DEFAULT_BACKUP_CONFIG["last_run_ts"] == 0


def test_monitor_uses_engine_without_crash(isolated_engine, monkeypatch):
    """monitor() must run end-to-end with stubbed metric/docker/poll inputs."""
    import asyncio

    def fake_metrics(interval_seconds=1.0):
        return {"ok": True, "cpu_percent": 95.0, "ram_percent": 50.0,
                "temp_c": 60.0, "disk_percent": 40.0}

    sent = []

    class FakeBot:
        async def send_message(self, chat_id, text, **kw):
            sent.append(text)

    class FakeCtx:
        bot = FakeBot()

    monkeypatch.setattr(bot, "host_collect_system_metrics", fake_metrics)
    monkeypatch.setattr(bot, "docker_client", None)
    monkeypatch.setattr(bot, "_poll_state", {"unavailable_since": None, "failures": 0})
    monkeypatch.setattr(bot, "backup_config", {"last_run_ts": 0, "backup_root": "/tmp"})
    monkeypatch.setattr(bot, "autoheal_tick", lambda: [])
    monkeypatch.setattr(bot, "scheduler_tick", lambda: [])
    monkeypatch.setattr(bot, "ADMIN_ID", 1)
    monkeypatch.setattr(bot, "ADMIN_IDS", {1})

    def _install_store(monkeypatch):
        import os
        import tempfile
        import time

        import security_store
        path = os.path.join(tempfile.mkdtemp(prefix="mybot_alert_"), "security.db")
        store = security_store.SecurityStore(path)
        store.bootstrap_env_password(bot.ACCESS_PASSWORD)
        store.create_session(1, time.time())  # account 1 -> notify recipient
        monkeypatch.setattr(bot, "_security_store", store)

    _install_store(monkeypatch)

    asyncio.run(bot.monitor(FakeCtx()))
    # two consecutive 95% samples are needed (confirm=2); first monitor run
    # produces the alert only if already pending — run monitor twice
    asyncio.run(bot.monitor(FakeCtx()))
    assert any("CPU" in t and "CRITICAL" in t for t in sent)
    # docker_api rule: docker_client None -> alert too
    assert any("Docker API" in t for t in sent)