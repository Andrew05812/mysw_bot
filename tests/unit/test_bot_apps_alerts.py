"""Glue tests for apps live status + alert config toggles in bot.py.

Isolated: monkeypatched host_run / docker_client / config files. No production
Docker, no Telegram API, no host commands (spec §11).
"""
import asyncio

import pytest

import apps_registry
import bot


class _FakeContainer:
    def __init__(self, name, status):
        self.name = name
        self.status = status


class _FakeContainers:
    def __init__(self, items):
        self._items = items

    def list(self, all=True):  # noqa: A002 - matches docker SDK signature
        return list(self._items)


class _FakeDockerClient:
    def __init__(self, items):
        self.containers = _FakeContainers(items)


class TestAppsStatusSync:
    def test_systemd_parsing(self, monkeypatch):
        units = apps_registry.systemd_units()
        assert units, "registry must define systemd apps"
        states = ["active"] * len(units)
        states[units.index("xray")] = "failed"
        states[units.index("cloudflared")] = "inactive"
        monkeypatch.setattr(bot, "docker_client", None)
        monkeypatch.setattr(bot, "host_run",
                            lambda cmd, timeout=10: "\n".join(states))
        st = bot._apps_status_sync()
        assert st["xray"] == "failed"
        assert st["cloudflared"] == "inactive"
        assert st["tgvideo"] == "active"
        assert st["dashboard"] == "active"

    def test_systemd_error_output_ignored(self, monkeypatch):
        monkeypatch.setattr(bot, "docker_client", None)
        monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=10: "❌ SSH error: boom")
        st = bot._apps_status_sync()
        assert st == {}

    def test_systemd_garbage_lines_filtered(self, monkeypatch):
        units = apps_registry.systemd_units()
        # systemctl sometimes prints warnings between states
        out = "\n".join(["Warning: some journal noise"] +
                        ["active" if i != 0 else "activating" for i in range(len(units))])
        monkeypatch.setattr(bot, "docker_client", None)
        monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=10: out)
        st = bot._apps_status_sync()
        assert st["tgvideo"] == "activating"
        assert st["xray"] == "active"

    def test_docker_exact_and_prefix(self, monkeypatch):
        monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=10: "")
        monkeypatch.setattr(bot, "docker_client", _FakeDockerClient([
            _FakeContainer("mybot", "running"),
            _FakeContainer("uptime-kuma", "exited"),
            _FakeContainer("samba", "running"),
            _FakeContainer("railwaywizzard-app-1", "running"),
            _FakeContainer("railwaywizzard-db-1", "running"),
            _FakeContainer("tg-ws-proxy-test", "running"),
        ]))
        st = bot._apps_status_sync()
        assert st["mybot"] == "running"
        assert st["uptimekuma"] == "exited"
        assert st["railwaywizzard"] == "running"

    def test_docker_prefix_partial(self, monkeypatch):
        monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=10: "")
        monkeypatch.setattr(bot, "docker_client", _FakeDockerClient([
            _FakeContainer("railwaywizzard-app-1", "running"),
            _FakeContainer("railwaywizzard-db-1", "exited"),
        ]))
        st = bot._apps_status_sync()
        assert st["railwaywizzard"] == "mixed"

    def test_docker_missing_container_is_none(self, monkeypatch):
        monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=10: "")
        monkeypatch.setattr(bot, "docker_client", _FakeDockerClient([]))
        st = bot._apps_status_sync()
        assert st["mybot"] is None

    def test_apps_live_status_swallows_errors(self, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("host down")
        monkeypatch.setattr(bot, "_apps_status_sync", boom)
        assert asyncio.run(bot.apps_live_status()) == {}


class TestAlertConfigToggles:
    @pytest.fixture
    def alert_files(self, monkeypatch, tmp_path):
        cfg = tmp_path / "alert_config.json"
        st = tmp_path / "alert_state.json"
        monkeypatch.setattr(bot, "ALERT_CONFIG_FILE", str(cfg))
        monkeypatch.setattr(bot, "ALERT_STATE_FILE", str(st))
        monkeypatch.setattr(bot, "_alert_engine", None)
        yield cfg, st
        bot._alert_engine = None

    def test_screen_renders(self, alert_files):
        text, rows = bot._alerts_screen()
        assert "Alert Center" in text
        assert any(cb == "alerts_maint" for row in rows for _, cb in row)

    def test_maintenance_toggle_roundtrip(self, alert_files):
        cfg = bot.load_json_file(bot.ALERT_CONFIG_FILE, {})
        cfg["maintenance"] = not bool(cfg.get("maintenance", False))
        bot._save_alert_config(cfg)
        assert bot.get_alert_engine().config.get("maintenance") is True
        cfg = bot.load_json_file(bot.ALERT_CONFIG_FILE, {})
        cfg["maintenance"] = not bool(cfg.get("maintenance", False))
        bot._save_alert_config(cfg)
        assert bot.get_alert_engine().config.get("maintenance") is False

    def test_rule_toggle_persists_and_reloads(self, alert_files):
        engine = bot.get_alert_engine()
        assert engine.rules["cpu"].get("enabled", True) is True
        cfg = bot.load_json_file(bot.ALERT_CONFIG_FILE, {})
        rules = cfg.setdefault("rules", {})
        rules["cpu"] = {"enabled": False}
        cfg["rules"] = rules
        bot._save_alert_config(cfg)
        engine2 = bot.get_alert_engine()
        assert engine2.rules["cpu"]["enabled"] is False
        # thresholds from defaults survive the toggle
        assert engine2.rules["cpu"]["warn"] == 85.0
        # toggling back on
        cfg = bot.load_json_file(bot.ALERT_CONFIG_FILE, {})
        cfg["rules"]["cpu"] = {"enabled": True}
        bot._save_alert_config(cfg)
        assert bot.get_alert_engine().rules["cpu"]["enabled"] is True