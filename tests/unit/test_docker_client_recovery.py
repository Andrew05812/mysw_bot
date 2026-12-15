"""Unit tests for Docker client availability and recovery (S2 fix).

Covers:
- init_docker_client(): None when the Docker proxy is unavailable at start
  (from_env failure or failed ping), client object on success;
- docker_reconnect_loop(): recovery after transient failures and event-monitor
  re-arm; start_docker_reconnect_monitor() spawn/guard behaviour;
- _collect_container_metric_rows(): honest UNKNOWN when the stats endpoint
  is denied (proxy 403 scenario), correct CPU/mem/restart math on success.
"""
import types

import bot


# ── init_docker_client ──────────────────────────────────────────────


def test_init_returns_none_when_from_env_raises(monkeypatch):
    def boom():
        raise RuntimeError("proxy unavailable")

    monkeypatch.setattr(bot.docker, "from_env", boom)
    assert bot.init_docker_client() is None


def test_init_returns_none_when_ping_raises(monkeypatch):
    class BadClient:
        def ping(self):
            raise RuntimeError("connection refused")

    monkeypatch.setattr(bot.docker, "from_env", lambda: BadClient())
    assert bot.init_docker_client() is None


def test_init_returns_client_on_success(monkeypatch):
    class OkClient:
        def ping(self):
            return True

    client = OkClient()
    monkeypatch.setattr(bot.docker, "from_env", lambda: client)
    assert bot.init_docker_client() is client


# ── docker_reconnect_loop / start_docker_reconnect_monitor ──────────


def test_reconnect_loop_recovers_and_rearms_monitor(monkeypatch):
    class OkClient:
        def ping(self):
            return True

    calls = {"from_env": 0}

    def flaky_from_env():
        calls["from_env"] += 1
        if calls["from_env"] < 3:
            raise RuntimeError("proxy not listening yet")
        return OkClient()

    monitor_calls = []
    monkeypatch.setattr(bot.docker, "from_env", flaky_from_env)
    monkeypatch.setattr(
        bot, "start_docker_event_monitor", lambda: monitor_calls.append(1))
    monkeypatch.setattr(bot, "DOCKER_RECONNECT_INTERVAL", 0)
    monkeypatch.setattr(bot, "docker_client", None)

    bot.docker_reconnect_loop()

    assert calls["from_env"] == 3
    assert bot.docker_client is not None
    assert monitor_calls == [1]


def test_reconnect_monitor_spawns_thread_when_client_missing(monkeypatch):
    created = []
    monkeypatch.setattr(bot, "docker_client", None)

    class FakeThread:
        def __init__(self, target=None, name=None, daemon=None):
            created.append({"target": target, "name": name, "daemon": daemon})

        def start(self):
            pass

    monkeypatch.setattr(bot, "threading",
                        types.SimpleNamespace(Thread=FakeThread))
    bot.start_docker_reconnect_monitor()

    assert len(created) == 1
    assert created[0]["target"] is bot.docker_reconnect_loop
    assert created[0]["name"] == "mybot-docker-reconnect"
    assert created[0]["daemon"] is True


def test_reconnect_monitor_guard_when_client_present(monkeypatch):
    created = []

    class FakeThread:
        def __init__(self, **kw):
            created.append(kw)

        def start(self):
            pass

    monkeypatch.setattr(bot, "docker_client", object())
    monkeypatch.setattr(bot, "threading",
                        types.SimpleNamespace(Thread=FakeThread))
    bot.start_docker_reconnect_monitor()

    assert created == []


# ── _collect_container_metric_rows ──────────────────────────────────


def _make_client(containers):
    return types.SimpleNamespace(
        containers=types.SimpleNamespace(
            list=lambda filters=None: containers))


class _StatsContainer:
    def __init__(self, name, stats=None, stats_error=None, attrs=None):
        self.name = name
        self._stats = stats
        self._stats_error = stats_error
        self.attrs = attrs or {}

    def stats(self, stream=False):
        if self._stats_error:
            raise self._stats_error
        return self._stats


def test_stats_list_failure_returns_empty(monkeypatch):
    def boom(filters=None):
        raise RuntimeError("proxy down")

    monkeypatch.setattr(
        bot, "docker_client",
        types.SimpleNamespace(containers=types.SimpleNamespace(list=boom)))
    assert bot._collect_container_metric_rows() == []


def test_stats_denied_keeps_restart_count(monkeypatch):
    # Proxy denies /containers/<id>/stats (403): stats() raises, but
    # restart_count from container attrs is still collected (honest partial).
    c = _StatsContainer("bot", stats_error=RuntimeError("403 Client Error"),
                        attrs={"RestartCount": 3})
    monkeypatch.setattr(bot, "docker_client", _make_client([c]))

    rows = bot._collect_container_metric_rows()

    assert rows == [("bot", "restart_count", 3.0)]


def test_stats_success_math(monkeypatch):
    stats = {
        "cpu_stats": {"cpu_usage": {"total_usage": 200},
                      "system_cpu_usage": 2000, "online_cpus": 4},
        "precpu_stats": {"cpu_usage": {"total_usage": 100},
                         "system_cpu_usage": 1000},
        "memory_stats": {"usage": 50 * 1024 * 1024},
    }
    c = _StatsContainer("web", stats=stats, attrs={"RestartCount": 2})
    monkeypatch.setattr(bot, "docker_client", _make_client([c]))

    rows = bot._collect_container_metric_rows()

    assert ("web", "cpu_percent", 40.0) in rows
    assert ("web", "mem_usage_mb", 50.0) in rows
    assert ("web", "restart_count", 2.0) in rows