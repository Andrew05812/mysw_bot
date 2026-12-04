"""Unit tests for polling self-healing and message safety helpers."""
import json
import os

import bot
import harness as H


class _Task:
    def __init__(self, done):
        self._done = done

    def done(self):
        return self._done


class _Updater:
    def __init__(self, running, task_done=None):
        self.running = running
        if task_done is not None:
            self._Updater__polling_task = _Task(task_done)


class _App:
    def __init__(self, updater):
        self.updater = updater


def test_healthy_requires_updater():
    assert bot.polling_is_healthy(_App(None)) is False


def test_healthy_requires_running():
    assert bot.polling_is_healthy(_App(_Updater(False))) is False


def test_healthy_detects_finished_task():
    assert bot.polling_is_healthy(_App(_Updater(True, True))) is False


def test_healthy_when_task_alive():
    assert bot.polling_is_healthy(_App(_Updater(True, False))) is True


def test_fit_message_truncates_long_text():
    text = "a" * 9000
    fitted = bot.fit_message(text)
    assert len(fitted) <= 4096


def test_fit_message_balances_fence():
    fence = "`" * 3
    fitted = bot.fit_message(fence + ("x" * 8000))
    assert fitted.count(fence) % 2 == 0


class _FakeBotAPI:
    def __init__(self):
        self.pings = 0

    async def get_me(self):
        self.pings += 1
        return object()


class _FakeUpdater:
    def __init__(self, running, task_done):
        self.running = running
        self._Updater__polling_task = _Task(task_done)
        self.stops = 0
        self.starts = []

    async def stop(self):
        self.stops += 1
        self.running = False

    async def start_polling(self, **kwargs):
        self.starts.append(kwargs)
        self.running = True
        self._Updater__polling_task = _Task(False)


class _Ctx:
    def __init__(self, app):
        self.application = app


def test_watchdog_restarts_dead_polling(tmp_data_dir, monkeypatch):
    import asyncio
    import types

    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_restart_lock", None)
    monkeypatch.setattr(bot, "_poll_state",
                        {"failures": 3, "restarts": 0,
                         "last_ok": None, "last_error": None})
    updater = _FakeUpdater(False, True)
    api = _FakeBotAPI()
    app = types.SimpleNamespace(updater=updater, bot=api)
    asyncio.run(bot.poll_watchdog(_Ctx(app)))
    assert updater.starts
    assert updater.starts[0]["drop_pending_updates"] is False
    data = json.load(open(hb, encoding="utf-8"))
    assert data["polling"] is True
    assert data["restarts"] == 1


def test_watchdog_keeps_healthy_polling_unrestarted(tmp_data_dir, monkeypatch):
    import asyncio
    import types

    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_restart_lock", None)
    updater = _FakeUpdater(True, False)
    api = _FakeBotAPI()
    app = types.SimpleNamespace(updater=updater, bot=api)
    asyncio.run(bot.poll_watchdog(_Ctx(app)))
    assert updater.starts == []
    assert updater.stops == 0

def test_write_heartbeat(tmp_data_dir, monkeypatch):
    target = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", target)
    monkeypatch.setattr(bot, "_poll_state", {"failures": 0, "restarts": 2,
                                             "last_ok": None, "last_error": None})
    bot.write_heartbeat(True, "unit")
    data = json.load(open(target, encoding="utf-8"))
    assert data["polling"] is True
    assert data["restarts"] == 2
    assert not os.path.exists(target + ".tmp")


def test_transient_errors_are_classified():
    assert bot.is_transient_telegram_error(Exception("Invalid server response"))
    assert bot.is_transient_telegram_error(Exception("502 Bad Gateway"))
    assert bot.is_transient_telegram_error(Exception("Connection reset by peer"))
    assert not bot.is_transient_telegram_error(Exception("Bad Request: chat not found"))
    assert not bot.is_transient_telegram_error(Exception("Message is too long"))


async def _no_sleep(_seconds):
    return None


def test_screen_is_retried_after_gateway_error(monkeypatch):
    """Two Cloudflare 502s in a row must not cost the user the screen."""
    import asyncio
    import types

    from telegram.error import TelegramError

    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {H.USER_ID})
    monkeypatch.setattr(bot, "_AUTH_SESSIONS", {H.USER_ID: 10 ** 9})
    monkeypatch.setattr(bot.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(bot, "get_system_stats", lambda: "📊 status screen")
    rec = H.Recorder()

    class FlakyQuery(H.FakeCallbackQuery):
        attempts = 0

        async def edit_message_text(self, text=None, **kw):
            type(self).attempts += 1
            if type(self).attempts < 3:
                raise TelegramError("Invalid server response")
            rec.add("edit_message_text", text, **kw)
            return self.message

    query = FlakyQuery(rec, "status")
    asyncio.run(
        bot.callback(
            types.SimpleNamespace(callback_query=query),
            H.FakeContext(rec),
        )
    )
    screens = [call for call in rec.calls if call["api"] == "edit_message_text"]
    assert FlakyQuery.attempts == 3
    assert screens, rec.calls
    assert screens[-1]["text"]


# --- 3.5.4: polling observability (long outages must be visible, no spam) ---

class _Clock:
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, secs):
        self.now += secs


class _FailingBotAPI:
    """get_me always raises (simulates network / API proxy down)."""

    def __init__(self, msg="TimeoutError: connect timed out"):
        self.msg = msg
        self.pings = 0

    async def get_me(self):
        self.pings += 1
        raise Exception(self.msg)


def _base_poll_state():
    return {"failures": 0, "restarts": 0, "last_ok": None, "last_error": None,
            "last_success": None, "unavailable_since": None, "last_retry_log": None}


def test_outage_alive_task_is_observed_not_restarted(tmp_data_dir, monkeypatch, capsys):
    """Task alive but API unreachable -> clear log, honest heartbeat, NO restart."""
    import asyncio, types
    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_restart_lock", None)
    monkeypatch.setattr(bot, "_poll_state", _base_poll_state())
    updater = _FakeUpdater(True, False)          # task alive
    api = _FailingBotAPI()                        # network down
    app = types.SimpleNamespace(updater=updater, bot=api)
    asyncio.run(bot.poll_watchdog(_Ctx(app)))
    out = capsys.readouterr().out
    # A clear, greppable state-transition event appears exactly once.
    assert out.count("polling_unavailable") == 1
    assert "API unreachable" in out
    # No misleading recovery claim, and no restart churn.
    assert "polling_recovered" not in out
    assert "polling_watchdog_restart" not in out
    assert updater.starts == [] and updater.stops == 0
    data = json.load(open(hb, encoding="utf-8"))
    assert data["polling"] is False               # honest: bot is NOT receiving
    assert bot._poll_state["unavailable_since"] is not None


def test_outage_then_recovery_reports_duration(tmp_data_dir, monkeypatch, capsys):
    """Unavailable then recovered -> exactly one recovered log with ~duration."""
    import asyncio, types
    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_restart_lock", None)
    clock = _Clock()
    monkeypatch.setattr(bot.time, "time", clock)
    monkeypatch.setattr(bot, "_poll_state", _base_poll_state())
    updater = _FakeUpdater(True, False)
    app = types.SimpleNamespace(updater=updater, bot=_FailingBotAPI())
    asyncio.run(bot.poll_watchdog(_Ctx(app)))          # t=0: goes unavailable
    clock.advance(20 * 60)                              # 20-minute outage
    app = types.SimpleNamespace(updater=updater, bot=_FakeBotAPI())  # recovers
    out_before = capsys.readouterr().out
    asyncio.run(bot.poll_watchdog(_Ctx(app)))          # t=20min: recovers
    out = capsys.readouterr().out
    assert out.count("polling_recovered") == 1
    assert "20 min" in out
    assert bot._poll_state["unavailable_since"] is None
    data = json.load(open(hb, encoding="utf-8"))
    assert data["polling"] is True


def test_retry_log_is_rate_limited(tmp_data_dir, monkeypatch, capsys):
    """Repeated failed probes log once (unavailable) then only every interval."""
    import asyncio, types
    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_restart_lock", None)
    clock = _Clock()
    monkeypatch.setattr(bot.time, "time", clock)
    monkeypatch.setattr(bot, "_poll_state", _base_poll_state())
    updater = _FakeUpdater(True, False)
    app = types.SimpleNamespace(updater=updater, bot=_FailingBotAPI())
    for _ in range(3):                       # 3 cycles within the 5-min window
        asyncio.run(bot.poll_watchdog(_Ctx(app)))
        clock.advance(bot.POLL_WATCH_INTERVAL)
    out = capsys.readouterr().out
    assert out.count("polling_unavailable") == 1
    assert out.count("polling_retrying") == 0   # within window: no retry spam
    clock.advance(bot.POLL_RETRY_LOG_INTERVAL)  # cross the window
    asyncio.run(bot.poll_watchdog(_Ctx(app)))
    out = capsys.readouterr().out
    assert out.count("polling_retrying") == 1


def test_restart_requires_real_reachability(tmp_data_dir, monkeypatch, capsys):
    """start_polling returns but get_me still fails -> NOT declared restored."""
    import asyncio, types
    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_state", _base_poll_state())
    monkeypatch.setattr(bot.asyncio, "sleep", _no_sleep)
    exited = []
    monkeypatch.setattr(bot.os, "_exit", lambda code: exited.append(code))
    updater = _FakeUpdater(True, False)
    app = types.SimpleNamespace(updater=updater, bot=_FailingBotAPI())
    asyncio.run(bot.restart_polling(app))
    # 5 attempts all started but stayed unreachable -> gave up for container restart.
    assert exited == [1]
    assert bot._poll_state["restarts"] == 0
    out = capsys.readouterr().out
    assert "API still unreachable" in out
    assert "polling_recovered" not in out


def test_restart_success_verified_by_probe(tmp_data_dir, monkeypatch, capsys):
    """start_polling returns and get_me succeeds -> honest recovery."""
    import asyncio, types
    hb = os.path.join(tmp_data_dir, "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    monkeypatch.setattr(bot, "_poll_state", _base_poll_state())
    monkeypatch.setattr(bot.asyncio, "sleep", _no_sleep)
    updater = _FakeUpdater(True, False)
    app = types.SimpleNamespace(updater=updater, bot=_FakeBotAPI())
    ok = asyncio.run(bot.restart_polling(app))
    assert ok is True
    assert bot._poll_state["restarts"] == 1
    assert "polling_recovered" in capsys.readouterr().out
    data = json.load(open(hb, encoding="utf-8"))
    assert data["polling"] is True
