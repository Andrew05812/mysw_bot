"""Spec 3.7.1 §3.4 — security tests for the ADMIN_IDS allowlist admin model.

Scenarios cover: /start never grants privileges, no first-user takeover,
shared password outside ADMIN_IDS never yields admin, delivery goes only to
the allowlist, empty ADMIN_IDS degrades safely (compute+persist, skip send),
per-recipient failure isolation, idempotence and concurrency, no ID/secret
leak in logs.
"""
import asyncio
import os

import pytest

import bot


# ---- doubles ----------------------------------------------------------------

class _User:
    def __init__(self, uid):
        self.id = uid


class _Message:
    def __init__(self, text=""):
        self.text = text
        self.sent_text = None

    async def reply_text(self, text, **kw):
        self.sent_text = text
        return self


class _Update:
    def __init__(self, uid, text=""):
        self.effective_user = _User(uid)
        self.message = _Message(text)


class _Bot:
    def __init__(self, fail_on=()):
        self.sent = []
        self.fail_on = set(fail_on)

    async def send_message(self, chat_id, text, **kw):
        if chat_id in self.fail_on:
            raise RuntimeError("boom chat_id=%s" % chat_id)
        self.sent.append(chat_id)


class _Ctx:
    def __init__(self, bot_obj):
        self.bot = bot_obj
        self.user_data = {}


# ---- §3.4 scenario 1: /start without privileges ----------------------------

def test_start_does_not_grant_admin(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", set())
    monkeypatch.setattr(bot, "ADMIN_IDS", {1})
    upd = _Update(1)
    ctx = _Ctx(_Bot())
    asyncio.run(bot.start(upd, ctx))
    # /start only asks for the password; it grants nothing by itself.
    assert ctx.user_data.get("awaiting_password") is True
    assert bot.user_is_admin(1) is False
    assert 1 not in bot.AUTHENTICATED_USERS


def test_start_never_mutates_admin_ids(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", set())
    monkeypatch.setattr(bot, "ADMIN_IDS", {1, 2})
    ctx = _Ctx(_Bot())
    asyncio.run(bot.start(_Update(1), ctx))
    asyncio.run(bot.start(_Update(2), ctx))
    assert bot.ADMIN_IDS == {1, 2}
    assert bot.ADMIN_ID == next(iter({1, 2})) or bot.ADMIN_ID is None


# ---- §3.4 scenario 2: first user after restart / empty allowlist -----------

def test_first_user_is_not_promoted_without_allowlist(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", set())
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    monkeypatch.setattr(bot, "ALLOW_ANY_AUTHENTICATED_ADMIN", False)
    upd = _Update(42)
    ctx = _Ctx(_Bot())
    asyncio.run(bot.start(upd, ctx))
    assert "awaiting_password" not in (ctx.user_data or {})
    assert upd.message.sent_text is not None and "ADMIN_IDS" in upd.message.sent_text
    assert bot.ADMIN_ID is None
    assert bot.alert_recipients() == set()


# ---- §3.4 scenario 3: shared password outside ADMIN_IDS --------------------

def test_password_outside_allowlist_gives_no_admin(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", set())
    monkeypatch.setattr(bot, "ADMIN_IDS", {1})
    monkeypatch.setattr(bot, "_AUTH_BLOCK_UNTIL", {})
    monkeypatch.setattr(bot, "_AUTH_ATTEMPTS", {})
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    ctx = _Ctx(_Bot())
    ctx.user_data["awaiting_password"] = True
    asyncio.run(bot.handle_text(_Update(2, text=bot.ACCESS_PASSWORD), ctx))
    # authenticated with the shared password ...
    assert 2 in bot.AUTHENTICATED_USERS
    # ... but NOT an admin.
    assert bot.user_is_admin(2) is False


# ---- §3.4 scenario 4: ADMIN_IDS member recognized --------------------------

def test_allowlist_member_is_admin_after_auth(monkeypatch):
    import time as _t
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {1})
    monkeypatch.setattr(bot, "_AUTH_SESSIONS", {1: _t.monotonic() + 3600})
    monkeypatch.setattr(bot, "ADMIN_IDS", {1, 2})
    assert bot.user_is_admin(1) is True
    assert bot.user_is_admin(2) is False  # in allowlist, not authenticated


# ---- §3.4 scenarios 5-7: delivery only to the allowlist --------------------

def test_alerts_go_only_to_admin_ids(monkeypatch):
    monkeypatch.setattr(bot, "ADMIN_IDS", {7})
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {7, 8, 9})
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert b.sent == [7]
    assert (sent, failed) == (1, 0)


def test_one_failing_recipient_does_not_block_others(monkeypatch):
    monkeypatch.setattr(bot, "ADMIN_IDS", {7, 8, 9})
    b = _Bot(fail_on={8})
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert sorted(b.sent) == [7, 9]
    assert (sent, failed) == (2, 1)


def test_empty_admin_ids_skips_delivery_without_error(monkeypatch):
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (0, 0)
    assert b.sent == []


def test_alert_recipients_returns_copy(monkeypatch):
    monkeypatch.setattr(bot, "ADMIN_IDS", {1, 2})
    r = bot.alert_recipients()
    r.add(999)
    assert bot.ADMIN_IDS == {1, 2}


def test_delivery_failure_logs_no_ids_or_secrets(monkeypatch, capsys):
    monkeypatch.setattr(bot, "ADMIN_IDS", {123456789})
    b = _Bot(fail_on={123456789})
    asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    out = capsys.readouterr().out
    assert "123456789" not in out
    assert "RuntimeError" in out  # error class only, no payload/IDs


# ---- §3.4 scenario 8: no transient admin after restart ---------------------

def test_monitor_runs_and_persists_with_empty_allowlist(tmp_data_dir, monkeypatch):
    """Empty ADMIN_IDS must not break collection/state persistence (§3.4/§6)."""
    monkeypatch.setattr(bot, "ALERT_CONFIG_FILE",
                        os.path.join(str(tmp_data_dir), "alert_config.json"))
    monkeypatch.setattr(bot, "ALERT_STATE_FILE",
                        os.path.join(str(tmp_data_dir), "alert_state.json"))
    monkeypatch.setattr(bot, "_alert_engine", None)
    monkeypatch.setattr(bot, "host_collect_system_metrics",
                        lambda interval_seconds=1.0: {"ok": True, "cpu_percent": 95.0,
                                                      "ram_percent": 50.0, "temp_c": 60.0,
                                                      "disk_percent": 40.0})
    monkeypatch.setattr(bot, "docker_client", None)
    monkeypatch.setattr(bot, "_poll_state", {"unavailable_since": None, "failures": 0})
    monkeypatch.setattr(bot, "backup_config", {"last_run_ts": 0, "backup_root": "/tmp"})
    monkeypatch.setattr(bot, "autoheal_tick", lambda: [])
    monkeypatch.setattr(bot, "scheduler_tick", lambda: [])
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {5, 6})

    b = _Bot()
    asyncio.run(bot.monitor(_Ctx(b)))
    asyncio.run(bot.monitor(_Ctx(b)))
    # CPU alert fired (confirm=2) but nobody outside the allowlist is notified.
    assert b.sent == []
    # Engine state was still computed and persisted.
    assert os.path.exists(bot.ALERT_STATE_FILE)
    monkeypatch.setattr(bot, "_alert_engine", None)


# ---- §3.4 scenario 9: concurrent / repeated /start -------------------------

def test_concurrent_start_calls_are_safe(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", set())
    monkeypatch.setattr(bot, "ADMIN_IDS", {1})

    async def _run():
        ctxs = [_Ctx(_Bot()) for _ in range(5)]
        uids = [1, 2, 3, 1, 2]
        return await asyncio.gather(
            *(bot.start(_Update(u), ctxs[i]) for i, u in enumerate(uids)))

    asyncio.run(_run())
    assert bot.ADMIN_IDS == {1}
    assert bot.AUTHENTICATED_USERS == set()  # /start alone authenticates nobody


def test_repeated_start_is_idempotent(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {1})
    monkeypatch.setattr(bot, "ADMIN_IDS", {1})
    ctx = _Ctx(_Bot())
    for _ in range(3):
        upd = _Update(1)
        asyncio.run(bot.start(upd, ctx))
    assert bot.ADMIN_IDS == {1}
    # already authenticated -> straight to the menu, no repeated password request
    assert not ctx.user_data.get("awaiting_password")


# ---- §3.2: lenient fallback is explicit opt-in only ------------------------

def test_lenient_fallback_requires_explicit_flag(monkeypatch):
    monkeypatch.setattr(bot, "AUTHENTICATED_USERS", {3})
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    monkeypatch.setattr(bot, "ALLOW_ANY_AUTHENTICATED_ADMIN", False)
    assert bot.user_is_admin(3) is False
    # even with the flag on, recipients stay empty (allowlist-only delivery)
    monkeypatch.setattr(bot, "ALLOW_ANY_AUTHENTICATED_ADMIN", True)
    assert bot.user_is_admin(3) is True
    assert bot.alert_recipients() == set()