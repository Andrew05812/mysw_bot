"""Spec 3.8.0 §3 — security tests for password-based admin access.

Scenarios cover: /start never grants privileges to anyone, no password means
safe refusal + owner notification, the shared password grants a session to
ANY account (ADMIN_IDS is not an access gate), alerts go only to authorized
accounts with notifications enabled, per-recipient failure isolation, no
ID/secret leak in logs, monitor survives with empty recipients, concurrent
and repeated /start are safe.
"""
import asyncio
import os
import tempfile
import time

import pytest

import bot
import security_store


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


# ---- helpers ----------------------------------------------------------------

def _new_store(seed_password=True):
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_adminsec_"), "security.db")
    store = security_store.SecurityStore(path)
    if seed_password:
        store.bootstrap_env_password(bot.ACCESS_PASSWORD)
    return store


def _iso(monkeypatch, store=None, admin=()):
    store = store if store is not None else _new_store()
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set(admin))
    monkeypatch.setattr(bot, "_owner_pw_warned", False)
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    return store


# ---- §3: /start never grants privileges -------------------------------------

def test_start_does_not_grant_admin(monkeypatch):
    _iso(monkeypatch, admin={1})
    upd = _Update(1)
    ctx = _Ctx(_Bot())
    asyncio.run(bot.start(upd, ctx))
    assert ctx.user_data.get("awaiting_password") is True
    assert bot.user_is_admin(1) is False


def test_start_never_mutates_admin_ids(monkeypatch):
    _iso(monkeypatch, admin={1, 2})
    ctx = _Ctx(_Bot())
    asyncio.run(bot.start(_Update(1), ctx))
    asyncio.run(bot.start(_Update(2), ctx))
    assert bot.ADMIN_IDS == {1, 2}


# ---- §3: no password => safe refusal + owner notification --------------------

def test_no_password_denies_and_warns_owner(monkeypatch):
    store = _new_store(seed_password=False)
    _iso(monkeypatch, store=store, admin={5})
    upd = _Update(42)
    b = _Bot()
    ctx = _Ctx(b)
    asyncio.run(bot.start(upd, ctx))
    assert upd.message.sent_text is not None
    assert "не настроен" in upd.message.sent_text
    assert bot.user_is_admin(42) is False
    assert ctx.user_data.get("awaiting_password") is not True
    assert 5 in b.sent  # owner notified to configure a password


def test_no_password_no_warning_without_admin_ids(monkeypatch):
    """§3: with empty ADMIN_IDS the bot must still start and refuse safely."""
    store = _new_store(seed_password=False)
    _iso(monkeypatch, store=store, admin=set())
    upd = _Update(42)
    b = _Bot()
    asyncio.run(bot.start(upd, _Ctx(b)))
    assert upd.message.sent_text is not None and "не настроен" in upd.message.sent_text
    assert b.sent == []  # nobody to notify; no crash, no access granted


# ---- §3: password = admin for ANY account (ADMIN_IDS is not an access gate) --

def test_password_grants_admin_to_any_account(monkeypatch):
    store = _iso(monkeypatch, admin={1})
    ctx = _Ctx(_Bot())
    ctx.user_data["awaiting_password"] = True
    bot._AUTH_CHALLENGES[2] = time.monotonic() + 120
    asyncio.run(bot.handle_text(_Update(2, text=bot.ACCESS_PASSWORD), ctx))
    assert bot.user_is_admin(2) is True
    assert ctx.user_data["awaiting_password"] is False


def test_already_authenticated_goes_straight_to_menu(monkeypatch):
    store = _iso(monkeypatch)
    store.create_session(1, time.time())
    ctx = _Ctx(_Bot())
    upd = _Update(1)
    asyncio.run(bot.start(upd, ctx))
    assert upd.message.sent_text is not None
    assert "Введите пароль" not in upd.message.sent_text
    assert not ctx.user_data.get("awaiting_password")


# ---- §7: delivery only to authorized accounts with notifications ------------

def test_alerts_go_only_to_notify_recipients(monkeypatch):
    store = _iso(monkeypatch)
    for uid in (7, 8, 9):
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "ADMIN_IDS", set())  # never a fallback
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert sorted(b.sent) == [7, 8, 9]
    assert (sent, failed) == (3, 0)


def test_notify_disabled_excludes_recipient(monkeypatch):
    store = _iso(monkeypatch)
    for uid in (7, 8):
        store.create_session(uid, time.time())
    store.set_notify_enabled(8, False)
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert b.sent == [7]
    assert (sent, failed) == (1, 0)


def test_one_failing_recipient_does_not_block_others(monkeypatch):
    store = _iso(monkeypatch)
    for uid in (7, 8, 9):
        store.create_session(uid, time.time())
    b = _Bot(fail_on={8})
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert sorted(b.sent) == [7, 9]
    assert (sent, failed) == (2, 1)


def test_empty_recipients_skips_delivery_without_error(monkeypatch):
    _iso(monkeypatch)
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (0, 0)
    assert b.sent == []


def test_alert_recipients_returns_copy(monkeypatch):
    store = _iso(monkeypatch)
    store.create_session(1, time.time())
    r = bot.alert_recipients()
    r.add(999)
    assert bot.alert_recipients() == {1}


def test_delivery_failure_logs_no_ids_or_secrets(monkeypatch, capsys):
    store = _iso(monkeypatch)
    store.create_session(123456789, time.time())
    b = _Bot(fail_on={123456789})
    asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    out = capsys.readouterr().out
    assert "123456789" not in out
    assert "RuntimeError" in out  # error class only, no payload/IDs


# ---- monitor keeps working with no recipients at all ------------------------

def test_monitor_runs_and_persists_with_empty_store(tmp_data_dir, monkeypatch):
    """Empty recipients must not break collection/state persistence (§3/§6)."""
    _iso(monkeypatch, admin=set())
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

    b = _Bot()
    asyncio.run(bot.monitor(_Ctx(b)))
    asyncio.run(bot.monitor(_Ctx(b)))
    # CPU alert fired (confirm=2) but there are no notify recipients.
    assert b.sent == []
    # Engine state was still computed and persisted.
    assert os.path.exists(bot.ALERT_STATE_FILE)
    monkeypatch.setattr(bot, "_alert_engine", None)


# ---- concurrency / idempotence ------------------------------------------------

def test_concurrent_start_calls_are_safe(monkeypatch):
    store = _iso(monkeypatch, admin={1})

    async def _run():
        ctxs = [_Ctx(_Bot()) for _ in range(5)]
        uids = [1, 2, 3, 1, 2]
        return await asyncio.gather(
            *(bot.start(_Update(u), ctxs[i]) for i, u in enumerate(uids)))

    asyncio.run(_run())
    assert bot.ADMIN_IDS == {1}
    for uid in (1, 2, 3):
        assert bot.user_is_admin(uid) is False  # /start alone authenticates nobody


def test_repeated_start_is_idempotent(monkeypatch):
    store = _iso(monkeypatch)
    store.create_session(1, time.time())
    ctx = _Ctx(_Bot())
    for _ in range(3):
        asyncio.run(bot.start(_Update(1), ctx))
    assert bot.ADMIN_IDS == set()
    # already authenticated -> straight to the menu, no repeated password request
    assert not ctx.user_data.get("awaiting_password")