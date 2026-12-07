"""Spec 3.8.0 §4 — Security Center UI tests.

Covers: all screens render; callbacks stay within Telegram's 64-byte limit;
every sec:* action is re-checked on the backend for the admin session
(hiding buttons is not protection); account block/unblock/revoke/notify
toggles; settings +/- with bounds; password change end-to-end with the
password deleted from the chat and never present in audit records.
"""
import asyncio
import os
import tempfile
import time

import pytest

import bot
import menu_ui
import security_store
import security_ui


# ---- doubles (Telegram-like, no network) ------------------------------------

class StubUser:
    def __init__(self, uid):
        self.id = uid


class StubMessage:
    def __init__(self, text=""):
        self.text = text
        self.deleted = False
        self.sent_text = None

    async def delete(self):
        self.deleted = True
        return True

    async def reply_text(self, text, **kw):
        self.sent_text = text
        return self


class StubCallback:
    def __init__(self, uid, data):
        self.data = data
        self.from_user = StubUser(uid)
        self.message = StubMessage()
        self.answers = []
        self.edits = []

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))
        return True

    async def edit_message_text(self, text, **kw):
        self.edits.append(text)
        return True


class StubUpdate:
    def __init__(self, uid, text="", callback_data=None):
        self.effective_user = StubUser(uid)
        self.effective_chat = StubUser(uid)
        self.message = StubMessage(text)
        self.callback_query = None
        if callback_data is not None:
            self.callback_query = StubCallback(uid, callback_data)


class StubContext:
    def __init__(self):
        self.user_data = {}
        self.bot = None


def run(coro):
    return asyncio.run(coro)


OLD_PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "Xy9$qmL2v7!pR4zW"


def _new_store():
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_secui_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password(OLD_PASSWORD)
    return store


def _iso(monkeypatch, sessions=(1,), store=None):
    store = store if store is not None else _new_store()
    for uid in sessions:
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    return store


# ---- pure rendering ----------------------------------------------------------

ALL_CBS = [
    "root", "chpw", "acc", "hist_all_0", "hist_fail_0", "set", "ntf",
    "aud_0", "dlq_0", "tsend", "acc_123", "arev_123", "blk_123", "ntg_123",
    "drl_12", "hist_ok_3", "aud_9",
] + [f"adj_{k}_+" for k in security_ui.SETTINGS_VIEW] + \
    [f"adj_{k}_-" for k in security_ui.SETTINGS_VIEW]


def test_callback_data_within_telegram_limit():
    for cb in ALL_CBS:
        assert len(cb.encode("utf-8")) <= 64, cb


def test_all_screens_render():
    store = _new_store()
    store.create_session(42, time.time())
    store.log_attempt(42, True, "ok", username="u", display_name="U", now=time.time())
    store.audit("test", "ok", user_id=42)
    screens = [
        security_ui.root(store),
        security_ui.accounts(store),
        security_ui.account(store, 42),
        security_ui.history(store),
        security_ui.history(store, "fail", 0),
        security_ui.settings(store),
        security_ui.outbox(store),
        security_ui.dlq(store),
        security_ui.audit(store),
    ]
    for text, rows in screens:
        assert text
        assert rows
        for row in rows:
            for label, cb in row:
                assert label
                assert cb.startswith("sec:") or cb == "sec:none"


def test_manage_menu_has_security_button():
    assert "🔐 Безопасность" in menu_ui.SECTIONS["manage"]["buttons"]


# ---- backend re-check (§4: hiding buttons is not protection) ------------------

@pytest.mark.parametrize("cb", [
    "sec:acc", "sec:hist_all_0", "sec:set", "sec:ntf", "sec:aud_0",
    "sec:blk_1", "sec:arev_1", "sec:tsend", "sec:chpw",
])
def test_sec_callbacks_deny_non_admin(monkeypatch, cb):
    _iso(monkeypatch, sessions=())
    upd = StubUpdate(2, callback_data=cb)
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.answers and q.answers[0][1] is True  # show_alert=True
    assert q.edits == []


def test_security_handler_denies_non_admin(monkeypatch):
    _iso(monkeypatch, sessions=())
    upd = StubUpdate(2)
    run(bot.security_handler(upd, StubContext()))
    assert upd.message.sent_text is not None
    assert "Безопасность" not in (upd.message.sent_text or "")


def test_security_handler_renders_for_admin(monkeypatch):
    _iso(monkeypatch, sessions=(1,))
    upd = StubUpdate(1)
    run(bot.security_handler(upd, StubContext()))
    assert upd.message.sent_text is not None
    assert "Безопасность" in upd.message.sent_text


# ---- sec:* actions for authenticated admin ------------------------------------

def test_sec_root_renders(monkeypatch):
    _iso(monkeypatch, sessions=(1,))
    upd = StubUpdate(1, callback_data="sec:root")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.edits and "Безопасность" in q.edits[0]


def test_sec_block_and_unblock_target(monkeypatch):
    store = _iso(monkeypatch, sessions=(1, 2))
    upd = StubUpdate(1, callback_data="sec:blk_2")
    run(bot.callback(upd, StubContext()))
    accts = {a["user_id"]: a for a in store.accounts()}
    assert accts[2]["blocked"] == 1
    upd = StubUpdate(1, callback_data="sec:blk_2")
    run(bot.callback(upd, StubContext()))
    accts = {a["user_id"]: a for a in store.accounts()}
    assert accts[2]["blocked"] == 0


def test_sec_block_self_refused(monkeypatch):
    store = _iso(monkeypatch, sessions=(1,))
    upd = StubUpdate(1, callback_data="sec:blk_1")
    run(bot.callback(upd, StubContext()))
    accts = {a["user_id"]: a for a in store.accounts()}
    assert accts[1]["blocked"] == 0
    assert any(a and "свой" in a for a, _ in upd.callback_query.answers)


def test_sec_revoke_sessions(monkeypatch):
    store = _iso(monkeypatch, sessions=(1, 2))
    upd = StubUpdate(1, callback_data="sec:arev_2")
    run(bot.callback(upd, StubContext()))
    assert store.user_is_authenticated(2, time.time()) is False
    assert store.user_is_authenticated(1, time.time()) is True


def test_sec_notify_toggle(monkeypatch):
    store = _iso(monkeypatch, sessions=(1, 2))
    upd = StubUpdate(1, callback_data="sec:ntg_2")
    run(bot.callback(upd, StubContext()))
    accts = {a["user_id"]: a for a in store.accounts()}
    assert accts[2]["notify_enabled"] == 0
    # uid 1 keeps notifications; only uid 2 was muted
    assert store.notify_recipients() == [1]


def test_sec_adjust_setting_bounds(monkeypatch):
    store = _iso(monkeypatch, sessions=(1,))
    upd = StubUpdate(1, callback_data="sec:adj_max_attempts_+")
    run(bot.callback(upd, StubContext()))
    assert store.get_settings()["max_attempts"] == 6  # default 5 + step 1
    for _ in range(30):
        run(bot.callback(StubUpdate(1, callback_data="sec:adj_max_attempts_-"),
                         StubContext()))
    lo = security_store.SETTING_BOUNDS["max_attempts"][1]
    assert store.get_settings()["max_attempts"] == lo


def test_sec_tsing_requires_recipients(monkeypatch):
    store = _iso(monkeypatch, sessions=(1,))
    upd = StubUpdate(1, callback_data="sec:tsend")
    run(bot.callback(upd, StubContext()))
    # uid 1 has notifications enabled by default -> enqueued, not refused
    assert store.outbox_counts().get("PENDING", 0) == 1


def test_sec_test_send_no_recipients(monkeypatch):
    store = _iso(monkeypatch, sessions=(1,))
    store.set_notify_enabled(1, False, actor_id=1)
    upd = StubUpdate(1, callback_data="sec:tsend")
    run(bot.callback(upd, StubContext()))
    assert store.outbox_counts().get("PENDING", 0) == 0
    assert any("Нет получателей" in (a or "") for a, _ in upd.callback_query.answers)


# ---- password change end-to-end (spec §4) --------------------------------------

def _chpw(monkeypatch, steps):
    """Feed password steps through handle_text; returns (store, updates)."""
    store = _iso(monkeypatch, sessions=(1,))
    ctx = StubContext()
    # simulate the sec:chpw entry point (sets the state machine to "old")
    ctx.user_data["chpw_state"] = "old"
    updates = []
    for s in steps:
        upd = StubUpdate(1, text=s)
        updates.append(upd)
        run(bot.handle_text(upd, ctx))
    return store, ctx, updates


def test_password_change_end_to_end(monkeypatch):
    audit_calls = []
    monkeypatch.setattr(bot, "append_audit",
                        lambda *a, **k: audit_calls.append(a))
    store, ctx, ups = _chpw(monkeypatch, [
        OLD_PASSWORD,        # current -> step "new"
        NEW_PASSWORD,        # new accepted
    ])
    # every password message was deleted before validation
    assert all(u.message.deleted for u in ups)
    assert store.verify_password(NEW_PASSWORD) is True
    assert store.verify_password(OLD_PASSWORD) is False
    assert ctx.user_data.get("chpw_state") is None
    # password never appears in audit
    for call in audit_calls:
        for part in call[1:]:
            assert NEW_PASSWORD not in str(part)
            assert OLD_PASSWORD not in str(part)


def test_password_change_wrong_current(monkeypatch):
    store, ctx, ups = _chpw(monkeypatch, ["totally-wrong-password"])
    assert store.verify_password(OLD_PASSWORD) is True
    assert ctx.user_data.get("chpw_state") is None
    assert "Неверный" in (ups[0].message.sent_text or "")


def test_password_change_weak_new_refused(monkeypatch):
    store, ctx, ups = _chpw(monkeypatch, [
        OLD_PASSWORD,
        "short",  # below minimum length
    ])
    assert store.verify_password(OLD_PASSWORD) is True
    assert ctx.user_data.get("chpw_state") == "new"  # retry within same step
    assert "минимальная длина" in (ups[1].message.sent_text or "")


def test_password_change_same_as_current_refused(monkeypatch):
    store, ctx, ups = _chpw(monkeypatch, [
        OLD_PASSWORD,
        OLD_PASSWORD,
    ])
    assert "совпадает" in (ups[1].message.sent_text or "")


def test_password_change_cancel(monkeypatch):
    store, ctx, ups = _chpw(monkeypatch, [OLD_PASSWORD, "/cancel"])
    assert store.verify_password(OLD_PASSWORD) is True
    assert ctx.user_data.get("chpw_state") is None


def test_password_change_menu_button_cancels(monkeypatch):
    store, ctx, ups = _chpw(monkeypatch, [OLD_PASSWORD, "🏠 Главное меню"])
    assert store.verify_password(OLD_PASSWORD) is True
    assert ctx.user_data.get("chpw_state") is None