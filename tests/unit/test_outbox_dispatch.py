"""Spec 3.8.0 §7 — durable notification outbox: dispatch, retry, DLQ.

Covers: PENDING events delivered to SENT; idempotency-key deduplication for
periodic alerts; permanent chat errors go straight to DEAD_LETTER; rate-limit
errors honour retry_after; unknown errors retry with backoff; recipients muted
after enqueue are skipped permanently; SENDING events stuck by a crash are
re-claimed (restart-safe); the dispatcher never crashes the app and never logs
recipient IDs or payloads.
"""
import asyncio
import os
import sqlite3
import tempfile
import time

import pytest

import bot
import security_store


# ---- doubles (Telegram-like, no network) ------------------------------------

class _User:
    def __init__(self, uid):
        self.id = uid


class _Bot:
    def __init__(self, fail_on=(), fail_msg="boom"):
        self.sent = []
        self.fail_on = set(fail_on)
        self.fail_msg = fail_msg

    async def send_message(self, chat_id, text, **kw):
        if chat_id in self.fail_on:
            raise RuntimeError(f"{self.fail_msg} chat_id={chat_id}")
        self.sent.append(chat_id)


class _Ctx:
    def __init__(self, bot_obj):
        self.bot = bot_obj
        self.user_data = {}


# ---- helpers ----------------------------------------------------------------

def _new_store():
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_outbox_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password("correct horse battery staple")
    return store, path


def _iso(monkeypatch, store):
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    return store


def _db(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _recipients(store, uids):
    for uid in uids:
        store.create_session(uid, time.time())


# ---- happy path ---------------------------------------------------------------

def test_dispatch_delivers_pending_to_sent(monkeypatch):
    store, _ = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7, 8))
    b = _Bot()
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (2, 0)
    assert sorted(b.sent) == [7, 8]
    counts = store.outbox_counts()
    assert counts.get("SENT", 0) == 1
    for d in store.outbox_deliveries(1):
        assert d["state"] == "SENT"


def test_manual_test_event_is_dispatched(monkeypatch):
    """sec:tsend enqueues; the dispatcher delivers it like any other event."""
    store, _ = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (1,))
    store.outbox_enqueue("manual_test", {"text": "test", "callback_data": "status"},
                         "key-manual-1", [1])
    b = _Bot()
    sent, failed = asyncio.run(bot.outbox_dispatch_once(_Ctx(b)))
    assert (sent, failed) == (1, 0)
    assert b.sent == [1]


# ---- idempotency (§7: durable save before send, no duplicates) ---------------

def test_send_alerts_dedupes_within_window(monkeypatch):
    store, _ = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    b = _Bot()
    asyncio.run(bot.send_alerts(_Ctx(b), ["same text"]))
    asyncio.run(bot.send_alerts(_Ctx(b), ["same text"]))  # same 5-min window
    events = store.outbox_list(limit=50)
    assert len([e for e in events if e["incident"] == "alerts"]) == 1


def test_distinct_alerts_not_suppressed(monkeypatch):
    store, _ = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    b = _Bot()
    asyncio.run(bot.send_alerts(_Ctx(b), ["cpu 99%"]))
    asyncio.run(bot.send_alerts(_Ctx(b), ["disk full"]))
    events = store.outbox_list(limit=50)
    assert len([e for e in events if e["incident"] == "alerts"]) == 2


# ---- error classification and retry semantics ---------------------------------

def test_permanent_chat_error_goes_dead_letter(monkeypatch):
    store, _ = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    b = _Bot(fail_on={7}, fail_msg="Bad Request: chat not found")
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (0, 1)
    counts = store.outbox_counts()
    assert counts.get("DEAD_LETTER", 0) == 1
    assert counts.get("RETRY", 0) == 0


def test_rate_limit_honours_retry_after(monkeypatch, path_holder={}):
    store, path = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    b = _Bot(fail_on={7}, fail_msg="Too Many Requests: retry after 42")
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (0, 1)
    conn = _db(path)
    ev = conn.execute("SELECT state, next_attempt FROM notification_outbox").fetchone()
    dl = conn.execute("SELECT error_category FROM notification_deliveries").fetchone()
    conn.close()
    assert dl["error_category"] == security_store.CAT_RATE_LIMIT
    assert ev["state"] == "RETRY"
    assert ev["next_attempt"] >= time.time() + 30  # retry_after 42 (jitter may trim)


def test_unknown_error_retries_with_backoff(monkeypatch):
    store, path = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    b = _Bot(fail_on={7}, fail_msg="Transient boom")
    sent, failed = asyncio.run(bot.send_alerts(_Ctx(b), ["x"]))
    assert (sent, failed) == (0, 1)
    conn = _db(path)
    dl = conn.execute("SELECT attempts, state FROM notification_deliveries").fetchone()
    ev = conn.execute("SELECT state, next_attempt FROM notification_outbox").fetchone()
    conn.close()
    assert dl["attempts"] == 1
    assert dl["state"] == "RETRY"
    assert ev["state"] == "RETRY"
    assert ev["next_attempt"] > time.time()  # exponential backoff schedules retry


def test_retry_until_max_attempts_then_dead_letter(monkeypatch):
    store, path = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    max_attempts = store.get_settings()["outbox_max_attempts"]
    store.outbox_enqueue("alerts", {"text": "x", "callback_data": "status"},
                         "key-max-1", [7])
    b = _Bot(fail_on={7}, fail_msg="boom")
    for _ in range(max_attempts):
        conn = _db(path)
        conn.execute("UPDATE notification_outbox SET state='RETRY', next_attempt=0")
        conn.commit()
        conn.close()
        asyncio.run(bot.outbox_dispatch_once(_Ctx(b)))
    counts = store.outbox_counts()
    assert counts.get("DEAD_LETTER", 0) == 1


# ---- audience is re-checked at delivery time (§7) -----------------------------

def test_muted_recipient_goes_dead_letter(monkeypatch):
    store, path = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7, 8))
    store.outbox_enqueue("alerts", {"text": "x", "callback_data": "status"},
                         "key-audit-1", [7, 8])
    store.set_notify_enabled(8, False)  # muted after enqueue
    b = _Bot()
    sent, failed = asyncio.run(bot.outbox_dispatch_once(_Ctx(b)))
    assert (sent, failed) == (1, 1)
    assert b.sent == [7]
    conn = _db(path)
    rows = {r["user_id"]: r for r in
            conn.execute("SELECT user_id, state, last_error FROM notification_deliveries")}
    conn.close()
    assert rows[8]["state"] == "DEAD_LETTER"
    assert rows[8]["last_error"] == "recipient not authorized"
    assert rows[7]["state"] == "SENT"


# ---- crash safety --------------------------------------------------------------

def test_stale_sending_is_reclaimed(monkeypatch):
    store, path = _new_store()
    _iso(monkeypatch, store)
    _recipients(store, (7,))
    store.outbox_enqueue("alerts", {"text": "x", "callback_data": "status"},
                         "key-crash-1", [7])
    conn = _db(path)
    conn.execute("UPDATE notification_outbox SET state='SENDING', "
                 "updated_at=? WHERE id=1", (time.time() - 400,))
    conn.commit()
    conn.close()
    b = _Bot()
    sent, failed = asyncio.run(bot.outbox_dispatch_once(_Ctx(b)))
    assert (sent, failed) == (1, 0)
    assert b.sent == [7]


def test_dispatch_survives_broken_store(monkeypatch):
    class Broken:
        def outbox_claim(self, *a, **k):
            raise sqlite3.DatabaseError("db locked")
    monkeypatch.setattr(bot, "_security_store", Broken())
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    ctx = _Ctx(_Bot())
    sent, failed = asyncio.run(bot.outbox_dispatch_once(ctx))
    assert (sent, failed) == (0, 0)
    asyncio.run(bot.outbox_dispatch_job(ctx))  # must not raise


def test_failure_logs_no_ids_or_payloads(monkeypatch, capsys):
    store, _ = _new_store()
    _iso(monkeypatch, store)
    uid = 987654321
    _recipients(store, (uid,))
    b = _Bot(fail_on={uid}, fail_msg="boom")
    asyncio.run(bot.send_alerts(_Ctx(b), ["secret detail"]))
    out = capsys.readouterr().out
    assert "987654321" not in out
    assert "secret detail" not in out
    assert "RuntimeError" in out  # error class only