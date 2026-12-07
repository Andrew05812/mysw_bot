"""Security tests for 3.8.0 password-based authorization (durable sessions).

Admin access = a live session in the persistent security store (§3). The
legacy in-memory globals (AUTHENTICATED_USERS, _AUTH_SESSIONS, ...) are gone;
ADMIN_IDS is only an alert-recipient fallback for ownership notices, never an
access gate.
"""
import os
import tempfile
import time

import pytest

import bot
import security_store


@pytest.fixture()
def store(monkeypatch):
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_auth_"), "security.db")
    s = security_store.SecurityStore(path)
    s.bootstrap_env_password(bot.ACCESS_PASSWORD)
    monkeypatch.setattr(bot, "_security_store", s)
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    return s


def test_none_user_not_admin(store):
    assert bot.user_is_admin(None) is False


def test_unauthenticated_user_not_admin(store):
    assert bot.user_is_admin(99) is False


def test_session_grants_admin(store):
    store.create_session(7, time.time())
    assert bot.user_is_admin(7) is True


def test_revoke_session_revokes_admin(store):
    store.create_session(7, time.time())
    store.revoke_all_sessions(7, actor_id=7)
    assert bot.user_is_admin(7) is False


def test_idle_expired_session_denied(store):
    idle = store.get_settings()["session_idle_timeout"]
    store.create_session(8, time.time() - idle - 60)
    assert bot.user_is_admin(8) is False


def test_max_age_expired_session_denied(store):
    max_age = store.get_settings()["session_max_age"]
    store.create_session(9, time.time() - max_age - 60)
    assert bot.user_is_admin(9) is False


def test_blocked_account_denied_despite_session(store):
    store.create_session(10, time.time())
    store.set_account_blocked(10, True, actor_id=1)
    assert bot.user_is_admin(10) is False


def test_empty_admin_ids_does_not_deny_session(store):
    """§3: ADMIN_IDS is not required for the bot to work."""
    monkey_ids = bot.ADMIN_IDS
    assert monkey_ids == set()
    store.create_session(11, time.time())
    assert bot.user_is_admin(11) is True


def test_store_broken_fail_closed(monkeypatch):
    class BrokenStore:
        def user_is_authenticated(self, *a, **k):
            raise RuntimeError("db locked")

    monkeypatch.setattr(bot, "_security_store", BrokenStore())
    assert bot.user_is_admin(1) is False


def test_legacy_globals_removed():
    for name in ("AUTHENTICATED_USERS", "ALLOW_ANY_AUTHENTICATED_ADMIN",
                 "_AUTH_SESSIONS", "_AUTH_ATTEMPTS", "_AUTH_BLOCK_UNTIL"):
        assert not hasattr(bot, name), name


# ---- flood protection (per-process guards) ----

def test_seen_update_none_is_ignored():
    assert bot._seen_update(None) is False


def test_seen_update_deduplicates():
    assert bot._seen_update(500) is False
    assert bot._seen_update(500) is True
    assert bot._seen_update(501) is False


def test_seen_update_is_bounded():
    for i in range(bot._SEEN_UPDATES_MAX + 50):
        bot._seen_update(100000 + i)
    assert len(bot._SEEN_UPDATES) <= bot._SEEN_UPDATES_MAX


def test_rate_ok_allows_normal_use():
    assert bot._rate_ok(None) is True
    for _ in range(bot._RATE_MAX):
        assert bot._rate_ok(42) is True
    assert bot._rate_ok(42) is False
    assert bot._rate_ok(43) is True  # per-user, not global


# ---- alert recipients ----

def test_alert_recipients_from_store(store):
    store.create_session(21, time.time())
    assert bot.alert_recipients() == {21}


def test_alert_recipients_no_admin_fallback(monkeypatch, store):
    """§7: never fall back to ADMIN_ID/ADMIN_IDS when the store is empty."""
    monkeypatch.setattr(bot, "ADMIN_IDS", {999})
    monkeypatch.setattr(bot, "ADMIN_ID", 999)
    assert bot.alert_recipients() == set()


def test_alert_recipients_blocked_account_excluded(store):
    store.create_session(22, time.time())
    store.set_account_blocked(22, True, actor_id=1)
    assert bot.alert_recipients() == set()


def test_alert_recipients_store_broken(monkeypatch):
    class BrokenStore:
        def notify_recipients(self):
            raise RuntimeError("db gone")

    monkeypatch.setattr(bot, "_security_store", BrokenStore())
    assert bot.alert_recipients() == set()


def test_admin_ids_parse_digit_only():
    raw = " 100, 200 ,abc,300 "
    ids = set()
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            ids.add(int(part))
    assert ids == {100, 200, 300}