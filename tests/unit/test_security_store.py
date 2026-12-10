"""Unit tests for security_store (mysw_bot 3.8.0, §4/§5/§7 storage layer).

Deterministic: temp SQLite file, injectable jitter, no Telegram, no network.
"""
import os
import time

import pytest

import security_store as ss


@pytest.fixture()
def store(tmp_path):
    s = ss.SecurityStore(str(tmp_path / "security.db"), jitter=lambda n: 0.0)
    yield s
    s.close()


NOW = 1_700_000_000.0


# ---------------------------------------------------------------- password

class TestPassword:
    def test_set_and_verify(self, store):
        assert not store.has_password()
        ok, reason = store.set_password("correct horse battery", actor_id=1)
        assert ok, reason
        assert store.has_password()
        assert store.verify_password("correct horse battery")
        assert not store.verify_password("wrong password!!")
        assert not store.verify_password("")
        assert not store.verify_password(None)
        assert not store.verify_password(b"bytes")

    def test_plaintext_never_stored(self, store, tmp_path):
        secret = "sup3r-s3cret-password"
        store.set_password(secret, actor_id=1)
        db = (tmp_path / "security.db").read_bytes()
        assert secret.encode() not in db
        # meta exposes no salt/hash
        meta = store.password_meta()
        assert meta and meta["algorithm"] == "scrypt"
        assert "salt" not in meta and "hash" not in meta and secret not in str(meta)

    def test_rehash_after_param_change(self, store):
        store.set_password("alpha-bravo-charlie", actor_id=1)
        ok, _ = store.set_password("delta-echo-foxtrot", actor_id=1)
        assert ok
        assert store.verify_password("delta-echo-foxtrot")
        assert not store.verify_password("alpha-bravo-charlie")

    def test_verify_rejects_corrupt_params(self, store):
        store.set_password("golf-hotel-india-jul", actor_id=1)
        with store._txn() as conn:
            conn.execute(
                "UPDATE password_credentials SET params='not-json' WHERE id=1"
            )
        assert store.verify_password("golf-hotel-india-jul") is False

    def test_bootstrap_env_password_idempotent(self, store):
        assert store.bootstrap_env_password("env-bootstrap-pass-1") is True
        assert store.verify_password("env-bootstrap-pass-1")
        # second bootstrap must not overwrite existing credential
        assert store.bootstrap_env_password("other-env-pass-2") is False
        assert store.verify_password("env-bootstrap-pass-1")
        assert not store.verify_password("other-env-pass-2")

    def test_bootstrap_skipped_without_password(self, store):
        assert store.bootstrap_env_password("") is False
        assert store.bootstrap_env_password(None) is False
        assert not store.has_password()

    def test_policy_enforced_on_set(self, store):
        ok, reason = store.set_password("short", actor_id=1)
        assert not ok and reason
        assert not store.has_password()
        ok, _ = store.set_password("  padded password  ", actor_id=1)
        assert not ok
        ok, _ = store.set_password("x" * (ss.PASSWORD_MAX_LEN + 1), actor_id=1)
        assert not ok

    def test_policy_bootstrap_skips_policy(self, store):
        # env migration may carry a legacy password of any shape
        assert store.bootstrap_env_password("legacy") is True

    def test_validate_password_boundaries(self):
        assert ss.validate_password("x" * ss.PASSWORD_MIN_LEN)[0]
        assert not ss.validate_password("x" * (ss.PASSWORD_MIN_LEN - 1))[0]
        assert ss.validate_password("x" * ss.PASSWORD_MAX_LEN)[0]
        assert not ss.validate_password("x" * (ss.PASSWORD_MAX_LEN + 1))[0]
        assert not ss.validate_password("")[0]
        assert not ss.validate_password("   ")[0]
        assert not ss.validate_password(" lead")[0]
        assert not ss.validate_password("trail ")[0]


# ---------------------------------------------------------------- settings

class TestSettings:
    def test_defaults_and_clamp(self, store):
        s = store.get_settings()
        assert s["max_attempts"] == ss.SETTING_BOUNDS["max_attempts"][0]
        store.set_setting("max_attempts", 999, actor_id=1)
        assert store.get_settings()["max_attempts"] == ss.SETTING_BOUNDS["max_attempts"][2]
        store.set_setting("block_seconds", -5, actor_id=1)
        assert store.get_settings()["block_seconds"] == ss.SETTING_BOUNDS["block_seconds"][1]
        store.set_setting("block_factor", 2.5, actor_id=1)
        assert store.get_settings()["block_factor"] == 2.5

    def test_unknown_key_rejected(self, store):
        assert store.set_setting("no_such_key", 1, actor_id=1) is False

    def test_set_setting_audited(self, store):
        store.set_setting("max_attempts", 7, actor_id=42)
        rows, total = store.audit_history(limit=10)
        assert total >= 1
        assert any(r["action"] == "settings_update" for r in rows)


# ---------------------------------------------------------------- brute force

class TestBruteForce:
    def test_progression_and_cap(self, store):
        cfg = store.get_settings()
        max_a = cfg["max_attempts"]
        base = cfg["block_seconds"]
        factor = cfg["block_factor"]
        uid = 100
        for i in range(max_a - 1):  # streak < max: no block yet
            res = store.register_failure(uid, NOW + i)
            assert not res["blocked"], f"blocked too early at attempt {i+1}"
        res = store.register_failure(uid, NOW + max_a - 1)  # streak == max
        assert res["blocked"]
        assert res["block_seconds"] == pytest.approx(min(base, ss.BLOCK_CAP_SECONDS))
        res2 = store.register_failure(uid, NOW + max_a)  # streak == max+1
        assert res2["blocked"]
        assert res2["block_seconds"] == pytest.approx(min(base * factor, ss.BLOCK_CAP_SECONDS))

    def test_check_block_and_clear(self, store):
        cfg = store.get_settings()
        uid = 200
        res = None
        for i in range(cfg["max_attempts"]):
            res = store.register_failure(uid, NOW + i)
        assert res["blocked"]
        blocked, retry = store.check_block(uid, NOW + cfg["max_attempts"])
        assert blocked and 0 < retry <= res["block_seconds"] + 1
        # expiry
        blocked, _ = store.check_block(
            uid, NOW + cfg["max_attempts"] - 1 + res["block_seconds"] + 1)
        assert not blocked
        # clear resets streak
        uid2 = 201
        store.register_failure(uid2, NOW)
        store.clear_failures(uid2)
        res = store.register_failure(uid2, NOW + 1)
        assert res["streak"] == 1
        assert not res["blocked"]

    def test_guards_survive_restart(self, tmp_path):
        path = str(tmp_path / "sec.db")
        s1 = ss.SecurityStore(path, jitter=lambda n: 0.0)
        cfg = s1.get_settings()
        last = None
        for i in range(cfg["max_attempts"] + 1):
            last = s1.register_failure(300, NOW + i)
        expected_until = NOW + cfg["max_attempts"] + last["block_seconds"]
        s1.close()
        s2 = ss.SecurityStore(path, jitter=lambda n: 0.0)
        blocked, _ = s2.check_block(300, expected_until - 1)
        assert blocked  # guard row and blocked_until persisted across restart
        with s2._txn() as conn:
            row = conn.execute(
                "SELECT fail_streak FROM auth_guards WHERE user_id=300"
            ).fetchone()
        assert row and row[0] == cfg["max_attempts"] + 1
        s2.close()

    def test_global_rate_limit(self, store):
        cfg = store.get_settings()
        assert store.global_rate_ok(NOW)
        for i in range(cfg["global_max_attempts"]):
            store.log_attempt(900 + i, success=False, reason="bad_password",
                              now=NOW + i * 0.001)
        assert not store.global_rate_ok(NOW + 1)
        # outside window -> ok again
        assert store.global_rate_ok(NOW + cfg["global_window_seconds"] + 1)


# ---------------------------------------------------------------- sessions

class TestSessions:
    def test_create_active_expire(self, store):
        sid = store.create_session(1, NOW)
        assert sid
        assert store.user_is_authenticated(1, NOW)
        cfg = store.get_settings()
        # idle expiry: move last_seen via get_active_session, then jump
        store.get_active_session(1, NOW + 1)
        assert not store.user_is_authenticated(1, NOW + cfg["session_idle_timeout"] + 60)
        # fresh session, max_age expiry
        sid2 = store.create_session(1, NOW + cfg["session_idle_timeout"] + 120)
        assert sid2 != sid
        t = NOW + cfg["session_idle_timeout"] + 120
        assert store.user_is_authenticated(1, t)
        assert not store.user_is_authenticated(1, t + cfg["session_max_age"] + 60)

    def test_revoke_single_and_all(self, store):
        store.create_session(2, NOW)
        store.create_session(3, NOW)
        rows = store.list_sessions(2, now=NOW)
        assert len(rows) == 1
        store.revoke_session(rows[0]["id"], actor_id=1)
        assert not store.user_is_authenticated(2, NOW + 1)
        store.create_session(4, NOW)
        store.create_session(5, NOW)
        store.revoke_all_sessions(4, actor_id=1)
        assert not store.user_is_authenticated(4, NOW + 1)
        assert store.user_is_authenticated(5, NOW + 1)

    def test_blocked_account_denied(self, store):
        store.create_session(6, NOW)
        store.set_account_blocked(6, True, actor_id=1)
        assert not store.user_is_authenticated(6, NOW + 1)
        # revocation on block
        assert store.list_sessions(6, active_only=True, now=NOW + 1) == []

    def test_session_ids_unique(self, store):
        ids = {store.create_session(i, NOW) for i in range(20)}
        assert len(ids) == 20


# ---------------------------------------------------------------- accounts

class TestAccounts:
    def test_login_records_and_history(self, store):
        store.log_attempt(7, success=True, reason="ok", username="u7",
                          display_name="User 7", now=NOW)
        store.log_attempt(7, success=False, reason="bad_password", now=NOW + 1)
        accts = store.accounts()
        row = next(a for a in accts if a["user_id"] == 7)
        assert row["logins"] == 1
        assert row["notify_enabled"] == 1  # default on
        rows, total = store.attempts_history(user_id=7)
        assert total == 2
        ok_rows, ok_total = store.attempts_history(success=True)
        assert ok_total == 1
        rows, _ = store.attempts_history(limit=1, offset=1)
        assert len(rows) == 1

    def test_history_has_no_password(self, store):
        secret = "very-secret-env-password"
        store.set_password(secret, actor_id=1)
        store.log_attempt(8, success=False, reason="bad_password", now=NOW)
        rows, _ = store.attempts_history(user_id=8)
        assert rows and secret not in str(rows)

    def test_notify_recipients(self, store):
        # ФТЗ §3.2: получатель = действующая авторизация, а не история входов.
        store.log_attempt(9, True, "ok", now=NOW)   # только история — без сессии
        assert 9 not in store.notify_recipients(NOW)
        store.create_session(9, NOW)                # живая авторизация
        store.create_session(10, NOW)
        store.set_account_blocked(10, True, actor_id=1)  # блокировка отзывает сессию
        recipients = store.notify_recipients(NOW)
        assert 9 in recipients and 10 not in recipients
        store.set_notify_enabled(9, False, actor_id=9)
        assert 9 not in store.notify_recipients(NOW)
        store.set_notify_enabled(9, True, actor_id=9)
        assert 9 in store.notify_recipients(NOW)
        # Выход из системы (отзыв всех сессий) исключает; повторный вход
        # восстанавливает уведомления согласно настройкам (§3.2).
        store.revoke_all_sessions(9, actor_id=9)
        assert 9 not in store.notify_recipients(NOW)
        store.create_session(9, NOW)
        assert 9 in store.notify_recipients(NOW)

    def test_notify_recipients_expiry_excludes(self, store):
        # Жёсткое истечение и истечение по простою тоже исключают (§3.2):
        # требуется повторный вход.
        store.create_session(11, NOW)
        store.create_session(12, NOW)
        with store._txn() as conn:
            conn.execute("UPDATE auth_sessions SET expires_at=? WHERE user_id=11",
                         (NOW - 1.0,))
            conn.execute(
                "UPDATE auth_sessions SET last_seen=? WHERE user_id=12",
                (NOW - store.get_settings()["session_idle_timeout"] - 60.0,))
        assert store.notify_recipients(NOW) == []

    def test_persistent_policy_lifetime(self, store, tmp_path):
        # §3.3: политика действует на НОВЫЕ сессии; скользящий срок; переживает
        # «рестарт» (новый экземпляр на том же файле); отозванные сессии не
        # оживляются; повторный вход снова получает политический срок.
        assert store.get_auth_policy(13) is False
        assert store.set_auth_policy(13, True, actor_id=13) is True
        assert store.get_auth_policy(13) is True
        sid = store.create_session(13, NOW)
        with store._txn() as conn:
            row = conn.execute(
                "SELECT expires_at, idle_timeout FROM auth_sessions WHERE id=?",
                (sid,)).fetchone()
        assert row[0] == NOW + ss.PERSISTENT_SESSION_MAX_AGE
        assert row[1] == ss.PERSISTENT_SESSION_MAX_AGE
        # Активность продлевает сессию (скользящее окно).
        later = NOW + 10 * 86400
        sess = store.get_active_session(13, later)
        assert sess is not None
        assert sess["expires_at"] == later + ss.PERSISTENT_SESSION_MAX_AGE
        # 30 дней полного простоя — принудительный повторный ввод пароля.
        assert store.get_active_session(
            13, later + ss.PERSISTENT_SESSION_MAX_AGE + 60.0) is None
        # Политика переживает «рестарт»: новый экземпляр на том же файле.
        store2 = ss.SecurityStore(str(tmp_path / "security.db"),
                                  jitter=lambda n: 0.0)
        try:
            assert store2.get_auth_policy(13) is True
            # Отозванная сессия политикой НЕ оживляется; повторный вход — да.
            store2.set_auth_policy(14, True, actor_id=14)
            store2.create_session(14, NOW)
            store2.revoke_all_sessions(14, actor_id=14)
            assert store2.user_is_authenticated(14, NOW + 1.0) is False
            assert 14 not in store2.notify_recipients(NOW + 1.0)
            store2.create_session(14, NOW + 2.0)  # повторный вход → живая сессия
            assert store2.user_is_authenticated(14, NOW + 3.0) is True
            assert 14 in store2.notify_recipients(NOW + 3.0)
        finally:
            store2.close()

    def test_persistent_policy_not_reviving_expired(self, store):
        # Жёсткое истечение уже созданной сессии остаётся финальным, даже если
        # политика включена позже; новые сессии получают скользящий срок.
        store.create_session(15, NOW)  # стандартная сессия (политика выкл)
        store.set_auth_policy(15, True, actor_id=15)
        assert store.get_active_session(
            15, NOW + store.get_settings()["session_max_age"] + 60.0) is None
        sid = store.create_session(15, NOW + 1000.0)
        with store._txn() as conn:
            row = conn.execute(
                "SELECT expires_at FROM auth_sessions WHERE id=?", (sid,)).fetchone()
        assert row[0] == NOW + 1000.0 + ss.PERSISTENT_SESSION_MAX_AGE

    def test_password_change_revokes_persistent_session(self, store):
        # §3.3 безопасность: смена пароля отзывает ВСЕ сессии, включая
        # постоянные (revoke-all сохраняется).
        store.set_password("alpha-bravo-charlie-delta", actor_id=1)
        store.set_auth_policy(16, True, actor_id=16)
        store.create_session(16, NOW)
        store.set_password("echo-foxtrot-golf-india-hotel", actor_id=1)
        assert store.user_is_authenticated(16, NOW + 1.0) is False

    def test_policy_change_audited(self, store):
        # §3.3 аудит: включение/выключение политики фиксируется в журнале.
        store.set_auth_policy(17, True, actor_id=17)
        with store._txn() as conn:
            rows = conn.execute(
                "SELECT action, result, detail FROM security_audit_log "
                "WHERE user_id=17").fetchall()
        assert any(r[0] == "auth_policy" and r[1] == "ok"
                   and "persistent=1" in (r[2] or "") for r in rows)


# ---------------------------------------------------------------- outbox

class TestOutbox:
    def test_enqueue_idempotent(self, store):
        key = ss.make_idempotency_key("inc-1", "opened")
        assert key != ss.make_idempotency_key("inc-1", "resolved")
        id1 = store.outbox_enqueue("inc-1", {"text": "x"}, key, [1, 2], NOW)
        assert id1 is not None
        assert store.outbox_enqueue("inc-1", {"text": "x"}, key, [1, 2], NOW) is None
        assert store.outbox_counts().get(ss.OUTBOX_PENDING) == 1

    def test_claim_and_deliver_success(self, store):
        oid = store.outbox_enqueue("inc-2", {"text": "y"},
                                   ss.make_idempotency_key("inc-2", "opened"),
                                   [1, 2], NOW)
        batch = store.outbox_claim(NOW + 1)
        assert len(batch) == 1 and batch[0]["id"] == oid
        dels = store.outbox_deliveries(oid)
        assert len(dels) == 2
        state = None
        for d in dels:
            state = store.outbox_record_delivery(oid, d["id"], True, None, None,
                                                 None, NOW + 2)
        assert state == ss.OUTBOX_SENT
        assert store.outbox_counts().get(ss.OUTBOX_SENT) == 1

    def test_retry_backoff_and_dead(self, store):
        oid = store.outbox_enqueue("inc-3", {"text": "z"},
                                   ss.make_idempotency_key("inc-3", "opened"),
                                   [5], NOW)
        batch = store.outbox_claim(NOW + 1)
        assert batch and batch[0]["id"] == oid
        d = store.outbox_deliveries(oid)[0]
        max_a = store.get_settings()["outbox_max_attempts"]
        state = None
        for i in range(max_a):
            state = store.outbox_record_delivery(
                oid, d["id"], False, "timeout", ss.CAT_NETWORK, None, NOW + 2 + i)
        assert state == ss.OUTBOX_DEAD  # attempts >= max -> dead letter
        dels = store.outbox_deliveries(oid)
        assert dels[0]["state"] == ss.OUTBOX_DEAD
        # dead events listable and retryable
        dead = store.outbox_list(state=ss.OUTBOX_DEAD)
        assert any(o["id"] == oid for o in dead)
        store.outbox_retry_dead(oid, actor_id=1)
        batch2 = store.outbox_claim(time.time() + 10 ** 6)
        assert any(b["id"] == oid for b in batch2)

    def test_rate_limit_uses_retry_after(self, store):
        oid = store.outbox_enqueue("inc-4", {"text": "w"},
                                   ss.make_idempotency_key("inc-4", "opened"),
                                   [6], NOW)
        store.outbox_claim(NOW + 1)
        d = store.outbox_deliveries(oid)[0]
        state = store.outbox_record_delivery(oid, d["id"], False, "429",
                                             ss.CAT_RATE_LIMIT, 120, NOW + 2)
        assert state == ss.OUTBOX_RETRY
        # next_attempt pushed by retry_after, persisted on the delivery row
        with store._txn() as conn:
            row = conn.execute(
                "SELECT next_attempt FROM notification_deliveries WHERE id=?",
                (d["id"],)).fetchone()
        assert row and row[0] >= NOW + 2 + 120 - 1
        # event rescheduled accordingly, not by plain backoff
        ev = next(o for o in store.outbox_list() if o["id"] == oid)
        assert ev["next_attempt"] >= NOW + 120

    def test_stale_sending_reclaimed(self, store):
        oid = store.outbox_enqueue("inc-5", {"text": "v"},
                                   ss.make_idempotency_key("inc-5", "opened"),
                                   [7], NOW)
        store.outbox_claim(NOW + 1)
        # simulate crash: leave SENDING, jump past staleness window
        later = NOW + ss.SENDING_STALE_SECONDS + 10
        batch = store.outbox_claim(later)
        assert any(b["id"] == oid for b in batch)

    def test_chat_error_permanent(self, store):
        oid = store.outbox_enqueue("inc-6", {"text": "u"},
                                   ss.make_idempotency_key("inc-6", "opened"),
                                   [8], NOW)
        store.outbox_claim(NOW + 1)
        d = store.outbox_deliveries(oid)[0]
        state = store.outbox_record_delivery(oid, d["id"], False,
                                             "chat not found", ss.CAT_CHAT,
                                             None, NOW + 2)
        assert state == ss.OUTBOX_DEAD  # permanent error: straight to DLQ


# ---------------------------------------------------------------- prune

class TestPrune:
    def test_prune_removes_old_attempts_and_audit(self, store):
        old = NOW - 100 * 86400  # beyond 90-day retention
        store.log_attempt(11, success=False, reason="bad_password", now=old)
        store.audit("old_action", "ok", user_id=11, detail="x", now=old)
        store.prune(NOW)
        rows, total = store.attempts_history(user_id=11)
        assert total == 0
        _, atotal = store.audit_history(limit=50)
        assert atotal == 0

    def test_prune_keeps_recent(self, store):
        store.log_attempt(12, True, "ok", now=NOW - 3600)
        store.prune(NOW)
        rows, total = store.attempts_history(user_id=12)
        assert total == 1


# ---------------------------------------------------------------- misc

class TestMisc:
    def test_quarantine_corrupt_db(self, tmp_path):
        path = str(tmp_path / "sec.db")
        s = ss.SecurityStore(path)
        s.set_password("kilo-mike-alpha-12", actor_id=1)
        s.close()
        with open(path, "wb") as f:
            f.write(b"not a sqlite file" * 100)
        s2 = ss.SecurityStore(path)  # must quarantine + reinit, not raise
        assert not s2.has_password()
        s2.set_password("lima-quebec-45", actor_id=1)
        assert s2.verify_password("lima-quebec-45")
        s2.close()
        # corrupt copy preserved
        leftovers = [p for p in os.listdir(tmp_path) if ".corrupt" in p]
        assert leftovers

    def test_wal_mode(self, store, tmp_path):
        with store._txn() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"

    def test_close_idempotent(self, tmp_path):
        s = ss.SecurityStore(str(tmp_path / "x.db"))
        s.close()
        s.close()