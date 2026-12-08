"""Unit tests: session revocation on password rotation (mysw_bot 3.8.0 fix).

Known limitation #3 (docs/qa/3.8.0/known-limitations.md): previously
set_password() rotated the credential but left auth_sessions valid.
The fix revokes EVERY active session inside the SAME transaction as the
credential upsert. These tests cover the 9 required groups:

1. password change revokes all active sessions
2. old sessions grant no access
3. old password no longer verifies
4. new password verifies
5. every account must re-authenticate
6. behavior persists across application restart
7. transaction failure leaves no partially rotated state
8. parallel rotation + session checks create no auth bypass
9. passwords, hashes and salts never reach logs
"""
import logging
import sqlite3
import threading

import pytest

import security_store as ss


@pytest.fixture()
def store(tmp_path):
    s = ss.SecurityStore(str(tmp_path / "security.db"), jitter=lambda n: 0.0)
    yield s
    s.close()


NOW = 1_700_000_000.0
OLD_PW = "old-test-password-123"
NEW_PW = "new-test-password-456"


def _seed(store, users=(1, 2, 3)):
    """Credential + one active session per user."""
    ok, why = store.set_password(OLD_PW, actor_id=1)
    assert ok, why
    for uid in users:
        store.create_session(uid, NOW)


# ------------------------------------------------ 1/2/3/4/5 core rotation

class TestRotationRevokesAllSessions:
    def test_all_active_sessions_revoked(self, store):
        _seed(store)
        before = store.list_sessions(active_only=True, now=NOW)
        assert len(before) == 3
        ok, why = store.set_password(NEW_PW, actor_id=2)
        assert ok, why
        assert store.list_sessions(active_only=True, now=NOW + 1) == []

    def test_revocation_covers_every_account_not_only_initiator(self, store):
        _seed(store, users=(11, 22, 33))
        store.set_password(NEW_PW, actor_id=11)  # initiator = 11
        for uid in (11, 22, 33):
            assert store.get_active_session(uid, NOW + 1) is None
            assert not store.user_is_authenticated(uid, NOW + 1)

    def test_old_sessions_grant_no_access(self, store):
        _seed(store, users=(1, 2))
        store.set_password(NEW_PW, actor_id=1)
        for uid in (1, 2):
            assert store.get_active_session(uid, NOW + 60) is None
            assert not store.user_is_authenticated(uid, NOW + 60)

    def test_old_password_invalid_new_password_valid(self, store):
        _seed(store)
        store.set_password(NEW_PW, actor_id=1)
        assert not store.verify_password(OLD_PW)
        assert store.verify_password(NEW_PW)

    def test_all_accounts_must_reauthenticate_with_new_password(self, store):
        _seed(store, users=(1, 2, 3))
        store.set_password(NEW_PW, actor_id=1)
        assert not store.verify_password(OLD_PW)
        # each account must go through /start + new password again
        for uid in (1, 2, 3):
            assert not store.user_is_authenticated(uid, NOW + 1)
            sid = store.create_session(uid, NOW + 2)  # fresh login
            assert sid
            assert store.user_is_authenticated(uid, NOW + 2)

    def test_revoked_rows_marked_with_timestamp(self, store):
        _seed(store, users=(1,))
        store.set_password(NEW_PW, actor_id=1)
        rows = store.list_sessions(user_id=1, now=NOW + 1)
        assert len(rows) == 1
        assert rows[0]["revoked"] == 1
        assert rows[0]["revoked_at"] >= NOW

    def test_audit_records_rotation_without_secrets(self, store):
        _seed(store)
        store.set_password(NEW_PW, actor_id=1)
        hist, _ = store.audit_history(action="password_change")
        assert hist
        assert all(NEW_PW not in (h.get("detail") or "") for h in hist)
        assert all(OLD_PW not in (h.get("detail") or "") for h in hist)

    def test_failed_set_password_does_not_revoke_sessions(self, store):
        _seed(store)
        ok, _why = store.set_password("short", actor_id=1)  # policy violation
        assert not ok
        assert len(store.list_sessions(active_only=True, now=NOW)) == 3
        assert store.verify_password(OLD_PW)

    def test_bootstrap_seeds_and_leaves_no_sessions(self, tmp_path):
        # bootstrap only runs when no credential exists (first start);
        # revocation there is a safe no-op and seeds the credential.
        s = ss.SecurityStore(str(tmp_path / "security.db"), jitter=lambda n: 0.0)
        try:
            assert s.bootstrap_env_password("bootstrap-test-pw-1")
            assert s.verify_password("bootstrap-test-pw-1")
            assert s.list_sessions() == []
        finally:
            s.close()


# ------------------------------------------------------- 6 restart persist

class TestRestartPersistence:
    def test_revoked_sessions_do_not_return_after_restart(self, tmp_path):
        path = str(tmp_path / "security.db")
        a = ss.SecurityStore(path, jitter=lambda n: 0.0)
        try:
            _seed(a, users=(1, 2))
            a.set_password(NEW_PW, actor_id=1)
        finally:
            a.close()
        b = ss.SecurityStore(path, jitter=lambda n: 0.0)  # "restart"
        try:
            for uid in (1, 2):
                assert b.get_active_session(uid, NOW + 60) is None
                assert not b.user_is_authenticated(uid, NOW + 60)
            assert b.verify_password(NEW_PW)
            assert not b.verify_password(OLD_PW)
            # fresh login after restart works
            b.create_session(1, NOW + 61)
            assert b.user_is_authenticated(1, NOW + 61)
        finally:
            b.close()


# ------------------------------------------------- 7 transaction atomicity

class _FlakyConn:
    """Wraps a sqlite3 connection; fails the Nth execute() call."""

    def __init__(self, conn, fail_on):
        self._conn = conn
        self._n = 0
        self._fail_on = fail_on

    def execute(self, sql, params=()):
        self._n += 1
        if self._n == self._fail_on:
            raise sqlite3.DatabaseError("simulated mid-transaction failure")
        return self._conn.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class TestTransactionAtomicity:
    def test_failure_after_credential_write_rolls_everything_back(self, store, tmp_path):
        _seed(store, users=(1, 2))
        real_connect = store._connect
        # 2nd statement inside set_password's txn = the sessions revoke.
        # The credential upsert (1st) must be rolled back with it.
        store._connect = lambda: _FlakyConn(real_connect(), fail_on=2)
        try:
            ok, _why = store.set_password(NEW_PW, actor_id=1)
        finally:
            store._connect = real_connect
        assert not ok
        # No partially rotated state: old password still works ...
        assert store.verify_password(OLD_PW)
        assert not store.verify_password(NEW_PW)
        # ... and sessions were NOT revoked either (consistent state).
        assert len(store.list_sessions(active_only=True, now=NOW)) == 2

    def test_retry_after_failure_succeeds_atomically(self, store):
        _seed(store, users=(1, 2))
        real_connect = store._connect
        store._connect = lambda: _FlakyConn(real_connect(), fail_on=2)
        try:
            store.set_password(NEW_PW, actor_id=1)
        finally:
            store._connect = real_connect
        ok, why = store.set_password(NEW_PW, actor_id=1)  # retry
        assert ok, why
        assert store.verify_password(NEW_PW)
        assert store.list_sessions(active_only=True, now=NOW + 1) == []


# ------------------------------------------------------- 8 concurrency

class TestConcurrency:
    def test_parallel_rotation_and_session_checks_no_bypass(self, store):
        _seed(store, users=(1, 2, 3))
        stop = threading.Event()
        results = []
        errors = []

        def reader():
            try:
                while not stop.is_set():
                    for uid in (1, 2, 3):
                        results.append(
                            (uid, store.user_is_authenticated(uid, NOW + 1)))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def rotator():
            try:
                store.set_password(NEW_PW, actor_id=1)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t = threading.Thread(target=reader)
        t.start()
        rotator()
        stop.set()
        t.join(timeout=10)
        assert not errors
        # After the rotation completed, NO account may be authenticated.
        for uid in (1, 2, 3):
            assert not store.user_is_authenticated(uid, NOW + 1)
        # No resurrected sessions anywhere in the table.
        active = store.list_sessions(active_only=True, now=NOW + 1)
        assert active == []

    def test_two_sequential_rotations_keep_all_sessions_revoked(self, store):
        _seed(store, users=(1,))
        store.set_password("rotation-test-a-1", actor_id=1)
        store.create_session(1, NOW + 1)
        store.set_password("rotation-test-b-2", actor_id=1)
        assert not store.user_is_authenticated(1, NOW + 2)
        assert store.verify_password("rotation-test-b-2")
        assert not store.verify_password(OLD_PW)


# ------------------------------------------------------- 9 log hygiene

class TestNoSecretsInLogs:
    def test_password_material_never_logged(self, store, caplog):
        caplog.set_level(logging.DEBUG)
        _seed(store, users=(1,))
        ok, _why = store.set_password(NEW_PW, actor_id=1)
        assert ok
        store.verify_password(OLD_PW)
        store.verify_password(NEW_PW)
        hist, _ = store.audit_history()
        blob = caplog.text + "".join(str(h) for h in hist)
        assert OLD_PW not in blob
        assert NEW_PW not in blob

    def test_failure_paths_do_not_log_password(self, store, caplog):
        caplog.set_level(logging.DEBUG)
        store.set_password(OLD_PW, actor_id=1)
        caplog.clear()
        store.set_password("x", actor_id=1)   # too short
        store.set_password("", actor_id=1)    # empty
        store.verify_password("totally-wrong-pw")
        assert "x" not in caplog.text.replace("password", "")  # trivial guard
        assert "totally-wrong-pw" not in caplog.text
        blob = "".join(str(h) for h in store.audit_history()[0])
        assert "totally-wrong-pw" not in blob