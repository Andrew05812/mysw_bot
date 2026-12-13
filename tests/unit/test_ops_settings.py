"""Unit tests for the ops. Settings Center (mysw_bot 3.9.0 Stage E / A9).

Deterministic: temp SQLite file, no Telegram, no network.
"""
import sqlite3

import pytest

import security_store as ss
import security_ui


@pytest.fixture()
def store(tmp_path):
    s = ss.SecurityStore(str(tmp_path / "security.db"), jitter=lambda n: 0.0)
    yield s
    s.close()


def _rows(db_path, query):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(query).fetchall()
    finally:
        conn.close()


# ---- store ----------------------------------------------------------------

def test_ops_defaults_present(store):
    s = store.get_settings()
    assert ss.OPS_SETTING_BOUNDS, "ops registry must not be empty"
    for key, (default, lo, hi) in ss.OPS_SETTING_BOUNDS.items():
        assert key.startswith("ops.")
        assert lo <= default <= hi
        assert s[key] == default


def test_set_and_get_ops_setting(store):
    assert store.set_setting("ops.base_interval_sec", 600, actor_id=42) is True
    assert store.get_settings()["ops.base_interval_sec"] == 600


def test_set_ops_setting_clamps_to_bounds(store):
    lo, hi = ss.OPS_SETTING_BOUNDS["ops.base_interval_sec"][1:]
    store.set_setting("ops.base_interval_sec", 1, actor_id=1)
    assert store.get_settings()["ops.base_interval_sec"] == lo
    store.set_setting("ops.base_interval_sec", hi + 10_000, actor_id=1)
    assert store.get_settings()["ops.base_interval_sec"] == hi


def test_set_ops_setting_rejects_invalid(store):
    assert store.set_setting("ops.base_interval_sec", "abc") is False
    assert store.get_settings()["ops.base_interval_sec"] == 300


def test_unknown_ops_key_rejected(store):
    assert store.set_setting("ops.secret_token", 1) is False


def test_reset_restores_default_only_target(store):
    store.set_setting("ops.infra_retention_days", 30, actor_id=1)
    store.set_setting("max_attempts", 9, actor_id=1)
    assert store.reset_setting("ops.infra_retention_days", actor_id=1) is True
    s = store.get_settings()
    assert s["ops.infra_retention_days"] == 7   # default restored
    assert s["max_attempts"] == 9               # unrelated setting untouched
    assert store.reset_setting("ops.nope") is False


def test_corrupt_value_falls_back_with_single_warn(store):
    with store._txn() as conn:
        conn.execute(
            "INSERT INTO security_settings (key, value, updated_at) VALUES (?, ?, 0)",
            ("ops.base_interval_sec", "not-a-number"))
    assert store.get_settings()["ops.base_interval_sec"] == 300
    q = ("SELECT COUNT(*) FROM security_audit_log "
         "WHERE action='settings_corrupt' AND detail='ops.base_interval_sec'")
    assert _rows(store.path, q)[0][0] == 1
    store.get_settings()
    assert _rows(store.path, q)[0][0] == 1  # warned once per process, not per read


def test_legacy_settings_backward_compatible(store):
    for key in ss.SETTING_BOUNDS:
        assert not key.startswith("ops.")
        assert store.set_setting(key, ss.SETTING_BOUNDS[key][0], actor_id=1)
    s = store.get_settings()
    for key in ss.SETTING_BOUNDS:
        assert key in s


def test_settings_update_audit_has_no_secrets(store):
    store.set_setting("ops.infra_retention_days", 14, actor_id=7)
    rows = _rows(store.path,
                 "SELECT result, detail FROM security_audit_log "
                 "WHERE action='settings_update'")
    assert rows and rows[-1] == ("ok", "ops.infra_retention_days=14")


# ---- UI -------------------------------------------------------------------

def test_ops_screen_renders_keys_and_callbacks(store):
    text, kb = security_ui.ops_settings(store)
    assert "Базовый интервал" in text
    assert "Хранение метрик" in text
    flat = [c for row in kb for _, c in row]
    assert any(c.startswith("sec:opsadj_ops.base_interval_sec_") for c in flat)
    assert any(c.startswith("sec:opsreset_ops.") for c in flat)
    for c in flat:
        assert len(c.encode()) <= 64  # telegram callback_data limit


def test_adjust_ops_setting_clamps(store):
    ok, _ = security_ui.adjust_ops_setting(store, "ops.base_interval_sec", "-", 1)
    assert ok
    assert store.get_settings()["ops.base_interval_sec"] == 240  # 300 - 60 step
    for _ in range(10):
        security_ui.adjust_ops_setting(store, "ops.base_interval_sec", "-", 1)
    lo = ss.OPS_SETTING_BOUNDS["ops.base_interval_sec"][1]
    assert store.get_settings()["ops.base_interval_sec"] == lo  # never below the floor


def test_adjust_ops_setting_rejects_unknown(store):
    ok, _ = security_ui.adjust_ops_setting(store, "ops.nope", "+", 1)
    assert not ok
    ok, _ = security_ui.adjust_ops_setting(store, "max_attempts", "+", 1)
    assert not ok  # legacy keys stay on the legacy function


def test_reset_ops_setting_ui(store):
    store.set_setting("ops.infra_retention_days", 30, actor_id=1)
    ok, _ = security_ui.reset_ops_setting(store, "ops.infra_retention_days", 1)
    assert ok
    assert store.get_settings()["ops.infra_retention_days"] == 7


def test_security_settings_screen_links_to_ops(store):
    _text, kb = security_ui.settings(store)
    flat = [c for row in kb for _, c in row]
    assert "sec:ops" in flat


# ---- retention consumer ----------------------------------------------------

def test_infra_prune_accepts_custom_retention(tmp_path):
    import infra_store
    st = infra_store.InfraStore(str(tmp_path / "infra.db"))
    now = 1_700_000_000
    st.record_infra(now - 3 * 86400, [("cpu_core", 1.0, "%", "core0", None)])
    st.record_infra(now - 3600, [("cpu_core", 2.0, "%", "core0", None)])
    st.record_containers(now - 3 * 86400, [("c1", "restart_count", 0)])
    st.record_containers(now - 3600, [("c1", "restart_count", 1)])
    deleted = st.prune(now=now, retention_sec=86400)
    assert deleted["infra"] == 1
    assert deleted["containers"] == 1
    left = _rows(st.path, "SELECT COUNT(*) FROM infra_samples")[0][0]
    assert left == 1


def test_infra_prune_default_retention_unchanged(tmp_path):
    import infra_store
    st = infra_store.InfraStore(str(tmp_path / "infra.db"))
    now = 1_700_000_000
    st.record_infra(now - 8 * 86400, [("cpu_core", 1.0, "%", "core0", None)])
    deleted = st.prune(now=now)  # default: 7 days
    assert deleted["infra"] == 1
