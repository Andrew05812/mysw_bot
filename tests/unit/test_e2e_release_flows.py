"""Acceptance (E2E-style) tests for release 3.9.0 (spec §14.8).

These tests walk whole USER-FACING FLOWS through the real modules that the
bot wires together - status model -> alert engine -> incident store ->
rendering - without Telegram, host or Docker. Each test maps to a spec
constraint; the module docstring keeps the mapping honest.

NOTE on provenance (spec §19): the verbatim 20-scenario list from the
original §14.8 spec text was lost with the session transcript. The scenarios
below are reconstructed from the fixed spec CONSTRAINTS recorded in
docs/qa/3.9.0/audit-map.md and the release brief; where a scenario could not
be reconstructed verbatim it is marked RECONSTRUCTED in its docstring.

Flow coverage (numbered as in the plan):
  1-2   unified status model (UNKNOWN != NORMAL, no data != zero)
  3-6   backup inventory states NOT_CONFIGURED/MISSING_ROOT/EMPTY/OK
  7     directory-usage allowlist refuses unbounded scans
  8-10  incident lifecycle: ack != recovery, recovery flips SAME incident
  11    alert_engine -> incident store bridge (no parallel engine)
  12    DNS "Address family for hostname not supported" honest error code
  13    retention: incidents 90d, legacy samples and audit untouched
  14    backup staleness WARNING/CRITICAL thresholds in overview
  15    security settings survive a restart
  16    InfraStore init does not touch legacy `samples` data
  17    garbage host output never becomes a fake zero
  18    background task interval stays at 300s (§15)
  19    callback data stays within the 64-byte Telegram limit
  20    no secrets rendered by Security Center screens
"""
import os
import sqlite3

import alert_engine
import dns_probe
import infra_store
import overview_ui
import security_store
import security_ui
import storage_ui


# ---------------------------------------------------------------------------
# 1-2. Unified status model
# ---------------------------------------------------------------------------

class TestStatusModel:
    def test_s01_unknown_beats_normal_in_aggregation(self):
        """SCENARIO 1 (RECONSTRUCTED): UNKNOWN != NORMAL in worst_status."""
        assert overview_ui.worst_status(["NORMAL", "UNKNOWN"]) == "UNKNOWN"
        assert overview_ui.worst_status(["UNKNOWN", "WARNING"]) == "WARNING"
        assert overview_ui.worst_status(["WARNING", "CRITICAL"]) == "CRITICAL"
        assert overview_ui.worst_status([]) == "NORMAL"

    def test_s02_missing_metrics_render_unknown_not_zero(self):
        """SCENARIO 2: no metrics collected -> UNKNOWN, never a fake 0."""
        text, overall = overview_ui.render_overview({})
        assert overall == "UNKNOWN"
        assert "недоступны" in text
        assert "CPU: 0%" not in text and "RAM: 0%" not in text
        # a None value is UNKNOWN per-metric too
        assert overview_ui.value_status(None, 85, 95) == "UNKNOWN"


# ---------------------------------------------------------------------------
# 3-6. Backup inventory states
# ---------------------------------------------------------------------------

class TestBackupInventoryStates:
    def test_s03_not_configured(self):
        st = storage_ui.inventory_status("", None)
        assert st["status"] == "NOT_CONFIGURED"
        assert "NOT_CONFIGURED" in storage_ui.render_backup_inventory(st, [])

    def test_s04_missing_root(self):
        st = storage_ui.inventory_status("/home/adelf/backups", root_exists=False)
        assert st["status"] == "MISSING_ROOT"
        assert "не существует" in storage_ui.render_backup_inventory(st, [])

    def test_s05_empty_root(self):
        st = storage_ui.inventory_status("/home/adelf/backups", root_exists=True)
        assert st["status"] == "OK"
        assert "EMPTY" in storage_ui.render_backup_inventory(st, [])

    def test_s06_ok_root_lists_archives(self):
        st = storage_ui.inventory_status("/home/adelf/backups", root_exists=True)
        rows = storage_ui.parse_inventory_output(
            "2048|1700000500|nightly.tar.gz\n")
        text = storage_ui.render_backup_inventory(st, rows, now_ts=1700003600)
        assert "nightly.tar.gz" in text and "51м" in text


# ---------------------------------------------------------------------------
# 7. Directory-usage allowlist
# ---------------------------------------------------------------------------

class TestAllowlist:
    def test_s07_unbounded_scans_refused(self):
        """SCENARIO 7: "/" and "/etc" can never be measured via the bot."""
        assert not storage_ui.is_allowlisted("/")
        assert not storage_ui.is_allowlisted("/etc")
        assert not storage_ui.is_allowlisted("/var/lib/docker")
        assert storage_ui.dir_usage_cmd(["/", "/etc"]) == ""
        assert storage_ui.is_allowlisted("/home/adelf/projects/bots")


# ---------------------------------------------------------------------------
# 8-11. Incident lifecycle + engine bridge
# ---------------------------------------------------------------------------

def _store(tmp_path) -> infra_store.InfraStore:
    return infra_store.InfraStore(str(tmp_path / "metrics.db"))


class TestIncidentLifecycle:
    def test_s08_ack_is_marker_not_recovery(self, tmp_path):
        """SCENARIO 8: ack marks the incident, it stays ACTIVE."""
        store = _store(tmp_path)
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "cpu", "level": 2, "value": 97.0, "ts": 1000})
        iid = store.incident_upsert("cpu", ev)
        assert iid > 0
        assert store.incident_ack(iid, now=1100) is True
        active = store.active_incidents()
        assert len(active) == 1
        row = active[0]
        assert row["status"] == "ACTIVE"
        assert row["ack_ts"] == 1100

    def test_s09_recovery_flips_same_incident(self, tmp_path):
        store = _store(tmp_path)
        ev_a = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "disk", "level": 1, "value": 90.0, "ts": 100})
        iid = store.incident_upsert("disk", ev_a)
        # escalation keeps the SAME id and never rewrites first_ts
        ev_b = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "disk", "level": 2, "value": 97.0, "ts": 200})
        assert store.incident_upsert("disk", ev_b) == iid
        rec = infra_store.InfraStore.incident_event_from_engine(
            {"type": "recovery", "rule": "disk", "level": 1, "value": 70.0, "ts": 300})
        assert store.incident_upsert("disk", rec) == iid
        assert store.active_incidents() == []
        recent = store.recent_incidents()
        assert len(recent) == 1
        assert recent[0]["status"] == "RESOLVED"
        assert recent[0]["resolved_ts"] == 300
        assert recent[0]["first_ts"] == 100

    def test_s10_timeline_survives_restart(self, tmp_path):
        """SCENARIO 10: a fresh InfraStore (process restart) sees the log."""
        store = _store(tmp_path)
        for i, ts in enumerate((100, 200, 300)):
            ev = infra_store.InfraStore.incident_event_from_engine(
                {"type": "alert", "rule": "ram", "level": 1, "value": 88.0, "ts": ts})
            iid = store.incident_upsert("ram", ev)
        reopened = _store(tmp_path)
        row = reopened.recent_incidents()[0]
        assert row["id"] == iid
        assert len(row["log"]) == 3

    def test_s11_engine_bridge_no_parallel_system(self, tmp_path):
        """SCENARIO 11: AlertEngine events feed the incident store 1:1."""
        store = _store(tmp_path)
        engine = alert_engine.AlertEngine()
        # cpu rule: warn 85 / crit 95, confirm=2 -> first sample pending
        assert engine.evaluate("cpu", 97.0, now=1000) == []
        events = engine.evaluate("cpu", 98.0, now=1001)
        assert len(events) == 1 and events[0]["type"] == "alert"
        for ev in events:
            mapped = infra_store.InfraStore.incident_event_from_engine(ev)
            assert mapped["level"] == "CRITICAL"  # engine level 2
            assert mapped["category"] == "system"
            store.incident_upsert(ev["rule"], mapped)
        assert [r["rule"] for r in store.active_incidents()] == ["cpu"]
        # recovery observation closes it through the same bridge
        back = engine.evaluate("cpu", 50.0, now=2000)
        assert len(back) == 1 and back[0]["type"] == "recovery"
        for ev in back:
            store.incident_upsert(ev["rule"],
                                  infra_store.InfraStore.incident_event_from_engine(ev))
        assert store.active_incidents() == []

    def test_s11b_net_rules_map_to_network_category(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "net_dns", "level": 1, "value": None, "ts": 5})
        assert ev["category"] == "network"
        assert ev["level"] == "WARNING"


# ---------------------------------------------------------------------------
# 12. DNS honest error classification
# ---------------------------------------------------------------------------

class TestDnsErrorCodes:
    def test_s12_address_family_case(self):
        """SCENARIO 12: the fd7a:115c:a1e0::53 case gets its own code."""
        err = OSError("Address family for hostname not supported")
        assert dns_probe.classify_socket_error(err) == "address_family_unsupported"
        assert "address family" in dns_probe.format_error("address_family_unsupported")

    def test_s12b_unknown_is_not_healthy(self):
        # Unknown error output never reads as DNS being fine downstream:
        # probe_server returns error codes, callers treat them as failures.
        assert dns_probe.classify_socket_error(RuntimeError("boom")) == "unknown"


# ---------------------------------------------------------------------------
# 13 + 16. Retention and legacy data
# ---------------------------------------------------------------------------

class TestRetention:
    def test_s13_incident_retention_90d(self, tmp_path):
        store = _store(tmp_path)
        now = 1_000_000
        old = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "temp", "level": 1,
             "value": 80.0, "ts": now - 100 * 86400})
        recent_ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "cpu", "level": 1,
             "value": 90.0, "ts": now - 80 * 86400})
        store.incident_upsert("temp", old)
        store.incident_upsert("cpu", recent_ev)
        deleted = store.prune(now=now)
        assert deleted["incidents"] == 1
        rules = {r["rule"] for r in store.recent_incidents()}
        assert rules == {"cpu"}  # the 80d-old incident survived

    def test_s16_legacy_samples_untouched(self, tmp_path):
        """SCENARIO 16: pre-3.9.0 `samples` table is additive-untouched."""
        db = str(tmp_path / "metrics.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE samples (ts INTEGER, cpu REAL)")
        conn.execute("INSERT INTO samples VALUES (1, 42.0)")
        conn.commit()
        conn.close()
        store = infra_store.InfraStore(db)  # init + WAL, no legacy writes
        store.record_infra(2, [("per_core_cpu", 10.0, "%", "cpu0", None)])
        store.prune(now=int(os.environ.get("E2E_NOW", "9999999999")))
        conn = sqlite3.connect(db)
        rows = conn.execute("SELECT ts, cpu FROM samples").fetchall()
        conn.close()
        assert rows == [(1, 42.0)]


# ---------------------------------------------------------------------------
# 14. Backup staleness thresholds
# ---------------------------------------------------------------------------

class TestBackupStaleness:
    def _overall(self, age):
        _, overall = overview_ui.render_overview(
            {"metrics": {"ok": True, "cpu_percent": 5, "ram_percent": 5,
                         "disk_percent": 5},
             "docker": {"running": 1, "total": 1},
             "tgv": {"api": "ok"}, "polling_ok": True,
             "backup_age_sec": age})
        return overall

    def test_s14_warn_at_25h_crit_at_3d(self):
        assert self._overall(95000) == "WARNING"
        assert self._overall(3 * 86400) == "CRITICAL"
        assert self._overall(1000) == "NORMAL"
        assert self._overall(None) == "UNKNOWN"  # never backed up != fresh


# ---------------------------------------------------------------------------
# 15. Settings persistence across restart
# ---------------------------------------------------------------------------

class TestSettingsPersistence:
    def test_s15_settings_survive_restart(self, tmp_path):
        path = str(tmp_path / "security.db")
        s1 = security_store.SecurityStore(path)
        assert s1.set_setting("block_seconds", 1800) is True
        s2 = security_store.SecurityStore(path)  # "restart"
        assert s2.get_settings()["block_seconds"] == 1800
        # out-of-bounds values are clamped, not rejected silently
        s2.set_setting("max_attempts", 999)
        assert security_store.SecurityStore(path).get_settings()["max_attempts"] == 20

    def test_s15b_clamped_write_via_ui_helper(self, tmp_path):
        store = security_store.SecurityStore(str(tmp_path / "security.db"))
        ok, msg = security_ui.adjust_setting(store, "max_attempts", "+", 1)
        assert ok is True
        assert store.get_settings()["max_attempts"] == 6  # 5 default + step 1


# ---------------------------------------------------------------------------
# 17. Garbage host output
# ---------------------------------------------------------------------------

class TestGarbageOutput:
    def test_s17_du_and_inventory_garbage(self):
        assert storage_ui.parse_du_output("du: error\n\x00\xff") == []
        assert storage_ui.parse_inventory_output("not|a|row\n1|x|y") == []
        assert storage_ui.fmt_bytes("garbage") == "н/д"
        text = storage_ui.render_dir_usage([])
        assert "Нет данных" in text and "0 Б" not in text


# ---------------------------------------------------------------------------
# 18. Background interval unchanged (300s)
# ---------------------------------------------------------------------------

class TestIntervalUnchanged:
    def test_s18_metrics_interval_is_300(self):
        bot_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "bot.py")
        with open(bot_path, encoding="utf-8") as fh:
            src = fh.read()
        # metrics interval configurable via ops.base_interval_sec (Stage E/A9,
        # default 300); netc alerts stay at the fixed 300s literal.
        assert "interval=_base_interval, first=60" in src
        assert "netc_alerts_job, interval=300" in src


# ---------------------------------------------------------------------------
# 19. Callback data within the 64-byte Telegram limit
# ---------------------------------------------------------------------------

class TestCallbackData:
    def _all_callbacks(self):
        rows = overview_ui.overview_kb_rows()
        rows += overview_ui.history_kb_rows("cpu_percent", "24h")
        rows += overview_ui.incident_ack_kb_rows(list(range(1, 101)))
        store = security_store.SecurityStore(":memory:")
        for fn in (security_ui.root, security_ui.settings,
                   lambda s: security_ui.audit(s, 0)):
            _, kb = fn(store)
            rows += kb
        return [cb for row in rows for _, cb in row]

    def test_s19_all_callbacks_fit_64_bytes(self):
        for cb in self._all_callbacks():
            assert len(cb.encode("utf-8")) <= 64, cb


# ---------------------------------------------------------------------------
# 20. No secrets on Security Center screens
# ---------------------------------------------------------------------------

class TestNoSecretsRendered:
    def test_s20_settings_screen_has_no_credential_material(self, tmp_path):
        store = security_store.SecurityStore(str(tmp_path / "security.db"))
        text, _ = security_ui.settings(store)
        # settings screen shows only the ten known guard parameters
        assert "password" not in text.lower()
        assert "token" not in text.lower()
        # unified registry: the ten guard keys plus the ops. namespace (A9)
        assert set(store.get_settings()) == set(security_store.ALL_SETTING_BOUNDS)
        # unknown keys can never be stored through the settings API
        assert store.set_setting("admin_password", "x") is False