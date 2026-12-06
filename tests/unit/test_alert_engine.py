"""Unit tests for alert_engine (pure logic, no I/O)."""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import alert_engine as ae


def _engine(**overrides):
    return ae.AlertEngine(overrides.get("config"), overrides.get("state"))


class TestThresholdRules:
    def test_confirm_samples_required(self):
        e = ae.AlertEngine()
        assert e.evaluate("cpu", 86, 1000) == []          # pending 1
        ev = e.evaluate("cpu", 87, 1060)                  # pending 2 -> alert
        assert len(ev) == 1 and ev[0]["type"] == "alert"
        assert ev[0]["level"] == 1  # 87 < crit 95

    def test_crit_level(self):
        e = ae.AlertEngine()
        e.evaluate("cpu", 96, 0)
        ev = e.evaluate("cpu", 97, 1)
        assert ev and ev[0]["level"] == 2

    def test_none_never_changes_state(self):
        e = ae.AlertEngine()
        assert e.evaluate("cpu", None, 1) == []
        assert e.rule_state("cpu")["level"] == 0
        # unknown data after an active incident must not recover it
        e.evaluate("ram", 90, 2); e.evaluate("ram", 90, 3)
        assert e.evaluate("ram", None, 4) == []
        assert e.rule_state("ram")["level"] == 1

    def test_hysteresis_band_keeps_level(self):
        e = ae.AlertEngine()  # ram: warn 85, recover 80
        e.evaluate("ram", 90, 1); e.evaluate("ram", 90, 2)
        assert e.rule_state("ram")["level"] == 1
        # value inside [recover, warn) keeps the incident open, no recovery
        assert e.evaluate("ram", 82, 3) == []
        assert e.rule_state("ram")["level"] == 1
        # below recover -> recovery event
        ev = e.evaluate("ram", 70, 4)
        assert ev and ev[0]["type"] == "recovery"
        assert e.rule_state("ram")["level"] == 0

    def test_cooldown_suppresses_realert(self):
        e = ae.AlertEngine()  # ram cooldown 1800
        e.evaluate("ram", 90, 0); e.evaluate("ram", 90, 1)
        e.evaluate("ram", 70, 2)  # recovery
        assert e.evaluate("ram", 90, 10) == []            # first sample after recov
        assert e.evaluate("ram", 90, 11) == []            # cooldown blocks re-alert
        assert e.rule_state("ram")["level"] == 0
        # after cooldown expires it fires again (pending kept counting while
        # suppressed, so the first sample past the cooldown fires)
        ev = e.evaluate("ram", 90, 1900)
        assert ev and ev[0]["type"] == "alert"

    def test_disabled_rule_ignored(self):
        e = ae.AlertEngine({"rules": {"cpu": False}})
        assert e.evaluate("cpu", 99, 1) == []
        assert "cpu" not in e.rules or not e.rules["cpu"].get("enabled", True)


class TestBooleanRules:
    def test_internet_down_and_recovery(self):
        e = ae.AlertEngine()
        assert e.evaluate("internet", False, 1) == []      # confirm=2
        ev = e.evaluate("internet", False, 2)
        assert ev and ev[0]["type"] == "alert" and ev[0]["level"] == 2
        ev = e.evaluate("internet", True, 3)
        assert ev and ev[0]["type"] == "recovery"

    def test_docker_api_down(self):
        e = ae.AlertEngine()  # docker_api confirm=1
        ev = e.evaluate("docker_api", False, 1)
        assert ev and ev[0]["type"] == "alert"
        ev = e.evaluate("docker_api", True, 2)
        assert ev and ev[0]["type"] == "recovery"

    def test_container_exit_event(self):
        e = ae.AlertEngine()
        ev = e.evaluate("container_exit", True, 1)
        assert ev and ev[0]["type"] == "alert"
        assert e.evaluate("container_exit", False, 2) and True  # state cleared


class TestBackupStaleness:
    def test_stale_and_fresh(self):
        e = ae.AlertEngine()
        assert e.evaluate("backup_staleness", 3600, 1) == []
        ev = e.evaluate("backup_staleness", 100_000, 2)   # > 90000 default
        assert ev and ev[0]["type"] == "alert"
        ev = e.evaluate("backup_staleness", 100, 3)
        assert ev and ev[0]["type"] == "recovery"

    def test_none_skipped(self):
        e = ae.AlertEngine()
        assert e.evaluate("backup_staleness", None, 1) == []


class TestMaintenanceMode:
    def test_alerts_suppressed_recovery_allowed(self):
        e = ae.AlertEngine({"maintenance": True})
        e.evaluate("internet", False, 1)
        evs = e.evaluate("internet", False, 2)
        assert evs and all(not e.notify(x) for x in evs if x["type"] == "alert")
        evs = e.evaluate("internet", True, 3)
        assert evs and all(e.notify(x) for x in evs)

    def test_incidents_recorded_during_maintenance(self):
        e = ae.AlertEngine({"maintenance": True})
        e.evaluate("cpu", 90, 1); e.evaluate("cpu", 90, 2)
        assert e.active_incidents() == ["cpu"]
        assert e.incidents()  # history kept even while suppressed


class TestIncidents:
    def test_history_and_cap(self):
        e = ae.AlertEngine()
        e.log_event("cpu", 2, 95.0, 1, "event", "test")
        assert e.incidents()[0]["phase"] == "event"
        assert e.incidents()[0]["message"] == "test"
        # cap enforcement
        for i in range(ae.MAX_INCIDENTS + 50):
            e.log_event("cpu", 1, 1.0, i, "event")
        assert len(e.state["incidents"]) == ae.MAX_INCIDENTS

    def test_active_incidents_listing(self):
        e = ae.AlertEngine()
        e.evaluate("disk", 90, 1); e.evaluate("disk", 90, 2)
        assert e.active_incidents() == ["disk"]
        e.evaluate("disk", 10, 3)
        assert e.active_incidents() == []


class TestConfigOverride:
    def test_custom_thresholds(self):
        cfg = {"rules": {"cpu": {"warn": 50.0, "crit": 90.0, "recover": 40.0}}}
        e = ae.AlertEngine(cfg)
        assert e.evaluate("cpu", 55, 1) == []
        ev = e.evaluate("cpu", 55, 2)
        assert ev and ev[0]["level"] == 1
        assert e.evaluate("cpu", 45, 3) == []   # in band 40..50 keeps level
        ev = e.evaluate("cpu", 30, 4)
        assert ev and ev[0]["type"] == "recovery"

    def test_unknown_rule_disabled_by_default(self):
        e = ae.AlertEngine()
        assert e.evaluate("no_such_rule", 5, 1) == []