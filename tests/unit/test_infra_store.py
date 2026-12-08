"""Unit tests for InfraStore (3.9.0 additive tables, spec §2/§7/§12).

All tests run on a temp DB - never touches production metrics.db.
"""
import os
import time

import pytest

import infra_store
from infra_store import InfraStore


@pytest.fixture()
def store(tmp_path):
    return InfraStore(str(tmp_path / "test.db"))


class TestSchema:
    def test_init_creates_tables_idempotent(self, store):
        store2 = InfraStore(store.path)  # second init on same file
        assert store2.counts() == {"infra": 0, "containers": 0, "incidents": 0}

    def test_record_empty_rows_returns_false(self, store):
        assert store.record_infra(100, []) is False
        assert store.counts()["infra"] == 0


class TestInfraSamples:
    def test_record_and_latest(self, store):
        assert store.record_infra(1000, [("cpu_core", 12.5, "%", "core0", None)])
        latest = store.latest_infra("cpu_core", "core0")
        assert latest == {"ts": 1000, "value": 12.5, "unit": "%", "error": None}

    def test_missing_metric_is_none_never_zero(self, store):
        assert store.latest_infra("never_written") is None

    def test_failed_measurement_keeps_error_value_none(self, store):
        store.record_infra(1000, [("temp_zone_c", None, "C", "acpitz", "read_failed")])
        latest = store.latest_infra("temp_zone_c", "acpitz")
        assert latest["value"] is None
        assert latest["error"] == "read_failed"

    def test_latest_returns_newest(self, store):
        store.record_infra(1000, [("m", 1.0, "", None, None)])
        store.record_infra(2000, [("m", 2.0, "", None, None)])
        assert store.latest_infra("m")["value"] == 2.0

    def test_labels_isolated(self, store):
        store.record_infra(1000, [
            ("cpu_core", 10.0, "%", "core0", None),
            ("cpu_core", 20.0, "%", "core1", None),
        ])
        assert store.latest_infra("cpu_core", "core0")["value"] == 10.0
        assert store.latest_infra("cpu_core", "core1")["value"] == 20.0

    def test_series_newest_first_capped(self, store):
        rows = [("cpu_core", float(i), "%", "core0", None) for i in range(10)]
        store.record_infra(1000, rows)
        series = store.infra_series("cpu_core", "core0", 0, 2000, max_points=3)
        assert [v for _, v in series] == [0.0, 1.0, 2.0]
        assert all(ts == 1000 for ts, _ in series)

    def test_series_no_gap_filling(self, store):
        store.record_infra(1000, [("m", 5.0, "", None, None)])
        store.record_infra(5000, [("m", 9.0, "", None, None)])
        series = store.infra_series("m", None, 2000, 6000)
        assert len(series) == 1  # only the point inside the window

    def test_metric_names(self, store):
        store.record_infra(1000, [("b_metric", 1.0, "", None, None),
                                  ("a_metric", 1.0, "", None, None)])
        assert store.infra_metric_names() == ["a_metric", "b_metric"]


class TestContainerMetrics:
    def test_record_and_latest(self, store):
        assert store.record_containers(1000, [("mybot", "cpu_percent", 3.1)])
        latest = store.latest_container("mybot", "cpu_percent")
        assert latest == {"ts": 1000, "value": 3.1}

    def test_missing_is_none(self, store):
        assert store.latest_container("nope", "cpu_percent") is None

    def test_empty_false(self, store):
        assert store.record_containers(1000, []) is False


class TestIncidents:
    def test_alert_creates_active(self, store):
        iid = store.incident_upsert("disk_high", {"type": "alert", "level": "WARNING",
                                                  "value": 95.0, "ts": 1000})
        assert iid > 0
        active = store.active_incidents()
        assert len(active) == 1
        assert active[0]["status"] == "ACTIVE"
        assert active[0]["first_ts"] == 1000

    def test_repeat_alert_updates_not_duplicates(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "level": "WARNING", "ts": 1000})
        iid2 = store.incident_upsert("r1", {"type": "alert", "level": "CRITICAL", "ts": 2000})
        assert iid == iid2
        assert len(store.active_incidents()) == 1
        row = store.active_incidents()[0]
        assert row["last_ts"] == 2000
        assert row["severity"] == "CRITICAL"  # escalation kept

    def test_recovery_resolves_same_incident(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "level": "WARNING", "ts": 1000})
        rid = store.incident_upsert("r1", {"type": "recovery", "level": "OK", "ts": 2000})
        assert rid == iid  # same incident, never parallel
        assert store.active_incidents() == []
        recent = store.recent_incidents()
        assert recent[0]["status"] == "RESOLVED"
        assert recent[0]["resolved_ts"] == 2000
        assert recent[0]["first_ts"] == 1000  # first_ts never rewritten

    def test_new_alert_after_resolution_creates_new_incident(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "ts": 1000})
        store.incident_upsert("r1", {"type": "recovery", "ts": 2000})
        iid2 = store.incident_upsert("r1", {"type": "alert", "ts": 3000})
        assert iid2 != iid
        assert store.active_incidents()[0]["first_ts"] == 3000

    def test_recovery_without_active_returns_minus_one(self, store):
        assert store.incident_upsert("ghost", {"type": "recovery", "ts": 1000}) == -1

    def test_ack_is_not_recovery(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "ts": 1000})
        assert store.incident_ack(iid, now=1500) is True
        active = store.active_incidents()
        assert len(active) == 1  # still ACTIVE
        assert active[0]["ack_ts"] == 1500

    def test_ack_on_resolved_is_noop(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "ts": 1000})
        store.incident_upsert("r1", {"type": "recovery", "ts": 2000})
        assert store.incident_ack(iid, now=2500) is False

    def test_timeline_bounded_and_preserved(self, store):
        iid = store.incident_upsert("r1", {"type": "alert", "ts": 1000})
        for i in range(60):
            store.incident_upsert("r1", {"type": "alert", "ts": 2000 + i})
        log = store.recent_incidents()[0]["log"]
        assert len(log) <= 50  # bounded timeline
        # first_ts survives (persisted column), last is newest
        recent = store.recent_incidents()[0]
        assert recent["first_ts"] == 1000
        assert recent["last_ts"] == 2059


class TestPrune:
    def test_retention_windows(self, store):
        old = int(time.time()) - infra_store.INFRA_RETENTION_SEC - 100
        fresh = int(time.time()) - 60
        store.record_infra(old, [("m", 1.0, "", None, None)])
        store.record_infra(fresh, [("m", 2.0, "", None, None)])
        store.record_containers(old, [("c", "cpu_percent", 1.0)])
        store.incident_upsert("r1", {"type": "alert", "ts": old})
        deleted = store.prune(now=int(time.time()))
        assert deleted["infra"] == 1
        assert deleted["containers"] == 1
        assert store.counts()["infra"] == 1  # fresh row survives

    def test_incidents_keep_90_days(self, store):
        old = int(time.time()) - infra_store.INCIDENT_RETENTION_SEC - 100
        store.incident_upsert("r1", {"type": "alert", "ts": old})
        store.prune(now=int(time.time()))
        # old incident pruned (last_ts beyond 90d)
        assert store.counts()["incidents"] == 0

    def test_prune_recent_keeps_everything(self, store):
        store.record_infra(int(time.time()) - 10, [("m", 1.0, "", None, None)])
        deleted = store.prune()
        assert deleted == {"infra": 0, "containers": 0, "incidents": 0}
        assert store.counts()["infra"] == 1

class TestIncidentEventFromEngine:
    """§7 bridge: alert_engine event -> incident-store event (pure mapping)."""

    def test_level1_is_warning(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "cpu", "level": 1, "value": 90, "ts": 100})
        assert ev["level"] == "WARNING"
        assert ev["category"] == "system"
        assert ev["type"] == "alert" and ev["ts"] == 100

    def test_level2_is_critical(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "ram", "level": 2})
        assert ev["level"] == "CRITICAL"

    def test_net_rule_gets_network_category(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "net_probe_failures", "level": 1})
        assert ev["category"] == "network"

    def test_source_override_and_default(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "container_exit",
             "source": "container:mybot-test"})
        assert ev["source"] == "container:mybot-test"
        ev2 = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "cpu"})
        assert ev2["source"] == "alert_engine"

    def test_bad_level_falls_back_to_warning(self):
        for bad in (None, "", "high", object()):
            ev = infra_store.InfraStore.incident_event_from_engine(
                {"type": "alert", "rule": "x", "level": bad})
            assert ev["level"] == "WARNING"

    def test_missing_level_defaults_to_warning(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "alert", "rule": "x"})
        assert ev["level"] == "WARNING"

    def test_recovery_event_preserves_type(self):
        ev = infra_store.InfraStore.incident_event_from_engine(
            {"type": "recovery", "rule": "net_ts_loss", "level": 1})
        assert ev["type"] == "recovery" and ev["category"] == "network"
