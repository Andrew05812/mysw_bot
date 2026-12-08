"""Unit tests for the 3.9.0 collector row-builders in bot.py.

_build_infra_rows and _collect_container_metric_rows. Invariants: a missing
source produces NO row (never a zero), a failed read carries an error, and
one broken container never kills the batch.
"""
import bot


# ---------------------------- _build_infra_rows ----------------------------

class TestBuildInfraRows:
    def test_empty_dict_produces_no_rows(self):
        assert bot._build_infra_rows({}) == []

    def test_per_core_rows_with_labels(self):
        rows = bot._build_infra_rows({"cpu_per_core": [10.0, None, 25.5]})
        assert rows[0] == ("cpu_core", 10.0, "%", "core0", None)
        assert rows[1] == ("cpu_core", 25.5, "%", "core2", None)  # None core skipped
        assert len(rows) == 2

    def test_inode_root_row(self):
        rows = bot._build_infra_rows({"inode_root_percent": 1.0})
        assert rows == [("inode_used_percent", 1.0, "%", "/", None)]

    def test_mount_ok_row(self):
        rows = bot._build_infra_rows({
            "mounts": [{"mount": "/", "percent": 4.7, "inode_percent": 1.0}]})
        assert rows == [("disk_mount_percent", 4.7, "%", "/", None),
                        ("inode_used_percent", 1.0, "%", "/", None)]

    def test_mount_failed_row_has_none_value_and_error(self):
        rows = bot._build_infra_rows({
            "mounts": [{"mount": "/mnt/ghost", "error": "disk_usage_failed"}]})
        assert rows == [("disk_mount_percent", None, "%", "/mnt/ghost",
                         "disk_usage_failed")]

    def test_mount_without_mount_name_is_skipped(self):
        rows = bot._build_infra_rows({"mounts": [{"percent": 5.0}, {}]})
        assert rows == []

    def test_mounts_capped_at_16(self):
        mounts = [{"mount": f"/m{i}", "percent": 1.0} for i in range(20)]
        rows = bot._build_infra_rows({"mounts": mounts})
        assert len(rows) == 16

    def test_temp_row_uses_type_label(self):
        rows = bot._build_infra_rows({
            "temps": [{"type": "acpitz", "zone": "thermal_zone0", "temp_c": 38.0}]})
        assert rows == [("temp_zone_c", 38.0, "C", "acpitz", None)]

    def test_temp_zone_fallback_label(self):
        rows = bot._build_infra_rows({"temps": [{"zone": "thermal_zone1", "temp_c": 40.0}]})
        assert rows == [("temp_zone_c", 40.0, "C", "thermal_zone1", None)]

    def test_temp_none_skipped(self):
        assert bot._build_infra_rows({"temps": [{"type": "t", "temp_c": None}]}) == []

    def test_temps_capped_at_8(self):
        temps = [{"type": f"t{i}", "temp_c": 30.0 + i} for i in range(12)]
        rows = bot._build_infra_rows({"temps": temps})
        assert len(rows) == 8

    def test_boot_id_marker_row_value_none(self):
        rows = bot._build_infra_rows({"boot_id": "abc123"})
        assert rows == [("boot_id", None, "", "abc123", None)]

    def test_scalar_metrics(self):
        rows = bot._build_infra_rows({
            "cpu_freq_mhz": 2026.6, "ram_available_mb": 26092, "duration_sec": 0.51})
        assert rows == [("cpu_freq_mhz", 2026.6, "MHz", None, None),
                        ("ram_available_mb", 26092.0, "MB", None, None),
                        ("collect_duration_sec", 0.51, "s", None, None)]


# ------------------------ _collect_container_metric_rows -------------------

class _FakeStatsContainer:
    def __init__(self, name, stats=None, attrs=None, stats_exc=None):
        self.name = name
        self._stats = stats or {}
        self._attrs = attrs or {}
        self._stats_exc = stats_exc

    def stats(self, stream=False):
        if self._stats_exc:
            raise self._stats_exc
        return self._stats

    @property
    def attrs(self):
        return self._attrs


class _FakeContainers:
    def __init__(self, containers=None, exc=None):
        self._containers = containers or []
        self._exc = exc

    def list(self, filters=None):
        if self._exc:
            raise self._exc
        return self._containers


class _FakeClient:
    def __init__(self, containers):
        self.containers = containers


def _patch(monkeypatch, containers):
    monkeypatch.setattr(bot, "docker_client", _FakeClient(_FakeContainers(containers)))


class TestCollectContainerMetricRows:
    def test_list_failure_returns_empty(self, monkeypatch):
        monkeypatch.setattr(bot, "docker_client",
                            _FakeClient(_FakeContainers(exc=RuntimeError("no docker"))))
        assert bot._collect_container_metric_rows() == []

    def test_cpu_online_cpus_path(self, monkeypatch):
        stats = {
            "cpu_stats": {"cpu_usage": {"total_usage": 800},
                          "system_cpu_usage": 1000, "online_cpus": 2},
            "precpu_stats": {"cpu_usage": {"total_usage": 400},
                             "system_cpu_usage": 500},
            "memory_stats": {"usage": 50 * 1024 * 1024},
        }
        _patch(monkeypatch, [_FakeStatsContainer("mybot", stats=stats,
                                                 attrs={"RestartCount": 3})])
        rows = bot._collect_container_metric_rows()
        assert ("mybot", "cpu_percent", 160.0) in rows  # 400/500*2*100
        assert ("mybot", "mem_usage_mb", 50.0) in rows
        assert ("mybot", "restart_count", 3.0) in rows

    def test_cpu_percpu_fallback_path(self, monkeypatch):
        stats = {
            "cpu_stats": {"cpu_usage": {"total_usage": 800,
                                        "percpu_usage": [100, 200, 300, 400]},
                          "system_cpu_usage": 1000},
            "precpu_stats": {"cpu_usage": {"total_usage": 400},
                             "system_cpu_usage": 500},
        }
        _patch(monkeypatch, [_FakeStatsContainer("c1", stats=stats)])
        rows = bot._collect_container_metric_rows()
        cpu = dict((m, v) for _, m, v in rows)["cpu_percent"]
        assert cpu == 320.0  # 400/500*4*100

    def test_no_cpu_row_when_deltas_not_positive(self, monkeypatch):
        stats = {
            "cpu_stats": {"cpu_usage": {"total_usage": 400},
                          "system_cpu_usage": 500, "online_cpus": 2},
            "precpu_stats": {"cpu_usage": {"total_usage": 400},
                             "system_cpu_usage": 500},
        }
        _patch(monkeypatch, [_FakeStatsContainer("c1", stats=stats)])
        rows = bot._collect_container_metric_rows()
        assert all(m != "cpu_percent" for _, m, _ in rows)

    def test_stats_failure_keeps_restart_count(self, monkeypatch):
        c = _FakeStatsContainer("broken", stats_exc=RuntimeError("stats timeout"),
                                attrs={"RestartCount": 7})
        _patch(monkeypatch, [c])
        rows = bot._collect_container_metric_rows()
        assert rows == [("broken", "restart_count", 7.0)]

    def test_one_bad_container_does_not_kill_batch(self, monkeypatch):
        good = {"cpu_stats": {"cpu_usage": {"total_usage": 200},
                              "system_cpu_usage": 1000, "online_cpus": 1},
                "precpu_stats": {"cpu_usage": {"total_usage": 100},
                                 "system_cpu_usage": 500},
                "memory_stats": {"usage": 10 * 1024 * 1024}}
        _patch(monkeypatch, [
            _FakeStatsContainer("bad", stats_exc=RuntimeError("x")),
            _FakeStatsContainer("good", stats=good),
        ])
        rows = bot._collect_container_metric_rows()
        assert any(n == "good" for n, _, _ in rows)

    def test_container_cap_25(self, monkeypatch):
        cs = [_FakeStatsContainer(f"c{i}", stats={}) for i in range(30)]
        _patch(monkeypatch, cs)
        # stats={} -> no cpu/mem rows; give each a restart count to count coverage
        for c in cs:
            c._attrs = {"RestartCount": 0}
        rows = bot._collect_container_metric_rows()
        assert len(rows) == 25

    def test_restart_count_absent_no_row(self, monkeypatch):
        _patch(monkeypatch, [_FakeStatsContainer("c1", stats={})])
        assert bot._collect_container_metric_rows() == []