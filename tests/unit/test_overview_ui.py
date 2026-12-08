"""Unit tests for overview_ui (pure rendering, no IO/telegram/docker)."""
import os
import sys
import asyncio

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import overview_ui
from overview_ui import (
    STATUS_OK, STATUS_WARN, STATUS_CRIT, STATUS_UNKNOWN,
    value_status, worst_status, fmt_uptime, fmt_bytes_per_sec, fmt_age,
    render_overview, overview_kb_rows, render_history, history_kb_rows,
    render_incidents, incident_ack_kb_rows, METRIC_LABELS, SPANS,
)

FULL_METRICS = {
    "ok": True,
    "cpu_percent": 12.5,
    "cpu_count_logical": 16,
    "ram_percent": 40.0,
    "ram_used_mb": 12800,
    "ram_total_mb": 32000,
    "swap_percent": 0.0,
    "swap_used_mb": 0,
    "swap_total_mb": 8192,
    "temp_c": 55.0,
    "disk_percent": 61.0,
    "disk_avail_gb": 380,
    "load1": 1.2, "load5": 1.0, "load15": 0.8,
    "uptime_sec": 90061,  # 1d 1h 1m
    "rx_speed_bps": 204800.0,
    "tx_speed_bps": 51200.0,
}


def base_data(**over):
    data = {
        "metrics": dict(FULL_METRICS),
        "docker": {"running": 9, "total": 11},
        "tgv": {"api": "ok", "telegram": "up", "status": "ok"},
        "backup_age_sec": 3600,
        "polling_ok": True,
        "polling_error": "",
        "incidents": [],
        "incident_labels": {},
    }
    data.update(over)
    return data


class TestValueStatus:
    def test_none_is_unknown(self):
        assert value_status(None, 85, 95) == STATUS_UNKNOWN

    def test_levels(self):
        assert value_status(50, 85, 95) == STATUS_OK
        assert value_status(85, 85, 95) == STATUS_WARN
        assert value_status(94.9, 85, 95) == STATUS_WARN
        assert value_status(95, 85, 95) == STATUS_CRIT

    def test_bad_value_unknown(self):
        assert value_status("abc", 85, 95) == STATUS_UNKNOWN


class TestWorstStatus:
    def test_empty_is_ok(self):
        assert worst_status([]) == STATUS_OK

    def test_ordering(self):
        assert worst_status([STATUS_OK, STATUS_UNKNOWN]) == STATUS_UNKNOWN
        assert worst_status([STATUS_OK, STATUS_WARN]) == STATUS_WARN
        assert worst_status([STATUS_WARN, STATUS_CRIT]) == STATUS_CRIT
        assert worst_status([STATUS_CRIT, STATUS_UNKNOWN, STATUS_WARN]) == STATUS_CRIT


class TestFormatters:
    def test_uptime(self):
        assert fmt_uptime(None) == "н/д"
        assert fmt_uptime(90) == "1м"
        assert fmt_uptime(90061) == "1д 1ч"
        assert fmt_uptime(7300) == "2ч 1м"

    def test_bytes_per_sec(self):
        assert fmt_bytes_per_sec(None) == "н/д"
        assert "КБ" in fmt_bytes_per_sec(2048)
        assert "МБ" in fmt_bytes_per_sec(5 * 1024 * 1024)

    def test_age(self):
        assert fmt_age(None) == "н/д"
        assert fmt_age(30) == "30с назад"
        assert fmt_age(3600) == "1ч 0м назад"
        assert fmt_age(90000) == "1д 1ч назад"


class TestRenderOverview:
    def test_full_data_all_green(self):
        text, overall = render_overview(base_data())
        assert overall == STATUS_OK
        assert "GMKtec K12" in text
        assert "🟢" in text
        assert "Активных инцидентов нет" in text
        assert len(text) < 4096

    def test_missing_metrics_is_not_green(self):
        text, overall = render_overview(base_data(metrics=None, docker=None, tgv=None))
        assert overall != STATUS_OK
        assert "недоступны" in text
        assert "⚪️" in text

    def test_critical_cpu(self):
        m = dict(FULL_METRICS, cpu_percent=97.0)
        text, overall = render_overview(base_data(metrics=m))
        assert overall == STATUS_CRIT
        assert "🔴" in text

    def test_warn_ram(self):
        m = dict(FULL_METRICS, ram_percent=90.0)
        text, overall = render_overview(base_data(metrics=m))
        assert overall == STATUS_WARN

    def test_temp_none_is_not_critical(self):
        m = dict(FULL_METRICS, temp_c=None)
        text, overall = render_overview(base_data(metrics=m))
        assert "н/д" in text
        assert overall == STATUS_OK

    def test_backup_stale_warn_and_crit(self):
        _, s1 = render_overview(base_data(backup_age_sec=overview_ui.BACKUP_WARN_AGE + 60))
        assert s1 == STATUS_WARN
        _, s2 = render_overview(base_data(backup_age_sec=overview_ui.BACKUP_CRIT_AGE + 60))
        assert s2 == STATUS_CRIT
        _, s3 = render_overview(base_data(backup_age_sec=None))
        assert s3 == STATUS_UNKNOWN

    def test_polling_down_is_critical(self):
        _, overall = render_overview(base_data(polling_ok=False, polling_error="с 12:00"))
        assert overall == STATUS_CRIT

    def test_incidents_listed(self):
        text, overall = render_overview(base_data(
            incidents=["cpu", "disk"], incident_labels={"cpu": "CPU", "disk": "Диск"}))
        assert "CPU" in text and "Диск" in text
        assert overall == STATUS_OK  # incident ids alone don't set screen status

    def test_incident_overflow(self):
        text, _ = render_overview(base_data(incidents=[f"r{i}" for i in range(8)]))
        assert "+3" in text

    def test_message_limit(self):
        text, _ = render_overview(base_data())
        assert len(text) <= 4096


class TestHistory:
    def test_no_data(self):
        text = render_history("cpu_percent", "24h", [], None, [])
        assert "Нет данных" in text

    def test_with_points_and_stats(self):
        points = [(1000 + i * 300, 20.0 + i) for i in range(10)]
        stats = {"min": 20.0, "max": 29.0, "avg": 24.5, "count": 10}
        text = render_history("cpu_percent", "1h", points, stats, [])
        assert "CPU" in text
        assert "Средн: `24.5%`" in text
        assert "Перерывов в сборе нет" in text

    def test_outages_listed(self):
        points = [(1000, 10.0), (99999, 10.0)]
        stats = {"min": 10.0, "max": 10.0, "avg": 10.0, "count": 2}
        text = render_history("ram_percent", "7d", points, stats, [(2000, 90000)])
        assert "Перерывы в сборе" in text

    def test_temp_unit(self):
        points = [(0, 50.0)]
        stats = {"min": 50.0, "max": 50.0, "avg": 50.0, "count": 1}
        text = render_history("temp_c", "24h", points, stats, [])
        assert "°C" in text

    def test_unknown_metric_falls_back_to_key(self):
        text = render_history("weird_metric", "24h", [(0, 1.0)], None, [])
        assert "weird_metric" in text


class TestKeyboards:
    def test_overview_rows_structure(self):
        rows = overview_kb_rows()
        assert rows[0][0] == ("🔄 Обновить", "overview")
        flat = [d for row in rows for _, d in row]
        assert "incidents" in flat
        for m in METRIC_LABELS:
            assert any(d.startswith(f"hist:{m}:") for d in flat)

    def test_history_marks_current_span(self):
        rows = history_kb_rows("cpu_percent", "24h")
        labels = [t for t, _ in rows[0]]
        marked = [t for t in labels if t.startswith("◉")]
        assert len(marked) == 1 and "24" in marked[0]

    def test_spans_valid(self):
        assert set(SPANS) == {"1h", "24h", "7d"}


class TestIncidentsScreen:
    def test_empty(self):
        text = render_incidents([], [])
        assert "Активных инцидентов нет" in text
        assert "Истории инцидентов пока нет" in text

    def test_active_and_history(self):
        hist = [{"rule": "cpu", "level": 2, "ts": 1700000000, "phase": "alert"}]
        text = render_incidents(["cpu"], hist, {"cpu": "CPU"})
        assert "🔥 CPU" in text
        assert "1700000000" not in text  # rendered as date, not raw ts
        assert "Последние события" in text


    def test_store_journal_rendered(self):
        rows = [{"id": 7, "rule": "cpu", "status": "ACTIVE", "severity": "CRITICAL",
                 "last_ts": 1700000000, "ack_ts": None}]
        text = render_incidents([], [], {"cpu": "CPU"}, rows)
        assert "Журнал (постоянное хранилище)" in text
        assert "#7" in text and "CRITICAL" in text and "🔥" in text
        assert "принят" not in text

    def test_store_journal_ack_and_resolved(self):
        rows = [{"id": 3, "rule": "net_x", "status": "RESOLVED", "severity": "WARNING",
                 "last_ts": 1700000000, "ack_ts": 1700000500}]
        text = render_incidents([], [], None, rows)
        assert "✅" in text and "🙋принят" in text
        assert "net_x" in text  # missing label -> raw rule id

    def test_store_journal_capped_at_8(self):
        rows = [{"id": i, "rule": "r", "status": "ACTIVE", "severity": "WARNING",
                 "last_ts": 1700000000} for i in range(20)]
        text = render_incidents([], [], None, rows)
        assert text.count("WARNING") == 8

    def test_no_store_rows_no_journal_section(self):
        text = render_incidents([], [])
        assert "постоянное хранилище" not in text


class TestIncidentAckKeyboard:
    def test_button_per_active_id(self):
        rows = incident_ack_kb_rows([1, 2])
        assert len(rows) == 2
        assert rows[0][0] == ("✅ Принять #1", "inci_ack_1")

    def test_max_5_buttons(self):
        rows = incident_ack_kb_rows(list(range(1, 11)))
        assert len(rows) == 5

    def test_empty_ids_no_rows(self):
        assert incident_ack_kb_rows([]) == []

    def test_callback_data_fits_telegram_limit(self):
        for cb in [c for r in incident_ack_kb_rows([999999]) for _, c in r]:
            assert len(cb.encode("utf-8")) <= 64


class TestBuildOverviewData:
    """build_overview_data must tolerate every source failing (no exceptions)."""

    def test_all_sources_fail(self, monkeypatch, tmp_path):
        import bot
        monkeypatch.setattr(bot, "host_collect_system_metrics",
                            lambda interval_seconds=1.0: (_ for _ in ()).throw(RuntimeError("ssh down")))

        def boom(*a, **k):
            raise RuntimeError("source down")

        monkeypatch.setattr(bot, "tgv_query_health", boom)
        monkeypatch.setattr(bot, "HEARTBEAT_FILE", str(tmp_path / "nope.json"))
        monkeypatch.setattr(bot, "docker_client", None)

        def raise_alerts():
            raise RuntimeError("no alerts config")

        monkeypatch.setattr(bot, "get_alert_engine", raise_alerts)
        data = asyncio.run(bot.build_overview_data())
        assert data["metrics"] is None
        assert data["docker"] is None
        assert data["tgv"] is None
        assert data["incidents"] == []
        # polling state reflects _poll_state defaults: unavailable_since None -> ok
        assert data["polling_ok"] is True

    def test_metrics_ok_flag_required(self, monkeypatch, tmp_path):
        import bot
        monkeypatch.setattr(bot, "host_collect_system_metrics",
                            lambda interval_seconds=1.0: {"ok": False, "error": "x"})
        monkeypatch.setattr(bot, "tgv_query_health", lambda: None)
        monkeypatch.setattr(bot, "HEARTBEAT_FILE", str(tmp_path / "nope.json"))
        monkeypatch.setattr(bot, "docker_client", None)
        data = asyncio.run(bot.build_overview_data())
        assert data["metrics"] is None