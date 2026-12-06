"""Alert settings screen tests (mysw_bot 3.6.0 §5). Pure rendering."""
import alerts_ui

LABELS = {"cpu": "CPU", "disk": "Диск", "backup_staleness": "Бэкапы"}
RULES = {
    "cpu": {"enabled": True, "warn": 85.0, "crit": 95.0, "recover": 75.0},
    "disk": {"enabled": False, "warn": 85.0, "crit": 95.0, "recover": 80.0},
    "backup_staleness": {"enabled": True, "max_age_sec": 90000},
}


class TestRenderAlerts:
    def test_maintenance_states(self):
        on = alerts_ui.render_alerts(RULES, LABELS, True, {})
        off = alerts_ui.render_alerts(RULES, LABELS, False, {})
        assert "ВКЛ" in on
        assert "выкл" in off

    def test_rule_marks_and_levels(self):
        text = alerts_ui.render_alerts(RULES, LABELS, False, {"cpu": 2})
        assert "✅" in text and "⛔" in text  # disk disabled
        assert "🔴" in text                    # cpu level 2
        assert "🟢" in text                    # default level 0

    def test_thresholds_text(self):
        text = alerts_ui.render_alerts(RULES, LABELS, False, {})
        assert "warn 85 / crit 95" in text
        assert "бэкапа" in text

    def test_unknown_label_fallback(self):
        text = alerts_ui.render_alerts({"weird": {"enabled": True}}, {}, False, {})
        assert "weird" in text


class TestAlertsKb:
    def test_rule_callbacks(self):
        rows = alerts_ui.alerts_kb_rows(RULES, LABELS, False)
        flat = [cb for row in rows for _, cb in row]
        assert "alerts_rule:cpu" in flat
        assert "alerts_rule:disk" in flat
        assert "alerts_maint" in flat
        assert "alerts" in flat and "incidents" in flat and "overview" in flat

    def test_maint_button_is_action(self):
        on = alerts_ui.alerts_kb_rows(RULES, LABELS, True)
        off = alerts_ui.alerts_kb_rows(RULES, LABELS, False)
        on_lbl = [l for row in on for l, cb in row if cb == "alerts_maint"][0]
        off_lbl = [l for row in off for l, cb in row if cb == "alerts_maint"][0]
        assert "Выключить" in on_lbl
        assert "Включить" in off_lbl