"""Alert Center settings screen for mysw_bot 3.6.0 (spec §5).

Pure module: rendering of the alert configuration screen from the engine's
merged rule set. Toggling writes to alert_config.json and reloads the engine
in bot.py; this module never does IO itself.
"""
from __future__ import annotations

LEVEL_ICONS = {0: "🟢", 1: "🟡", 2: "🔴"}


def _thresholds_text(rule: dict) -> str:
    if "max_age_sec" in rule:
        return f"макс. возраст бэкапа: {int(rule['max_age_sec']) // 3600} ч"
    if "warn" in rule and "crit" in rule:
        return f"warn {rule['warn']:g} / crit {rule['crit']:g}"
    return "без порогов"


def render_alerts(rules: dict, labels: dict, maintenance: bool, levels: dict) -> str:
    """rules: engine merged rules; levels: rule_id -> current level (0/1/2)."""
    lines = ["🚨 *Alert Center*\n"]
    lines.append("Режим обслуживания: " + ("🔧 *ВКЛ* (уведомления приглушены)"
                                           if maintenance else "выкл"))
    lines.append("")
    for rid, rule in rules.items():
        label = labels.get(rid, rid)
        enabled = rule.get("enabled", True)
        mark = "✅" if enabled else "⛔"
        lvl = LEVEL_ICONS.get(int(levels.get(rid, 0) or 0), "🟢")
        state = "вкл" if enabled else "выкл"
        lines.append(f"{mark} {lvl} *{label}* — {state}, {_thresholds_text(rule)}")
    lines.append("")
    lines.append("Нажми на правило, чтобы включить/выключить его.")
    return "\n".join(lines)


def alerts_kb_rows(rules: dict, labels: dict, maintenance: bool):
    """[(label, callback_data)] rows for the alerts screen."""
    rows = []
    row = []
    for rid, rule in rules.items():
        mark = "✅" if rule.get("enabled", True) else "⛔"
        row.append((f"{mark} {labels.get(rid, rid)}", f"alerts_rule:{rid}"))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    maint_label = "🔧 Выключить maintenance" if maintenance else "🔧 Включить maintenance"
    rows.append([("🔄 Обновить", "alerts"), (maint_label, "alerts_maint")])
    rows.append([("🚨 Инциденты", "incidents"), ("◀️ Обзор", "overview")])
    return rows