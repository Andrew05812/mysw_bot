"""Pure rendering helpers for Server Overview and metrics history (mysw_bot 3.6.0, Etap D).

No telegram, docker or IO imports here: every function takes plain data and
returns strings / plain keyboard row specs, so the module is fully unit-testable
without touching production Docker, Telegram API or the host.
"""

STATUS_OK = "NORMAL"
STATUS_WARN = "WARNING"
STATUS_CRIT = "CRITICAL"
STATUS_UNKNOWN = "UNKNOWN"

STATUS_ICONS = {
    STATUS_OK: "🟢",
    STATUS_WARN: "🟡",
    STATUS_CRIT: "🔴",
    STATUS_UNKNOWN: "⚪️",
}

_SEVERITY = {STATUS_OK: 0, STATUS_UNKNOWN: 1, STATUS_WARN: 2, STATUS_CRIT: 3}

# Labels for metrics shown in history screens and per-metric buttons.
METRIC_LABELS = {
    "cpu_percent": "CPU",
    "ram_percent": "RAM",
    "temp_c": "Температура",
    "disk_percent": "Диск",
}
METRIC_UNITS = {
    "cpu_percent": "%",
    "ram_percent": "%",
    "temp_c": "°C",
    "disk_percent": "%",
}
# span key -> seconds
SPANS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
SPANS_LABELS = {"1h": "1 час", "24h": "24 часа", "7d": "7 дней"}
DEFAULT_SPAN = "24h"

# Backup staleness thresholds (seconds) mirror alert_engine backup_staleness.
BACKUP_WARN_AGE = 90000      # > 25h without a successful backup -> WARNING
BACKUP_CRIT_AGE = 3 * 86400  # > 3 days -> CRITICAL


def value_status(value, warn: float, crit: float) -> str:
    """Map a numeric value to a status; None is always UNKNOWN, never green."""
    if value is None:
        return STATUS_UNKNOWN
    try:
        v = float(value)
    except (TypeError, ValueError):
        return STATUS_UNKNOWN
    if v >= crit:
        return STATUS_CRIT
    if v >= warn:
        return STATUS_WARN
    return STATUS_OK


def worst_status(statuses) -> str:
    """Aggregate: CRITICAL > WARNING > UNKNOWN > NORMAL."""
    result = STATUS_OK
    for s in statuses:
        if _SEVERITY.get(s, 0) > _SEVERITY[result]:
            result = s
    return result


def fmt_uptime(seconds) -> str:
    if seconds is None:
        return "н/д"
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return f"{d}д {h}ч"
    if h:
        return f"{h}ч {m}м"
    return f"{m}м"


def fmt_bytes_per_sec(bps) -> str:
    if bps is None:
        return "н/д"
    bps = float(bps)
    for unit in ("Б/с", "КБ/с", "МБ/с", "ГБ/с"):
        if bps < 1024 or unit == "ГБ/с":
            return f"{bps:.1f} {unit}" if unit != "Б/с" else f"{int(bps)} {unit}"
        bps /= 1024
    return f"{bps:.1f} ГБ/с"


def fmt_age(seconds) -> str:
    """Human age for backup staleness / last success."""
    if seconds is None:
        return "н/д"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}с назад"
    if seconds < 3600:
        return f"{seconds // 60}м назад"
    if seconds < 86400:
        return f"{seconds // 3600}ч {(seconds % 3600) // 60}м назад"
    return f"{seconds // 86400}д {(seconds % 86400) // 3600}ч назад"


def _line(icon: str, label: str, value, status: str | None = None) -> str:
    mark = STATUS_ICONS.get(status, "") if status else icon
    return f"{mark} {label}: {value}"


def render_overview(data: dict) -> tuple[str, str]:
    """Build the overview screen text and the overall status.

    `data` keys (all optional / may be None):
      metrics: host_collect_system_metrics() dict or None
      docker: {"running": int, "total": int} or None
      tgv: tgv_query_health() dict or None
      backup_age_sec: int or None (None = never backed up / unknown)
      polling_ok: bool or None
      polling_error: str or None
      incidents: list[str] of active incident rule ids
    """
    m = data.get("metrics") or {}
    metrics_ok = bool(m.get("ok"))
    thresholds = data.get("thresholds") or {"warn": 85, "crit": 95}
    warn = thresholds.get("warn", 85)
    crit = thresholds.get("crit", 95)

    statuses = []

    def st(value):
        s = value_status(value, warn, crit)
        statuses.append(s)
        return s

    cpu = m.get("cpu_percent") if metrics_ok else None
    ram = m.get("ram_percent") if metrics_ok else None
    temp = m.get("temp_c") if metrics_ok else None
    disk = m.get("disk_percent") if metrics_ok else None

    cpu_s = st(cpu)
    ram_s = st(ram)
    disk_s = st(disk)
    # Temperature sensor may not exist on some hosts: show n/d without a status
    # instead of dragging the whole screen to UNKNOWN.
    temp_s = st(temp) if temp is not None else None

    lines = ["🖥 *Сервер GMKtec K12*", ""]
    if not metrics_ok:
        statuses.append(STATUS_UNKNOWN)
        lines.append("⚪️ Метрики хоста недоступны (SSH-сбор не вернул данные)")
        lines.append("")

    if metrics_ok:
        lines.append(_line("⚡️", "CPU", f"{cpu:.0f}% ({m.get('cpu_count_logical') or '?'} лог.)", cpu_s))
        lines.append(_line("🧠", "RAM", f"{ram:.0f}% ({m.get('ram_used_mb', '?')}/{m.get('ram_total_mb', '?')} МБ)", ram_s))
        swap_pct = m.get("swap_percent")
        if swap_pct is not None:
            lines.append(f"💾 Swap: `{swap_pct:.0f}%` ({m.get('swap_used_mb', '?')}/{m.get('swap_total_mb', '?')} МБ)")
        if temp is not None:
            lines.append(_line("🌡", "Температура", f"{temp:.1f}°C", temp_s))
        else:
            lines.append("🌡 Температура: н/д")
        lines.append(_line("💽", "Диск /", f"{disk:.0f}% (свободно {m.get('disk_avail_gb', '?')} ГБ)", disk_s))
        load1 = m.get("load1")
        if load1 is not None:
            lines.append(f"⚖️ Load: `{load1:.2f} {m.get('load5', 0):.2f} {m.get('load15', 0):.2f}`")
        up = fmt_uptime(m.get("uptime_sec"))
        lines.append(f"⏱ Uptime: `{up}`")
        lines.append(
            f"🌐 Сеть: `↓{fmt_bytes_per_sec(m.get('rx_speed_bps'))}` / `↑{fmt_bytes_per_sec(m.get('tx_speed_bps'))}`"
        )

    # Docker
    docker = data.get("docker")
    if docker:
        lines.append(_line("🐳", "Docker", f"`{docker['running']}/{docker['total']}` контейнеров запущено"))
    else:
        lines.append(_line("🐳", "Docker", "недоступен", STATUS_UNKNOWN))
        statuses.append(STATUS_UNKNOWN)

    # TG-VIDEO
    tgv = data.get("tgv")
    if tgv and tgv.get("api") == "ok":
        tg = tgv.get("telegram")
        lines.append(_line("📹", "TG-VIDEO", "API ok" + (f", статус `{tg}`" if tg else "")))
    elif tgv:
        lines.append(_line("📹", "TG-VIDEO", f"проблема: `{tgv.get('api')}`", STATUS_WARN))
        statuses.append(STATUS_WARN)
    else:
        lines.append(_line("📹", "TG-VIDEO", "нет данных", STATUS_UNKNOWN))
        statuses.append(STATUS_UNKNOWN)

    # Telegram polling
    polling_ok = data.get("polling_ok")
    if polling_ok is True:
        lines.append(_line("✉️", "Telegram polling", "работает"))
    elif polling_ok is False:
        err = data.get("polling_error") or ""
        lines.append(_line("✉️", "Telegram polling", f"недоступен {err}".strip(), STATUS_CRIT))
        statuses.append(STATUS_CRIT)
    else:
        lines.append(_line("✉️", "Telegram polling", "нет данных", STATUS_UNKNOWN))
        statuses.append(STATUS_UNKNOWN)

    # Backup freshness
    backup_age = data.get("backup_age_sec")
    if backup_age is None:
        lines.append(_line("🗄", "Бэкапы", "нет успешных запусков", STATUS_UNKNOWN))
        statuses.append(STATUS_UNKNOWN)
    elif backup_age >= BACKUP_CRIT_AGE:
        lines.append(_line("🗄", "Бэкапы", fmt_age(backup_age), STATUS_CRIT))
        statuses.append(STATUS_CRIT)
    elif backup_age >= BACKUP_WARN_AGE:
        lines.append(_line("🗄", "Бэкапы", fmt_age(backup_age), STATUS_WARN))
        statuses.append(STATUS_WARN)
    else:
        lines.append(_line("🗄", "Бэкапы", fmt_age(backup_age)))

    # Active incidents (from alert engine)
    incidents = data.get("incidents") or []
    if incidents:
        labels = data.get("incident_labels") or {}
        names = ", ".join(labels.get(i, i) for i in incidents[:5])
        more = f" (+{len(incidents) - 5})" if len(incidents) > 5 else ""
        lines.append("")
        lines.append(f"🚨 Активные инциденты: `{names}{more}`")
    else:
        lines.append("")
        lines.append("🚨 Активных инцидентов нет")

    overall = worst_status(statuses)
    header_icon = STATUS_ICONS[overall]
    lines.insert(1, f"Статус: {header_icon} `{overall}`")
    return "\n".join(lines), overall


def overview_kb_rows() -> list[list[tuple[str, str]]]:
    """Plain keyboard rows [(label, callback_data)] for the overview screen."""
    return [
        [("🔄 Обновить", "overview"), ("🚨 Инциденты", "incidents")],
        [("📈 CPU", "hist:cpu_percent:" + DEFAULT_SPAN), ("📈 RAM", "hist:ram_percent:" + DEFAULT_SPAN)],
        [("📈 Температура", "hist:temp_c:" + DEFAULT_SPAN), ("📈 Диск", "hist:disk_percent:" + DEFAULT_SPAN)],
        [("◀️ Меню", "ov_menu")],
    ]


def render_history(metric: str, span: str, points: list, stats: dict | None,
                   outages: list | None = None) -> str:
    """Build the history screen for one metric over one span."""
    label = METRIC_LABELS.get(metric, metric)
    unit = METRIC_UNITS.get(metric, "")
    span_label = SPANS_LABELS.get(span, span)
    lines = [f"📈 *{label}* — за {SPANS_LABELS.get(span, span)}", ""]
    if not points:
        lines.append("Нет данных за выбранный период.")
        return "\n".join(lines)

    from metrics_store import sparkline  # local import: pure function, no IO
    lines.append(sparkline(points))
    lines.append("")
    if stats:
        fmt = (lambda v: f"{v:.1f}{unit}") if unit else str
        lines.append(f"Мин: `{fmt(stats['min'])}`  Макс: `{fmt(stats['max'])}`  Средн: `{fmt(stats['avg'])}`")
        lines.append(f"Отсчётов: `{stats['count']}`")
    else:
        lines.append("Статистика недоступна (ошибка чтения БД).")
    if outages:
        import datetime as _dt
        lines.append("")
        lines.append("Перерывы в сборе:")
        for start, end in outages[:5]:
            s = _dt.datetime.fromtimestamp(start).strftime("%d.%m %H:%M")
            e = _dt.datetime.fromtimestamp(end).strftime("%d.%m %H:%M")
            lines.append(f"  ⚠️ `{s} – {e}`")
        if len(outages) > 5:
            lines.append(f"  … и ещё {len(outages) - 5}")
    else:
        lines.append("")
        lines.append("Перерывов в сборе нет.")
    return "\n".join(lines)


def history_kb_rows(metric: str, current_span: str) -> list[list[tuple[str, str]]]:
    rows = []
    span_row = []
    for key in ("1h", "24h", "7d"):
        mark = "◉ " if key == current_span else ""
        span_row.append((f"{mark}{SPANS_LABELS[key]}", f"hist:{metric}:{key}"))
    rows.append(span_row)
    rows.append([("◀️ Обзор", "overview")])
    return rows


def incidents_kb_rows() -> list[list[tuple[str, str]]]:
    return [[("◀️ Обзор", "overview")]]


def incident_ack_kb_rows(active_ids: list) -> list[list[tuple[str, str]]]:
    """Ack buttons for ACTIVE incidents (3.9.0 §7). Ack is a marker, NOT a
    recovery: the incident stays ACTIVE until the engine reports recovery.
    Max 5 buttons so the screen stays usable on a phone."""
    rows = []
    for iid in list(active_ids)[:5]:
        rows.append([(f"✅ Принять #{iid}", f"inci_ack_{iid}")])
    return rows


def render_incidents(active: list[str], history: list[dict], labels: dict | None = None,
                     store_rows: list | None = None) -> str:
    """Alert incident screen: active incidents + recent history (newest first)
    + durable journal from the incident store (survives restarts, §7)."""
    labels = labels or {}
    lines = ["🚨 *Инциденты*", ""]
    if active:
        lines.append("Активные:")
        for rid in active:
            lines.append(f"  🔥 {labels.get(rid, rid)}")
    else:
        lines.append("Активных инцидентов нет.")
    lines.append("")
    if history:
        lines.append("Последние события:")
        import datetime as _dt
        for inc in history[:8]:
            ts = inc.get("ts") or 0
            when = _dt.datetime.fromtimestamp(ts).strftime("%d.%m %H:%M") if ts else "?"
            phase = inc.get("phase", "")
            mark = "🔥" if phase == "alert" else "✅"
            name = labels.get(inc.get("rule", ""), inc.get("rule", "?"))
            lines.append(f"  {mark} `{when}` {name}" + (f" — {inc.get('message')}" if inc.get("message") else ""))
    else:
        lines.append("Истории инцидентов пока нет.")
    if store_rows:
        import datetime as _dt
        lines.append("")
        lines.append("Журнал (постоянное хранилище):")
        for r in store_rows[:8]:
            status = r.get("status") or "UNKNOWN"
            icon = {"ACTIVE": "🔥", "RESOLVED": "✅"}.get(status, "❔")
            when = ""
            if r.get("last_ts"):
                when = _dt.datetime.fromtimestamp(r["last_ts"]).strftime("%d.%m %H:%M")
            ack = " 🙋принят" if r.get("ack_ts") else ""
            name = labels.get(r.get("rule", ""), r.get("rule", "?"))
            sev = r.get("severity") or "?"
            lines.append(f"  {icon} #{r.get('id')} `{when}` {name} — {sev}{ack}")
    return "\n".join(lines)