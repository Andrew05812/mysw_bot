"""Security Center screens for mysw_bot 3.8.0 (spec §4).

Pure rendering module: functions take a SecurityStore (and view state) and
return (text, keyboard_rows). Keyboard rows are lists of (label, callback)
tuples; bot.py converts them to telegram InlineKeyboardMarkup. No telegram
imports here, so screens are unit-testable without the bot runtime.

Spec rules honoured here:
  * Hiding buttons is NOT protection (§4): every destructive callback is
    re-checked against user_is_admin() in bot.py before acting.
  * Passwords never appear in any rendered text (§4). History shows results
    and reasons only.
  * Callback data stays well under Telegram's 64-byte limit.
"""
from __future__ import annotations

from datetime import datetime

PAGE_SIZE = 10

# Callback namespace for all Security Center screens.
CB = "sec:"

# Setting key -> (human label, step for +/- buttons, unit).
SETTINGS_VIEW = {
    "max_attempts": ("Попыток входа", 1, ""),
    "block_seconds": ("Блокировка", 60, "c"),
    "block_factor": ("Рост блокировки", 0.5, "x"),
    "password_prompt_timeout": ("Таймаут ввода пароля", 30, "c"),
    "session_idle_timeout": ("Idle-сессии", 3600, "c"),
    "session_max_age": ("Макс. возраст сессии", 86400, "c"),
    "history_retention_days": ("Хранение истории", 7, "д"),
    "global_max_attempts": ("Глобальный лимит", 5, ""),
    "global_window_seconds": ("Глобальное окно", 30, "c"),
    "outbox_max_attempts": ("Попыток доставки", 1, ""),
}

# Operational settings (3.9.0 Stage E / A9) on the `sec:ops` screen.
OPS_SETTINGS_VIEW = {
    "ops.base_interval_sec": ("Базовый интервал мониторинга", 60, "c"),
    "ops.infra_retention_days": ("Хранение метрик", 1, "d"),
}

HIST_FILTERS = (("all", "Все"), ("ok", "Успешные"), ("fail", "Ошибки"))

OUTBOX_STATES = ("PENDING", "SENDING", "RETRY", "SENT", "FAILED", "DEAD_LETTER")


def _ts(value: float) -> str:
    try:
        return datetime.fromtimestamp(float(value)).strftime("%d.%m %H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return "?"


def _dur(seconds) -> str:
    """Human-friendly duration; also used to render current setting values."""
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return str(seconds)
    if s <= 0:
        return "0"
    if s % 86400 == 0:
        return f"{s // 86400}д"
    if s % 3600 == 0:
        return f"{s // 3600}ч"
    if s >= 60 and s % 60 == 0:
        return f"{s // 60}м"
    return f"{s}с"


def _fmt_setting(key: str, value) -> str:
    view = SETTINGS_VIEW.get(key) or OPS_SETTINGS_VIEW.get(key)
    if view is None:
        return str(value)
    label, step, unit = view
    if unit == "x":
        try:
            shown = f"{float(value):g}"
        except (TypeError, ValueError):
            shown = str(value)
    elif unit:
        shown = _dur(value)
    else:
        shown = str(value)
    return f"{label}: {shown}{unit if unit != 'x' else ''}"


def _acct_name(acct: dict) -> str:
    name = acct.get("display_name") or acct.get("username") or ""
    return f"{name} ({acct['user_id']})" if name else str(acct["user_id"])


def _back_row(target: str = "root"):
    return [("◀️ Назад", CB + target)]


# ---- root ------------------------------------------------------------------

def root(store, uid: int | None = None) -> tuple[str, list]:
    meta = store.password_meta()
    pw_line = ("Пароль: задан" if meta else "Пароль: НЕ НАСТРОЕН")
    if meta:
        pw_line += f" (обновлён {_ts(meta.get('updated_at'))})"
    s = store.get_settings()
    # §3.3 (ФТЗ) «Всегда оставаться в системе»: состояние всегда видно на
    # экране и в подписи кнопки (нет скрытого состояния). uid=None — старый
    # вызов без конкретного пользователя: личный переключатель не показывается.
    persistent = store.get_auth_policy(uid) if uid is not None else False
    text = (
        "🔐 *Безопасность*\n\n"
        f"{pw_line}\n"
        f"Попыток до блокировки: {s['max_attempts']} | "
        f"блокировка: {_dur(s['block_seconds'])}\n"
        f"Сессии: idle {_dur(s['session_idle_timeout'])}, "
        f"макс {_dur(s['session_max_age'])}\n"
        f"Хранение истории: {s['history_retention_days']} дн.\n\n"
        "Все критические действия проверяются на сервере повторно."
    )
    kb = []
    if uid is not None:
        kb.append([("🔑 Всегда оставаться в системе: "
                    + ("ВКЛ 🔓" if persistent else "ВЫКЛ 🔒"), CB + "mypersist")])
        text += ("\n\nВсегда оставаться в системе: "
                 + ("🔓 ВКЛ — сессия продлевается любой активностью "
                    "(скользящий срок — 30 дней неактивности); принудительный "
                    "выход отключает её" if persistent
                    else "🔒 ВЫКЛ — стандартный авто-выход по таймауту"))
    kb += [
        [("🔑 Сменить пароль", CB + "chpw")],
        [("👥 Аккаунты и сессии", CB + "acc"), ("🕓 История попыток", CB + "hist_all_0")],
        [("⚙️ Настройки защиты", CB + "set"), ("📨 Уведомления", CB + "ntf")],
        [("🧾 Security-аудит", CB + "aud_0")],
        _back_row(),
    ]
    return text, kb


# ---- accounts --------------------------------------------------------------

def accounts(store) -> tuple[str, list]:
    rows = store.accounts()
    if not rows:
        text = "👥 *Аккаунты*\n\nПока нет авторизованных аккаунтов."
        kb = [[("👥 Аккаунты", "sec:none")], _back_row()]
        return text, kb
    text = f"👥 *Аккаунты и сессии* ({len(rows)})\n\nНажмите для деталей:"
    kb = []
    for a in rows[:15]:
        flags = []
        if a.get("blocked"):
            flags.append("🚫")
        if not a.get("notify_enabled"):
            flags.append("🔕")
        suffix = (" " + " ".join(flags)) if flags else ""
        kb.append([(_acct_name(a) + suffix, CB + f"acc_{a['user_id']}")])
    kb.append(_back_row())
    return text, kb


def account(store, uid: int) -> tuple[str, list]:
    rows = [a for a in store.accounts() if a["user_id"] == uid]
    if not rows:
        return f"Аккаунт {uid} не найден.", [[("◀️ Аккаунты", CB + "acc")]]
    a = rows[0]
    sessions = store.list_sessions(uid, active_only=True)
    text = (
        f"👤 *{_acct_name(a)}*\n\n"
        f"Статус: {'🚫 заблокирован' if a.get('blocked') else '✅ активен'}\n"
        f"Уведомления: {'вкл' if a.get('notify_enabled') else 'выкл'}\n"
        f"Входов: {a.get('logins', 0)}\n"
        f"Последняя активность: {_ts(a.get('last_seen'))}\n"
        f"Активных сессий: {len(sessions)}\n"
        f"Всегда оставаться в системе: {'🔓 вкл' if store.get_auth_policy(uid) else '🔒 выкл'}"
    )
    blk = "✅ Разблокировать" if a.get("blocked") else "🚫 Заблокировать"
    ntf = "🔕 Выкл. уведомления" if a.get("notify_enabled") else "🔔 Вкл. уведомления"
    kb = [
        [("🔑 Отозвать сессии", CB + f"arev_{uid}")],
        [(blk, CB + f"blk_{uid}"), (ntf, CB + f"ntg_{uid}")],
        [("◀️ Аккаунты", CB + "acc")],
    ]
    return text, kb


# ---- attempts history --------------------------------------------------------

def history(store, filt: str = "all", page: int = 0) -> tuple[str, list]:
    if filt not in ("all", "ok", "fail"):
        filt = "all"
    page = max(0, int(page))
    success = {"all": None, "ok": True, "fail": False}[filt]
    items, total = store.attempts_history(success=success, limit=PAGE_SIZE,
                                          offset=page * PAGE_SIZE)
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages - 1)
    lines = []
    for r in items:
        mark = "✅" if r["success"] else "❌"
        name = r.get("display_name") or r.get("username") or str(r["user_id"])
        lines.append(f"{mark} {_ts(r['ts'])} | {name} | {r['reason']}")
    body = "\n".join(lines) if lines else "Записей нет."
    text = (
        "🕓 *История попыток входа*\n"
        "Пароли никогда не сохраняются (§4).\n\n"
        f"{body}\n\nСтр. {page + 1}/{pages} (всего {total})"
    )
    nav = []
    if page > 0:
        nav.append(("◀️", CB + f"hist_{filt}_{page - 1}"))
    nav.append((f"{page + 1}/{pages}", "sec:none"))
    if page < pages - 1:
        nav.append(("▶️", CB + f"hist_{filt}_{page + 1}"))
    kb = [
        [("Все", CB + "hist_all_0"), ("Успешные", CB + "hist_ok_0"),
         ("Ошибки", CB + "hist_fail_0")],
        nav,
        _back_row(),
    ]
    return text, kb


# ---- settings -----------------------------------------------------------------

def settings(store) -> tuple[str, list]:
    s = store.get_settings()
    from security_store import SETTING_BOUNDS  # bounds for the +/- limits
    lines = []
    kb = []
    for key, (label, step, unit) in SETTINGS_VIEW.items():
        _, lo, hi = SETTING_BOUNDS[key]
        val = s[key]
        lines.append(f"• {_fmt_setting(key, val)}")
        kb.append([
            (_fmt_setting(key, val), "sec:none"),
            ("−", CB + f"adj_{key}_-"),
            ("+", CB + f"adj_{key}_+"),
        ])
    text = ("⚙️ *Настройки защиты*\n\n" + "\n".join(lines) +
            "\n\nПрименяются сразу, без перезапуска.")
    kb.append([("Операционные параметры", CB + "ops")])
    kb.append(_back_row())
    return text, kb


def adjust_setting(store, key: str, sign: str, actor_id: int):
    """Apply +/- with bounds; returns (ok, message). Settings take effect
    immediately — guards read them per request (§4)."""
    from security_store import SETTING_BOUNDS
    if key not in SETTING_BOUNDS or key not in SETTINGS_VIEW:
        return False, "Неизвестный параметр."
    if sign not in ("-", "+"):
        return False, "Неизвестное действие."
    default, lo, hi = SETTING_BOUNDS[key]
    step = SETTINGS_VIEW[key][1]
    cur = store.get_settings()[key]
    new = cur + (step if sign == "+" else -step)
    new = max(lo, min(hi, new))
    if isinstance(default, float):
        new = round(new, 2)
    else:
        new = int(new)
    if not store.set_setting(key, new, actor_id=actor_id):
        return False, "Не удалось сохранить."
    return True, _fmt_setting(key, new)


def ops_settings(store) -> tuple[str, list]:
    """ops. Settings Center screen (Stage E / A9). Same store and bounds
    pattern as the security settings - no second store, no secrets shown."""
    s = store.get_settings()
    from security_store import OPS_SETTING_BOUNDS  # +/- limits
    lines = []
    kb = []
    for key, (label, step, unit) in OPS_SETTINGS_VIEW.items():
        val = s[key]
        lines.append(f"• {_fmt_setting(key, val)}")
        kb.append([
            (_fmt_setting(key, val), "sec:none"),
            ("-", CB + f"opsadj_{key}_-"),
            ("+", CB + f"opsadj_{key}_+"),
            ("R", CB + f"opsreset_{key}"),
        ])
    text = ("Операционные параметры\n\n" + "\n".join(lines) +
            "\n\nВнимание: базовый интервал - критический параметр "
            "(минимум 120 c), применяется после перезапуска бота. "
            "Хранение метрик применяется при ближайшей ежечасной очистке.")
    kb.append(_back_row())
    return text, kb


def adjust_ops_setting(store, key: str, sign: str, actor_id: int):
    """+/- for ops. keys with bounds; returns (ok, message)."""
    from security_store import OPS_SETTING_BOUNDS
    if key not in OPS_SETTING_BOUNDS or key not in OPS_SETTINGS_VIEW:
        return False, "Неизвестный параметр."
    if sign not in ("-", "+"):
        return False, "Неизвестное действие."
    default, lo, hi = OPS_SETTING_BOUNDS[key]
    step = OPS_SETTINGS_VIEW[key][1]
    cur = store.get_settings()[key]
    new = cur + (step if sign == "+" else -step)
    new = max(lo, min(hi, new))
    new = round(new, 2) if isinstance(default, float) else int(new)
    if not store.set_setting(key, new, actor_id=actor_id):
        return False, "Не удалось сохранить."
    return True, f"{OPS_SETTINGS_VIEW[key][0]}: {_fmt_setting(key, new)}"


def reset_ops_setting(store, key: str, actor_id: int):
    """Restore one ops. setting to default without touching the rest."""
    from security_store import OPS_SETTING_BOUNDS
    if key not in OPS_SETTING_BOUNDS:
        return False, "Неизвестный параметр."
    if store.reset_setting(key, actor_id=actor_id):
        label = OPS_SETTINGS_VIEW.get(key, (key, 0, ""))[0]
        return True, f"{label}: сброшено к значению по умолчанию."
    return False, "Не удалось сбросить."


# ---- notifications / outbox ----------------------------------------------------

def outbox(store) -> tuple[str, list]:
    counts = store.outbox_counts()
    lines = [f"• {st}: {counts.get(st, 0)}" for st in OUTBOX_STATES]
    events = store.outbox_list(limit=5)
    ev_lines = []
    for e in events:
        ev_lines.append(f"#{e['id']} {e['incident'][:24]} | {e['state']} "
                        f"| попыток {e['attempts']}")
    body = "\n".join(ev_lines) if ev_lines else "Очередь пуста."
    text = ("📨 *Уведомления*\n\n" + "\n".join(lines) +
            f"\n\nПоследние события:\n{body}\n\n"
            "Доставка: сохранение в очередь до отправки, exponential backoff.")
    dead = counts.get("DEAD_LETTER", 0)
    kb = [
        [("🧪 Тестовая отправка", CB + "tsend"),
         (f"☠️ DLQ ({dead})", CB + "dlq_0")],
        [("🔄 Обновить", CB + "ntf")],
        _back_row(),
    ]
    return text, kb


def dlq(store, page: int = 0) -> tuple[str, list]:
    page = max(0, int(page))
    items = store.outbox_list(state="DEAD_LETTER", limit=20)
    lines = []
    kb = []
    for e in items:
        lines.append(f"#{e['id']} {e['incident'][:28]} | {e['last_error'] or '—'}")
        kb.append([(f"🔄 Повторить #{e['id']}", CB + f"drl_{e['id']}")])
    body = "\n".join(lines) if lines else "Dead-letter очередь пуста."
    text = f"☠️ *Dead letter* — ошибки доставки без повтор\n\n{body}"
    kb.append(_back_row("ntf"))
    return text, kb


# ---- security audit --------------------------------------------------------------

def audit(store, page: int = 0) -> tuple[str, list]:
    page = max(0, int(page))
    items, total = store.audit_history(limit=PAGE_SIZE, offset=page * PAGE_SIZE)
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages - 1)
    lines = []
    for r in items:
        detail = (r.get("detail") or "")[:40]
        who = r.get("user_id") if r.get("user_id") is not None else "-"
        lines.append(f"{_ts(r['ts'])} | {who} | {r['action']} | "
                     f"{r['result']}" + (f" | {detail}" if detail else ""))
    body = "\n".join(lines) if lines else "Записей нет."
    text = (f"🧾 *Security-аудит*\n\n{body}\n\n"
            f"Стр. {page + 1}/{pages} (всего {total})")
    nav = []
    if page > 0:
        nav.append(("◀️", CB + f"aud_{page - 1}"))
    nav.append((f"{page + 1}/{pages}", "sec:none"))
    if page < pages - 1:
        nav.append(("▶️", CB + f"aud_{page + 1}"))
    kb = [nav, _back_row()]
    return text, kb