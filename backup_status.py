"""Stage E / E2: backup-manager status интеграция для бота.

Чистый модуль: парсинг и рендер вывода `backup-manager status`.
Без telegram и без host IO - команда запускается из bot.py через host_run
с фиксированной константой (пользовательский ввод нигде не конкатенируется).

Контракт (проверен по production backup-manager 13.12.2026, read-only):
  * команда: <BACKUP_MANAGER_BIN> status, JSON в stdout;
  * exit code: 0 (ok), 1 (ok=false), 2 (исключение, JSON {"ok": false,
    "error": "TypeName: msg"});
  * поля: count, total_bytes, free_human, latest{id}, kinds{count,latest},
    incomplete[], health{status, deep_verified, backup_age_hours,
    checked_epoch, incomplete, ...}.

Внутренние пути (backup_root, path у наборов) и значения secrets никогда
не отображаются; отсутствие данных - не успешное состояние.
"""
import json
from datetime import datetime, timezone

import storage_ui

BACKUP_MANAGER_BIN = (
    "/home/adelf/projects/infrastructure/platform/"
    "backup-manager/backup-manager"
)
BM_STATUS_CMD = BACKUP_MANAGER_BIN + " status"
# Синхронно с таймаутом host_run в bot.py; статус - быстрая операция.
BM_TIMEOUT_SEC = 15

_STATE_ICON = {"OK": "✅", "WARNING": "⚠️", "ERROR": "❌", "UNKNOWN": "❓"}
# health.status -> отображаемое состояние. health.ok = status in {OK, WARNING}.
_HEALTH_STATE_MAP = {
    "OK": "OK",
    "WARNING": "WARNING",
    "STALE": "WARNING",
    "FAILED": "ERROR",
    "MISSING": "ERROR",
    "INCOMPLETE": "ERROR",
}


def status_command() -> str:
    """Фиксированная команда. Пользовательский ввод сюда не попадает."""
    return BM_STATUS_CMD


def _extract_json(raw: str):
    try:
        value = json.loads(raw)
        if isinstance(value, dict):
            return value
    except Exception:
        pass
    # ssh может добавить предупреждающий текст - вырезаем JSON-объект.
    try:
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            value = json.loads(raw[start:end + 1])
            if isinstance(value, dict):
                return value
    except Exception:
        pass
    return None


def _sanitize(text, limit=160) -> str:
    """Одна строка, ограниченная длина."""
    return " ".join(str(text).split())[:limit]


def _item_id(item):
    if isinstance(item, dict):
        return item.get("id")
    if isinstance(item, str):
        return item
    return None


def _fmt_set_id(value) -> str:
    """'20261213T012428Z-weekly' -> '13.12 01:24Z (weekly)'; мусор -> 'н/д'."""
    if not isinstance(value, str) or len(value) < 16:
        return "н/д"
    try:
        dt = datetime.strptime(value[:16], "%Y%m%dT%H%M%SZ")
    except ValueError:
        return "н/д"
    kind = ""
    if len(value) > 17 and value[16] == "-":
        kind = " (" + value[17:] + ")"
    return dt.strftime("%d.%m %H:%MZ") + kind


def parse_status_output(raw) -> dict:
    """Нормализация вывода host_run: {"state", "reason", "payload"}.

    state: OK | WARNING | ERROR | UNKNOWN. Любая недоступность/ошибка ->
    UNKNOWN/ERROR с понятной причиной; отсутствие данных никогда не
    трактуется как здоровое состояние.
    """
    if not isinstance(raw, str) or not raw.strip():
        return {"state": "UNKNOWN",
                "reason": "пустой ответ backup-manager", "payload": None}
    if raw.startswith("⏰"):
        return {"state": "UNKNOWN",
                "reason": "таймаут запроса статуса",
                "payload": None}
    if raw.startswith("❌ SSH"):
        return {"state": "UNKNOWN",
                "reason": "ошибка транспорта SSH", "payload": None}
    payload = _extract_json(raw)
    if payload is None:
        low = raw.lower()
        if "no such file" in low:
            reason = "backup-manager недоступен: исполняемый файл не найден"
        elif "permission denied" in low:
            reason = "backup-manager недоступен: нет прав на запуск"
        else:
            reason = "некорректный ответ backup-manager"
        return {"state": "UNKNOWN", "reason": reason, "payload": None}
    if payload.get("ok") is False:
        reason = _sanitize(payload.get("error") or "backup-manager вернул ошибку")
        return {"state": "ERROR", "reason": reason, "payload": None}
    health = payload.get("health")
    if not isinstance(health, dict) or health.get("status") not in _HEALTH_STATE_MAP:
        return {"state": "UNKNOWN",
                "reason": "нет данных health в ответе backup-manager",
                "payload": payload}
    return {"state": _HEALTH_STATE_MAP[health["status"]],
            "reason": None, "payload": payload}


def render_status(result: dict) -> str:
    """Текст экрана статуса. Размер ограничен по построению:-count и
    limited-строки, сырые reasons/пути не рендерятся (<= ~1000 символов)."""
    state = result.get("state", "UNKNOWN")
    icon = _STATE_ICON.get(state, "❓")
    lines = ["🗄 *Backup-manager (platform)*",
             "Статус: %s %s" % (icon, state)]
    reason = result.get("reason")
    if reason:
        lines.append("Причина: %s" % _sanitize(reason))
    payload = result.get("payload")
    if payload is None:
        lines.append("")
        lines.append("Данные о наборах недоступны; отсутствие ответа "
                     "не считается успешным состоянием.")
        return "\n".join(lines)
    health = payload.get("health") if isinstance(payload.get("health"), dict) else {}
    total = storage_ui.fmt_bytes(payload.get("total_bytes"))
    free = payload.get("free_human") or storage_ui.fmt_bytes(payload.get("free_bytes"))
    lines.append("Наборов: %s | всего: %s | свободно: %s"
                 % (payload.get("count", "н/д"), total, free))
    dv = health.get("deep_verified")
    dv_txt = "да" if dv is True else ("нет" if dv is False else "н/д")
    lines.append("deep_verified: %s" % dv_txt)
    inc = payload.get("incomplete")
    if isinstance(inc, list):
        inc = len(inc)
    else:
        inc = health.get("incomplete", "н/д")
    lines.append("Неполные/битые наборы: %s" % inc)
    age = health.get("backup_age_hours")
    age_txt = ("%.1f ч" % age) if isinstance(age, (int, float)) else "н/д"
    lines.append("Последний набор: %s (возраст %s)"
                 % (_fmt_set_id(_item_id(payload.get("latest"))), age_txt))
    kinds = payload.get("kinds")
    if isinstance(kinds, dict):
        parts = []
        for kind in ("daily", "weekly", "monthly"):
            info = kinds.get(kind)
            if isinstance(info, dict):
                parts.append("%s: %s" % (kind, info.get("count", "н/д")))
        if parts:
            lines.append("Кол-во: " + " | ".join(parts))
    checked = health.get("checked_epoch")
    if isinstance(checked, (int, float)) and checked > 0:
        dt = datetime.fromtimestamp(checked, tz=timezone.utc)
        lines.append("Статус проверен: %s" % dt.strftime("%d.%m %H:%M UTC"))
    else:
        lines.append("Статус проверен: н/д")
    if state == "WARNING":
        lines.append("")
        lines.append("⚠️ Данные устарели или есть предупреждения - "
                     "проверьте расписание бэкапов.")
    elif state == "ERROR":
        lines.append("")
        lines.append("Требуется внимание: проверьте расписание и "
                     "целостность наборов.")
    return "\n".join(lines)
