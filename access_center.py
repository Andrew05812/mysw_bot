"""access_center — SSH-сертификаты и доступ в Telegram-центр (этап 5.3).

Чистый stdlib-модуль: без telegram/docker-импортов, bot.py подключает его к
диспетчеру колбэков и фоновым задачам.

Всё взаимодействие с VPS — только через обёртку `swbot-ops` (forced-command
на VPS, отдельный ключ, строгий whitelist операций). Никакого произвольного
shell: аргументы операций валидируются здесь и ещё раз на VPS.

Единственный источник правды о сертификатах — существующий `swcert` и его
реестр на VPS (второй реестр не создаётся). Опасные операции (revoke,
revoke-device) идут через AccGuard — тот же паттерн подтверждения, что и
action_registry (одноразовый токен, привязка к user_id, TTL 120 c,
per-target cooldown), но в отдельном классе, чтобы рабочий action_registry
Production-бота не менять.

Секреты: host/user/путь к ключу — только из окружения (env bot.py);
в коде и в публичном репозитории ничего не захардкожено.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import subprocess
import threading
import time

# ФА-3 (2026-12-10): закреплённый known_hosts вместо /dev/null + StrictHostKeyChecking=no.
# В образе — /app/ssh_known_hosts (COPY в Dockerfile); env SSH_KNOWN_HOSTS переопределяет
# путь (используется тестами unknown/changed host key).
KNOWN_HOSTS_PATH = os.environ.get("SSH_KNOWN_HOSTS", "/app/ssh_known_hosts")

# ---- валидация аргументов (зеркало whitelist на VPS) -----------------------

SERIAL_RE = re.compile(r"^[0-9]{1,12}$")
DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
LIST_STATUS = ("Active", "Expired", "Revoked")


class BadArgument(ValueError):
    """Аргумент операции не прошёл валидацию (до всякого SSH-вызова)."""


def check_serial(serial) -> str:
    s = str(serial)
    if not SERIAL_RE.match(s):
        raise BadArgument("serial")
    return s


def check_device(device) -> str:
    d = str(device)
    if not DEVICE_RE.match(d):
        raise BadArgument("device")
    return d


# ---- SSH-канал до swbot-ops ------------------------------------------------

class VpsOps:
    """Тонкий клиент обёртки swbot-ops на VPS.

    Каждая операция — один ssh-вызов с forced-command'ом; обёртка сама
    валидирует команду и возвращает ОДИН JSON-объект в stdout:
      {ok, rc, error, text}            — операции swcert (list/show/verify/...)
      {ok, rc, error, status:{...}}    — status
      {ok, rc, error, events:[...], last_id} — events
    Транспортные ошибки превращаются в {"ok": False, "error": "transport:*"}.
    """

    def __init__(self, host: str, user: str, key_path: str,
                 timeout: int = 25, ssh_bin: str = "ssh"):
        self.host = str(host).strip()
        self.user = str(user).strip() or "adelf"
        self.key_path = str(key_path).strip()
        self.timeout = int(timeout)
        self.ssh_bin = ssh_bin
        if not self.host or not self.key_path:
            raise ValueError("host/key_path обязательны")

    # -- внутреннее ----------------------------------------------------------
    def _argv(self, remote_cmd: str) -> list:
        return [
            self.ssh_bin, "-T",
            "-i", self.key_path,
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS_PATH,
            "-o", "ConnectTimeout=8",
            "%s@%s" % (self.user, self.host),
            remote_cmd,
        ]

    def run_op(self, remote_cmd: str, timeout: int | None = None) -> dict:
        """Выполнить операцию на VPS и разобрать JSON обёртки."""
        if not os.path.exists(self.key_path):
            return {"ok": False, "rc": None, "error": "transport:key-missing",
                    "text": ""}
        try:
            p = subprocess.run(
                self._argv(remote_cmd),
                capture_output=True, text=True,
                timeout=timeout if timeout is not None else self.timeout,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "rc": None, "error": "transport:timeout",
                    "text": ""}
        except Exception as e:  # noqa: BLE001 — транспорт не должен ронять бота
            return {"ok": False, "rc": None,
                    "error": "transport:%s" % type(e).__name__, "text": ""}
        return self._parse(p.stdout, p.returncode, p.stderr)

    @staticmethod
    def _parse(stdout: str, ssh_rc: int, stderr: str) -> dict:
        out = (stdout or "").strip()
        if not out:
            return {"ok": False, "rc": None,
                    "error": "transport:empty-rc%d" % ssh_rc, "text": ""}
        try:
            data = json.loads(out)
        except ValueError:
            # Не JSON: скорее всего ssh не соединился (stderr содержит причину;
            # сам stderr в Telegram не показываем — там могут быть пути/хосты).
            return {"ok": False, "rc": None, "error": "transport:bad-json",
                    "text": ""}
        if not isinstance(data, dict):
            return {"ok": False, "rc": None, "error": "transport:bad-shape",
                    "text": ""}
        data.setdefault("ok", False)
        data.setdefault("rc", None)
        data.setdefault("error", None)
        data.setdefault("text", "")
        return data

    # -- операции (аргументы валидируются до SSH) -----------------------------
    def status(self) -> dict:
        return self.run_op("swbot-ops status")

    def list_certs(self, device: str | None = None,
                   status: str | None = None) -> dict:
        cmd = "swbot-ops list"
        if device is not None:
            cmd += " --device %s" % shlex.quote(check_device(device))
        elif status is not None:
            if status not in LIST_STATUS:
                raise BadArgument("status")
            cmd += " --status %s" % status
        return self.run_op(cmd)

    def show(self, serial) -> dict:
        return self.run_op("swbot-ops show %s" % check_serial(serial))

    def verify(self, serial) -> dict:
        return self.run_op("swbot-ops verify %s" % check_serial(serial))

    def revoke(self, serial) -> dict:
        return self.run_op("swbot-ops revoke %s" % check_serial(serial))

    def revoke_device(self, device) -> dict:
        return self.run_op("swbot-ops revoke-device %s"
                           % shlex.quote(check_device(device)))

    def events(self, since: int = 0) -> dict:
        since = int(since)
        if since < 0 or since > 10 ** 12:
            raise BadArgument("since")
        return self.run_op("swbot-ops events --since %d" % since, timeout=20)


# ---- подтверждение опасных операций (паттерн action_registry) ----------------

class ActionDenied(Exception):
    """Отказ с стабильным user-safe кодом (как в action_registry)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


ACC_ALLOWED_ACTIONS = {"cert.revoke", "cert.revoke_device"}
ACC_TOKEN_TTL_SEC = 120
ACC_COOLDOWN_SEC = 60


class AccGuard:
    """One-time токены подтверждения + per-target cooldown для отзывов."""

    def __init__(self):
        self._lock = threading.Lock()
        self._tokens: dict[str, dict] = {}
        self._pending_target: dict[str, str] = {}
        self._last_action: dict[str, float] = {}

    def request(self, user_id: int, target: str, action: str,
                now: float | None = None) -> str:
        now = now if now is not None else time.time()
        if action not in ACC_ALLOWED_ACTIONS:
            raise ActionDenied("not_allowed")
        if not target:
            raise ActionDenied("not_allowed")
        last = self._last_action.get(target)
        if last is not None and now - last < ACC_COOLDOWN_SEC:
            raise ActionDenied("cooldown")
        with self._lock:
            self._prune(now)
            if target in self._pending_target:
                raise ActionDenied("busy")
            token = secrets.token_urlsafe(16)
            self._tokens[token] = {"user_id": user_id, "target": target,
                                   "action": action, "ts": now}
            self._pending_target[target] = token
        return token

    def confirm(self, user_id: int, token: str,
                now: float | None = None) -> dict:
        now = now if now is not None else time.time()
        with self._lock:
            spec = self._tokens.pop(token, None)
            if spec is None:
                raise ActionDenied("unknown_token")
            if self._pending_target.get(spec["target"]) == token:
                del self._pending_target[spec["target"]]
            if spec["user_id"] != user_id:
                raise ActionDenied("wrong_user")
            if now - spec["ts"] > ACC_TOKEN_TTL_SEC:
                raise ActionDenied("expired")
        return spec

    def release(self, target: str, executed: bool = False,
                now: float | None = None):
        if executed:
            self._last_action[target] = now if now is not None else time.time()
        with self._lock:
            self._pending_target.pop(target, None)

    def remaining_cooldown(self, target: str,
                           now: float | None = None) -> float:
        now = now if now is not None else time.time()
        last = self._last_action.get(target)
        if last is None:
            return 0.0
        return max(0.0, ACC_COOLDOWN_SEC - (now - last))

    def snapshot(self) -> dict:
        with self._lock:
            return {"pending": dict(self._pending_target),
                    "cooldown_left": {t: round(self.remaining_cooldown(t), 1)
                                      for t in self._last_action}}

    def _prune(self, now: float):
        for t, s in list(self._tokens.items()):
            if now - s["ts"] > ACC_TOKEN_TTL_SEC:
                self._tokens.pop(t, None)
                if self._pending_target.get(s["target"]) == t:
                    del self._pending_target[s["target"]]


# ---- отложенные ссылки на устройства (device id не влезает в callback) -------

class PendingTargets:
    """Короткие токены -> значение (device_id), TTL, bounded, thread-safe.

    Нужны потому, что device_id (до 64 симв.) не помещается в 64-байтный
    callback_data вместе с префиксом; на экране.show выдаём токен,
    по клику резолвим значение и уже его валидируем/показываем.
    """

    TTL_SEC = 300
    MAX_ENTRIES = 256

    def __init__(self):
        self._lock = threading.Lock()
        self._map: dict[str, tuple[str, float]] = {}

    def issue(self, value: str) -> str:
        token = secrets.token_hex(4)
        now = time.time()
        with self._lock:
            if len(self._map) >= self.MAX_ENTRIES:
                for k, (_, ts) in sorted(self._map.items(),
                                         key=lambda kv: kv[1][1]):
                    if now - ts > self.TTL_SEC:
                        del self._map[k]
            if len(self._map) >= self.MAX_ENTRIES:
                oldest = min(self._map, key=lambda k: self._map[k][1])
                del self._map[oldest]
            self._map[token] = (value, now)
        return token

    def resolve(self, token: str) -> str | None:
        with self._lock:
            entry = self._map.get(token)
            if entry is None:
                return None
            value, ts = entry
            if time.time() - ts > self.TTL_SEC:
                del self._map[token]
                return None
            return value


# ---- разбор вывода swcert ---------------------------------------------------

def parse_list_rows(text: str) -> list:
    """(serial:int, device:str) из табличного вывода `swcert list`.

    SERIAL — всегда первый столбец и всегда число, поэтому парсинг устойчив
    к пробелам в DEVICE/NAME. Служебные строки (заголовок, счётчик)
    отбрасываются.
    """
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or "certificate(s)" in line or line.startswith("SERIAL"):
            continue
        m = re.match(r"^(\d{1,12})\s+(\S+)", line)
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    return rows


def parse_verify(text: str) -> dict:
    """verdict/in_vps/in_gmk из вывода `swcert verify` (честный PENDING)."""
    out = {"verdict": None, "in_vps": None, "in_gmk": None}
    for line in (text or "").splitlines():
        low = line.lower()
        if "verdict:" in low:
            out["verdict"] = line.split(":", 1)[1].strip()
        elif "in vps krl:" in low:
            out["in_vps"] = line.split(":", 1)[1].strip()
        elif "in gmktec krl:" in low:
            val = line.split(":", 1)[1].strip()
            out["in_gmk"] = "PENDING" if "unknown" in val.lower() else val
    return out


# ---- Markdown-безопасность --------------------------------------------------

_MD_SPECIAL = re.compile(r"([*_`\[\]])")


def md_escape(value: str) -> str:
    """Экранирование для parse_mode=Markdown (доставка outbox'а)."""
    return _MD_SPECIAL.sub(r"\\\1", str(value))


# ---- состояние задач-уведомлений (cursor + RECOVERED) ------------------------

def load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {"cursor": int(data.get("cursor") or 0),
                    "last_level": data.get("last_level")}
    except (OSError, ValueError, TypeError):
        pass
    return {"cursor": 0, "last_level": None}


def save_state(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"cursor": int(state.get("cursor") or 0),
                   "last_level": state.get("last_level")}, f)
    os.replace(tmp, path)


def event_text(ev: dict, state: dict) -> str | None:
    """Текст уведомления для события VPS + отметка RECOVERED.

    RECOVERED: событие OK сразу после WARN/CRIT (по last_level в state).
    Пустой/мусорный текст -> None (событие пропускается — потребляется без
    доставки; cursor при этом движется дальше, см. acc_events_job).
    """
    if not isinstance(ev, dict):
        return None
    text = str(ev.get("text") or "").strip()
    if not text:
        return None
    level = str(ev.get("level") or "").upper()
    if level not in ("OK", "WARN", "CRIT"):
        level = "INFO"
    src = str(ev.get("source") or "monitor")[:40]
    icon = {"CRIT": "🔴", "WARN": "🟡", "OK": "✅"}.get(level, "ℹ️")
    head = "%s %s" % (icon, md_escape(src))
    if level == "OK" and str(state.get("last_level") or "") in ("WARN", "CRIT"):
        head += " — RECOVERED"
    body = md_escape(text)
    full = "%s\n\n%s" % (head, body)
    return full[:3500]


# ---- экраны (чистый рендер: (text, rows), rows = [(label, callback_data)]) ---

def _back(target: str = "root"):
    return ("◀️ Назад", "acc:" + target)


def not_configured_screen() -> tuple:
    text = ("🔐 *Доступ и сертификаты*\n\n"
            "⚠️ Центр не настроен: переменная SWBOT_OPS_HOST пуста.\n"
            "Сообщите владельцу сервера.")
    return text, [[("◀️ Назад", "acc:root")]]


def error_screen(error: str | None, back: str = "root") -> tuple:
    text = ("🔐 *Доступ и сертификаты*\n\n"
            "❌ Ошибка связи с VPS: `%s`.\n"
            "Повторите позже." % md_escape(error or "unknown"))
    return text, [[_back(back)]]


def status_screen(payload: dict | None, error: str | None = None) -> tuple:
    if error or not payload or payload.get("error"):
        return error_screen(error or (payload or {}).get("error") or "unknown")
    st = payload.get("status") or {}
    lines = ["🔐 *Доступ и сертификаты* — статус", ""]

    portal = st.get("portal") or {}
    if portal.get("healthy"):
        lines.append("🌿 Портал: ✅ healthz %s" % portal.get("http"))
    else:
        lines.append("🌿 Портал: ❌ %s" % (portal.get("error")
                                           or "недоступен (http %s)"
                                           % portal.get("http")))

    mon = st.get("monitor") or {}
    if mon.get("level"):
        icon = {"CRIT": "🔴", "WARN": "🟡", "OK": "✅"}.get(mon["level"], "ℹ️")
        rem = mon.get("remaining_hours")
        rem_s = ("%.1f ч" % float(rem)) if isinstance(rem, (int, float)) else "n/a"
        lines.append("📜 HTTPS-монитор: %s %s, осталось %s"
                     % (icon, mon["level"], rem_s))
        if mon.get("not_after"):
            lines.append("   до: `%s`" % md_escape(str(mon["not_after"])))
        if mon.get("checked_at"):
            lines.append("   проверено: `%s`" % md_escape(str(mon["checked_at"])))
    else:
        lines.append("📜 HTTPS-монитор: ⚠️ статус недоступен")

    reg = st.get("registry") or {}
    if reg.get("total") is not None:
        lines.append("🗂 Реестр: всего %s · активных %s · отозвано %s · истекло %s"
                     % (reg.get("total"), reg.get("active"),
                        reg.get("revoked"), reg.get("expired")))

    krl = st.get("krl") or {}
    if krl.get("vps_revoked_count") is not None:
        age = krl.get("vps_age_sec")
        age_s = "%s с" % age if age is not None else "n/a"
        lines.append("🔑 KRL (VPS): %s серий в отзыве, возраст %s"
                     % (krl.get("vps_revoked_count"), age_s))

    lines.append("")
    lines.append("Данные — реальное состояние VPS (swbot-ops).")
    text = "\n".join(lines)
    rows = [
        [("📜 Сертификаты", "acc:list"), ("🔄 Обновить", "acc:refresh")],
    ]
    return text, rows


def list_screen(text: str, error: str | None = None,
                serials: list | None = None) -> tuple:
    if error:
        return error_screen(error, back="list")
    body = (text or "").strip()
    if not body:
        return ("📜 *Сертификаты*\n\nПустой ответ реестра.",
                [[("🔄 Обновить", "acc:list")], [_back("root")]])
    rows = []
    for serial, device in (serials or [])[:12]:
        rows.append(("📄 %d · %s" % (serial, device[:16]),
                     "acc:show:%d" % serial))
    kb = [rows[i:i + 2] for i in range(0, len(rows), 2)]
    kb.append([("🔄 Обновить", "acc:list")])
    kb.append([_back("root")])
    text_full = "📜 *Сертификаты*\n\n```\n%s\n```" % body[:3000]
    return text_full, kb


def show_screen(serial: str, text: str, error: str | None = None,
                dtok: str | None = None, device: str | None = None) -> tuple:
    if error:
        return error_screen(error, back="list")
    body = (text or "").strip()
    rows = [
        [("✅ Проверить (verify)", "acc:verify:%s" % serial)],
        [("🗑 Отозвать сертификат", "acc:revreq:%s" % serial)],
    ]
    if dtok and device:
        rows.append([("🗑🗑 Отозвать устройство", "acc:devreq:%s" % dtok)])
    rows.append([("◀️ К списку", "acc:list")])
    head = "📄 *Сертификат %s*" % md_escape(str(serial))
    if device:
        head += "\nУстройство: `%s`" % md_escape(str(device))
    text_full = "%s\n\n```\n%s\n```" % (head, body[:3200])
    return text_full, rows


def verify_screen(serial: str, text: str, verdict: dict | None = None,
                  error: str | None = None) -> tuple:
    if error:
        return error_screen(error, back="list")
    v = verdict or {}
    verdict_line = v.get("verdict") or "?"
    icon = "✅" if verdict_line == "CONSISTENT" else (
        "🟡" if "PENDING" in verdict_line or not verdict_line else "❌")
    body = (text or "").strip()
    head = ("🩺 *Проверка сертификата %s*\nвердикт: %s %s\nVPS KRL: %s · "
            "GMKtec KRL: %s" % (md_escape(str(serial)), icon,
                                md_escape(verdict_line),
                                md_escape(str(v.get("in_vps"))),
                                md_escape(str(v.get("in_gmk")))))
    text_full = "%s\n\n```\n%s\n```" % (head, body[:3000])
    rows = [
        [("🔄 Проверить снова", "acc:verify:%s" % serial)],
        [("📄 К сертификату", "acc:show:%s" % serial)],
        [("◀️ К списку", "acc:list")],
    ]
    return text_full, rows


_DENY_LABELS = {
    "not_allowed": "действие не разрешено",
    "cooldown": "повтор слишком рано — подождите cooldown",
    "busy": "другая операция уже выполняется",
    "unknown_token": "кнопка устарела — откройте экран заново",
    "wrong_user": "подтверждение чужое или устарело",
    "expired": "время подтверждения истекло (120 с)",
}


def confirm_screen(serial: str, device: str, token: str) -> tuple:
    text = ("⚠️ *Подтвердите ОТЗЫВ сертификата*\n\n"
            "Сертификат: `%s`\nУстройство: `%s`\n\n"
            "Действие необратимо: сертификат перестанет принимать SSH-вход, "
            "KRL будет доставлен на оба сервера."
            % (md_escape(str(serial)), md_escape(str(device))))
    rows = [
        [("✅ Подтвердить отзыв", "acc:revconf:%s" % token)],
        [("❌ Отмена", "acc:show:%s" % serial)],
    ]
    return text, rows


def confirm_device_screen(device: str, token: str) -> tuple:
    text = ("⚠️ *Подтвердите ОТЗЫВ ВСЕГО УСТРОЙСТВА*\n\n"
            "Устройство: `%s`\n\n"
            "Все его активные сертификаты будут отозваны (необратимо)."
            % md_escape(str(device)))
    rows = [
        [("✅ Подтвердить отзыв устройства", "acc:devconf:%s" % token)],
        [("❌ Отмена", "acc:list")],
    ]
    return text, rows


def result_screen(kind: str, target: str, res: dict) -> tuple:
    """Итог revoke/revoke-device: rc 0 = REVOKED, 2 = PENDING (частичный)."""
    rc = res.get("rc")
    text = (res.get("text") or "").strip()
    if rc == 0:
        head = "✅ *Отозвано (REVOKED)*"
        note = "KRL доставлен на оба сервера."
    elif rc == 2:
        head = "🟡 *Статус: PENDING*"
        note = ("Реестр обновлён, но KRL ещё не доставлен на GMKtec. "
                "Через несколько минут нажмите «Проверить» — статус "
                "станет CONSISTENT автоматически.")
    else:
        head = "❌ *Ошибка отзыва*"
        note = "Реестр мог не измениться. Смотрите детали ниже."
    label = "сертификат %s" % target if kind == "serial" else "устройство %s" % target
    body = "%s\n\n%s: %s\n%s\n\n```\n%s\n```" % (
        head, "Сертификат" if kind == "serial" else "Устройство",
        md_escape(str(target)), md_escape(note), (text or "(без вывода)")[:2500])
    if kind == "serial":
        rows = [[("🩺 Проверить", "acc:verify:%s" % target)],
                [("◀️ К списку", "acc:list")]]
    else:
        rows = [[("◀️ К списку", "acc:list")]]
    return body, rows


def deny_answer(reason: str) -> str:
    return "⛔ %s" % _DENY_LABELS.get(reason, "действие отклонено (%s)" % reason)