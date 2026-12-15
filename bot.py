import os
import asyncio

SSH_KEY_PATH = os.environ.get(
    "SSH_KEY_PATH", "/run/secrets/mybot_ssh_key"
)
# ФА-3 (2026-12-10): закреплённые host keys (в образе копируется Dockerfile).
# Путь переопределяется через SSH_KNOWN_HOSTS (нужно для тестов unknown/changed key).
SSH_KNOWN_HOSTS = os.environ.get(
    "SSH_KNOWN_HOSTS", "/app/ssh_known_hosts"
)
import json
import hashlib
import re
import shlex
import subprocess
import time
import threading

# Locks for background jobs running through asyncio.to_thread.
_BACKUP_LOCK = threading.Lock()
_AUTOHEAL_LOCK = threading.Lock()
_SCHEDULER_LOCK = threading.RLock()
import psutil
import docker
import metrics_store
import security_store
import alert_engine
import overview_ui
import apps_registry
import menu_ui
import alerts_ui
import security_ui
import dns_probe
import backup_status
import network_collector
import network_config
import network_store
import network_diagnostics
import network_ui
import network_topology
import network_analytics
import network_alerts
import infra_model
import infra_store
import storage_ui
import bot_health
import action_registry
import access_center
from datetime import datetime, timedelta
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup, ReplyKeyboardMarkup, KeyboardButton, WebAppInfo
from telegram.ext import ApplicationBuilder, CommandHandler, CallbackQueryHandler, ContextTypes, MessageHandler, filters
from telegram.request import HTTPXRequest
def host_run(command, timeout=10):
    """Выполняет команду на хосте через SSH"""
    try:
        result = subprocess.run(
            [
                "ssh",
                "-i",
                SSH_KEY_PATH,
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "UserKnownHostsFile=" + SSH_KNOWN_HOSTS,
                "-o",
                "LogLevel=ERROR",
                "-p",
                "2222",
                "adelf@172.17.0.1",
                command,
            ],
            capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return "⏰ SSH timeout"
    except Exception as e:
        return f"❌ SSH error: {e}"

    out = (result.stdout or "").strip()
    err = (result.stderr or "").strip()
    if out:
        return out
    if err:
        return err
    rc = getattr(result, "returncode", "unknown")
    if rc == 0:
        return ""
    return f"❌ SSH exit_code={rc}"



TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
if not TOKEN:
    raise RuntimeError("TELEGRAM_BOT_TOKEN is not configured")
PROXY_URL = os.getenv("PROXY_URL", None)
# Spec 3.8.0 §3/§18: the bot MUST run without BOT_ACCESS_PASSWORD. The env
# value is used only as a one-time bootstrap/migration seed (break-glass) via
# get_security_store(); a missing env password never crashes the import
# (mybot-deploy pre-flight imports bot.py).
ACCESS_PASSWORD = os.environ.get("BOT_ACCESS_PASSWORD", "").strip()
ADMIN_ID = None
ADMIN_IDS = set()
_raw_admin_ids = os.getenv("ADMIN_IDS", "").strip()
if _raw_admin_ids:
    for part in _raw_admin_ids.split(","):
        part = part.strip()
        if part.isdigit():
            ADMIN_IDS.add(int(part))
if ADMIN_IDS and ADMIN_ID is None:
    # Для мониторинга и “одного” получателя алертов берём первый admin из списка.
    ADMIN_ID = next(iter(ADMIN_IDS))

# ═══ Spec 3.8.0 §3/§4: persistent password authentication ═══
# Any Telegram account may reach /start and request the access password.
# Admin privileges are granted ONLY after a successful password check and
# live in a durable session in the security store. ADMIN_IDS is optional
# metadata (legacy alert allowlist) and never gates /start.

AUTH_MAX_ATTEMPTS = 5   # legacy default; effective limits come from settings
AUTH_BLOCK_SECONDS = 900
AUTH_SESSION_TTL_SECONDS = int(os.getenv("AUTH_SESSION_TTL_SECONDS", "28800"))

# In-memory TTL state for password challenges (§6 item 7): uid -> monotonic
# deadline. Deliberately ephemeral: restarting the bot only ends unfinished
# login dialogs; account blocks and sessions persist in the store.
_AUTH_CHALLENGES = {}

# Bounded update dedup (§6 item 8): processed update ids, insertion-ordered,
# evicted oldest-first at the cap.
_SEEN_UPDATES = {}
_SEEN_UPDATES_MAX = 4096

# Per-user sliding-window rate limit for commands/callbacks (§6 item 9).
# Generous bounds: protection against floods, not against real users.
_RATE_HITS = {}
_RATE_MAX = 30
_RATE_WINDOW = 10.0


def _seen_update(update_id):
    """True if this update was already processed (dedup); records new ids."""
    if update_id is None:
        return False
    if update_id in _SEEN_UPDATES:
        return True
    _SEEN_UPDATES[update_id] = True
    while len(_SEEN_UPDATES) > _SEEN_UPDATES_MAX:
        _SEEN_UPDATES.pop(next(iter(_SEEN_UPDATES)))
    return False


def _rate_ok(user_id):
    """Sliding-window per-user limit; fail-open on errors."""
    if user_id is None:
        return True
    now = time.monotonic()
    try:
        hits = [t for t in _RATE_HITS.get(user_id, ()) if now - t < _RATE_WINDOW]
        if len(hits) >= _RATE_MAX:
            _RATE_HITS[user_id] = hits
            return False
        hits.append(now)
        _RATE_HITS[user_id] = hits
        return True
    except Exception:
        return True


# --- Устойчивость ответов на callback и троттлинг логов (этап 5) --------------
# При деградированном транспорте Telegram answerCallbackQuery может идти дольше
# 10-секундного TTL запроса; тогда Telegram отвечает BadRequest «Query is too
# old», и раньше это убивало ВЕСЬ callback-обработчик (кнопки не работали,
# логи захлёбывались traceback'ами). Теперь ответ отправляется задачей, ждём
# не дольше _ANSWER_GRACE секунд и в любом случае продолжаем обработку:
# основной ответ пользователь получает через edit_message_text (у правки нет TTL).

_ANSWER_TASKS = set()
_ANSWER_GRACE = 2.0
_ANSWER_MAX_PENDING = 16
_RATE_LIMITED_LOG_TS = {}


def _rate_limited_log(key, message, interval=60.0):
    """Печатает сообщение не чаще одного раза в `interval` на ключ (антифлуд)."""
    now = time.monotonic()
    # Дефолт 0.0 некорректен: на свеже загруженной машине time.monotonic()
    # (CLOCK_MONOTONIC = uptime) может быть меньше interval, и ПЕРВЫЙ лог
    # ошибочно считался «уже троттленым» (красный CI: пустой stdout).
    # Отсутствие записи в словаре означает «печатать всегда».
    last = _RATE_LIMITED_LOG_TS.get(key)
    if last is not None and now - last < interval:
        return
    _RATE_LIMITED_LOG_TS[key] = now
    print(message, flush=True)


def _answer_task_done(task):
    _ANSWER_TASKS.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is None:
        return
    _rate_limited_log(
        "answer_failed",
        "[callback] answer failed: %s (основной ответ уходит через edit)"
        % type(exc).__name__,
        interval=300.0,
    )


async def _safe_answer(q, *args, timeout=_ANSWER_GRACE, **kwargs):
    """q.answer(), который не блокирует и не роняет обработчик.

    При здоровом транспорте возвращается сразу после отправки ответа; при
    деградации перестаёт ждать через `timeout` секунд, а задача завершается
    или падает в фоне (ошибки логируются с троттлингом; не более
    _ANSWER_MAX_PENDING одновременных задач).
    """
    if len(_ANSWER_TASKS) >= _ANSWER_MAX_PENDING:
        return
    try:
        task = asyncio.ensure_future(q.answer(*args, **kwargs))
    except Exception:
        return
    _ANSWER_TASKS.add(task)
    task.add_done_callback(_answer_task_done)
    await asyncio.wait({task}, timeout=timeout)


async def global_error_handler(update, context):
    """Глобальный обработчик ошибок PTB (этап 5): вместо traceback-шквала —
    структурированный лог с троттлингом. Просроченные callback-запросы
    (BadRequest «Query is too old») ожидаемы при деградации транспорта и
    логируются не чаще раза в 5 минут; Conflict виден, но не спа-молит."""
    exc = getattr(context, "error", None)
    if exc is None:
        return
    name = type(exc).__name__
    if name == "BadRequest":
        msg = str(exc)
        if "Query is too old" in msg or "query id is invalid" in msg:
            _rate_limited_log(
                "err_stale_query",
                "[errors] просроченный callback-запрос: %s" % msg[:120],
                interval=300.0,
            )
            return
        _rate_limited_log("err_bad_request",
                          "[errors] BadRequest: %s" % msg[:160], interval=60.0)
        return
    if name == "Conflict":
        _rate_limited_log(
            "err_conflict",
            "[errors] Conflict: второй consumer getUpdates с тем же токеном",
            interval=300.0,
        )
        return
    _rate_limited_log("err_other",
                      "[errors] необработанное исключение %s: %s"
                      % (name, str(exc)[:160]),
                      interval=60.0)


def user_is_admin(user_id):
    """Admin access = a successful password check with a live durable session.

    Spec 3.8.0 §3: ADMIN_IDS does NOT gate access and AUTHENTICATED_USERS no
    longer exists; session state lives in the security store and survives
    restarts. Fail-closed on any store error — no legacy in-memory fallback.
    """
    if user_id is None:
        return False
    try:
        return bool(get_security_store().user_is_authenticated(user_id, time.time()))
    except Exception:
        return False


def alert_recipients():
    """Spec 3.8.0 §7: authorized accounts with notifications enabled.

    Recipients come exclusively from authorized_accounts (logged-in users,
    not blocked, notify_enabled). No ADMIN_ID dynamic fallback: an empty set
    means alerts are computed and persisted but delivery is safely skipped.
    """
    try:
        return set(get_security_store().notify_recipients())
    except Exception:
        return set()


def _classify_telegram_error(exc):
    """Map a Telegram send failure to an outbox delivery category (§7).

    Returns (category, retry_after_seconds). Permanent chat errors go straight
    to the dead-letter queue; rate limits honour Telegram's retry_after hint.
    """
    text = str(exc).lower()
    m = re.search(r"retry after (\d+)", text)
    if "too many requests" in text or "retry after" in text:
        retry_after = int(m.group(1)) if m else None
        return security_store.CAT_RATE_LIMIT, retry_after
    if ("chat not found" in text or "bot was blocked" in text
            or "user is deactivated" in text or "peer id invalid" in text
            or "chat_id" in text and "not found" in text):
        return security_store.CAT_CHAT, None
    if "timeout" in text or "timed out" in text or "network" in text \
            or "connection" in text:
        return security_store.CAT_NETWORK, None
    return security_store.CAT_UNKNOWN, None


def _alert_markup(callback_data):
    label = "📊 Статус" if callback_data == "status" else "🌐 Сеть"
    return InlineKeyboardMarkup([[InlineKeyboardButton(label, callback_data=callback_data)]])


async def outbox_dispatch_once(context, limit=5):
    """One durable-outbox pass (§7): claim due events, deliver per recipient,
    record each result. Crash-safe: events stuck in SENDING are re-claimed
    after SENDING_STALE_SECONDS. Returns (sent, failed) for this pass.

    Recipients are re-checked at delivery time: an account blocked, muted, or
    logged out since enqueue is skipped permanently (dead-letter CAT_AUTH, no
    retry storm).
    Exceptions are logged by class name only — never IDs or payloads.
    """
    sent = failed = 0
    try:
        store = get_security_store()
        due = await asyncio.to_thread(store.outbox_claim, None, limit)
    except Exception:
        return 0, 0
    if not due:
        return 0, 0
    try:
        active = alert_recipients()
    except Exception:
        active = set()
    for ev in due:
        payload = ev.get("payload") or {}
        text = payload.get("text") or ""
        cb = payload.get("callback_data")
        try:
            deliveries = await asyncio.to_thread(store.outbox_deliveries, ev["id"])
        except Exception:
            continue
        pending = [d for d in deliveries
                   if d.get("state") not in ("SENT", "DEAD_LETTER", "FAILED")]
        if not pending:
            continue

        async def _deliver(d):
            """Одна доставка: send + запись результата. Никогда не бросает."""
            uid = d["user_id"]
            ok, err, cat, retry_after = False, "", security_store.CAT_UNKNOWN, None
            if uid not in active:
                # Получатель более не авторизован (выход/отзыв сессий/блок/
                # mute) — permanent dead letter с отдельной категорией
                # (ФТЗ §3.2/§3.4): история события сохраняется, повторная
                # доставка не использует недействительную сессию, шторма
                # повторов не возникает.
                err, cat = "recipient not authorized", security_store.CAT_AUTH
            else:
                try:
                    kwargs = {"chat_id": uid, "text": text, "parse_mode": "Markdown"}
                    if cb:
                        kwargs["reply_markup"] = _alert_markup(cb)
                    await context.bot.send_message(**kwargs)
                    ok = True
                except Exception as e:
                    err = type(e).__name__
                    cat, retry_after = _classify_telegram_error(e)
            try:
                await asyncio.to_thread(store.outbox_record_delivery,
                                        ev["id"], d["id"], ok, err, cat, retry_after)
            except Exception:
                return False, ""
            return ok, err

        # Параллельно в пределах события: при деградированном транспорте
        # (десятки секунд на вызов) последовательная отправка раздувала батч
        # и вызывала наложения job-проходов. Семафор ограничивает одновременные
        # отправки этого прохода.
        sem = asyncio.Semaphore(8)

        async def _deliver_gated(d):
            async with sem:
                return await _deliver(d)

        results = await asyncio.gather(*[_deliver_gated(d) for d in pending],
                                       return_exceptions=True)
        for r in results:
            if isinstance(r, BaseException):
                failed += 1
                continue
            ok, err = r
            if ok:
                sent += 1
            else:
                failed += 1
                print(f"[outbox] delivery failed: {err} "
                      f"({sent} sent this pass)", flush=True)
    return sent, failed


async def outbox_dispatch_job(context):
    """Scheduled dispatcher (every 30 s). Never crashes the app (§7/§13)."""
    _JOB_REGISTRY.record_run("outbox_dispatch")
    try:
        await outbox_dispatch_once(context)
    except Exception as e:
        _JOB_REGISTRY.record_run("outbox_dispatch", error=type(e).__name__)
        print(f"[outbox] dispatch error: {type(e).__name__}", flush=True)


async def send_alerts(context, alerts, callback_data="status"):
    """Durable alerts: save to the outbox first, then attempt delivery (§7).

    Returns (sent, failed) for the immediate pass. Duplicate events within a
    5-minute window are suppressed by the idempotency key, so a repeating
    monitor never floods the queue but never loses a distinct alert either.
    Exception text and recipient IDs are never logged (§3.1.10).
    """
    recipients = sorted(alert_recipients())
    if not recipients:
        return 0, 0
    text = "🚨 *ALERT!*\n\n" + "\n".join(alerts)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    key = security_store.make_idempotency_key(
        "alerts", f"{digest}:{int(time.time() // 300)}")
    try:
        store = get_security_store()
        await asyncio.to_thread(store.outbox_enqueue, incident="alerts",
                                payload={"text": text, "callback_data": callback_data},
                                idempotency_key=key, recipients=recipients)
    except Exception:
        return 0, 0
    return await outbox_dispatch_once(context)


SERVICES = ["docker", "cloudflared", "xray", "noip2", "fail2ban", "tor@default", "ssh", "ufw"]

# -- TG-VIDEO section --
TGV_SERVICE = "tg-video.service"
TGV_HEALTH_URL = "http://127.0.0.1:8080/healthz"
# ФТЗ Этап C (2026-12-10): вход в Mini App переведён на Tailscale Funnel.
# Worker B (tg-video-proxy…workers.dev) глобально недоступен на участке
# CF→origin: HTTP 525 «SSL handshake failed» спустя ~60 с через два
# заведомо исправных CF-edge, check-host.net 6/6 таймаутов. Origin
# (Funnel → FastAPI 127.0.0.1:8080) здоров и отдаёт то же приложение
# (побайтовая сверка: / = 79375B, /static/ui-posts.js = 48597B,
# /api/state = 401 «missing init data»). Приложение origin-независимо:
# Telegram initData проверяется на каждый API-вызов, Worker B (src/index.js)
# — чистый прокси без инъекции заголовков. Worker B остаётся развёрнут;
# откат — вернуть константу на workers.dev-URL после прохождения
# contract-check.sh в репозитории tg-video.
TGV_PUBLIC_URL = "https://mysw.taildbba3c.ts.net/"

# Plan A (2026-12-12): вторая независимая публичная точка входа в mymp4 —
# VPS 84.54.56.81 (nginx :8443, IP-сертификат LE -> tailnet 100.116.158.118:443
# -> Tailscale Funnel -> FastAPI 127.0.0.1:8080). Нужна, когда edge Tailscale
# Funnel (185.40.234.0/24) недоступен на egress устройства пользователя.
# Опциональная: читается из env (runtime mybot.env); пустое или не-HTTPS
# значение => дополнительная кнопка НЕ показывается, основная Funnel-кнопка
# не затрагивается. Подробности: gmktec-infra (Plan A, 12.12.2026).
def _is_https_url(u):
    return (isinstance(u, str) and u.startswith("https://")
            and len(u) > len("https://") and not any(c.isspace() for c in u))


def tgv_ru_url():
    """Валидированный RU-fallback URL; пустая строка, если не задан/невалиден."""
    u = os.getenv("TGV_RU_PUBLIC_URL", "").strip()
    return u if _is_https_url(u) else ""
TGV_DB = "/home/adelf/projects/tg-video/data/data.db"
TGV_DATA_DIR = "/home/adelf/projects/tg-video/data"
TGV_MT_PROXY = "127.0.0.1:1443"
TGV_SVC_NAME = "tg-video.service"

alert_cooldown = {}
command_history = []
prev_net = psutil.net_io_counters()
prev_net_time = datetime.now()

disk_last_source = "container"
disk_last_error = ""

def init_docker_client():
    """Создаёт Docker клиент с явной проверкой доступности (ping).
    Возвращает None, если Docker недоступен — бот продолжает работать."""
    try:
        client = docker.from_env()
        client.ping()
        return client
    except Exception:
        return None

docker_client = init_docker_client()

# Интервал (секунды) между попытками переподключения к Docker.
DOCKER_RECONNECT_INTERVAL = 30

DATA_DIR = "/app/data"
BACKUP_CONFIG_FILE = os.path.join(DATA_DIR, "backup_config.json")
AUTOHEAL_CONFIG_FILE = os.path.join(DATA_DIR, "autoheal_config.json")
SCHEDULES_FILE = os.path.join(DATA_DIR, "schedules.json")
AUDIT_LOG_FILE = os.path.join(DATA_DIR, "audit.log")
PLUGIN_CONFIG_FILE = os.path.join(DATA_DIR, "plugins.json")
DOCKER_MONITOR_STATE_FILE = os.path.join(DATA_DIR, "docker_monitor_state.json")
METRICS_DB_FILE = os.path.join(DATA_DIR, "metrics.db")
_metrics_store = None
_metrics_prune_counter = {"n": 0}

def get_metrics_store():
    """Lazy SQLite metrics store (WAL). Path is overridable for tests."""
    global _metrics_store
    if _metrics_store is None:
        ensure_data_dir()
        _metrics_store = metrics_store.MetricsStore(METRICS_DB_FILE)
    return _metrics_store

_security_store = None
_owner_pw_warned = False

def get_security_store():
    """Lazy security store. Shares metrics.db per spec 3.8.0 §5 (no second DB).

    First initialization performs a one-time, idempotent migration of the
    legacy BOT_ACCESS_PASSWORD env value: it seeds a credential ONLY when the
    credentials table is empty and never rotates an existing password. With no
    env password the bot still runs — it simply refuses admin access until the
    owner sets a password (§3), after warning the owner once per process.
    """
    global _security_store
    if _security_store is None:
        ensure_data_dir()
        _security_store = security_store.SecurityStore(METRICS_DB_FILE)
        if ACCESS_PASSWORD:
            _security_store.bootstrap_env_password(ACCESS_PASSWORD)
    return _security_store

_net_store = None

def get_net_store():
    """Lazy probe-history store (3.8.1 §5). Shares metrics.db like the
    security store — no second database file."""
    global _net_store
    if _net_store is None:
        ensure_data_dir()
        _net_store = network_store.NetworkStore(METRICS_DB_FILE)
    return _net_store

_infra_store = None

def get_infra_store():
    """Lazy 3.9.0 infra store (A2). Shares metrics.db — the legacy `samples`
    table and all pre-3.9.0 data stay untouched (additive migration)."""
    global _infra_store
    if _infra_store is None:
        ensure_data_dir()
        _infra_store = infra_store.InfraStore(METRICS_DB_FILE)
    return _infra_store


def _record_incident_events(events: list) -> None:
    """Bridge alert-engine events into the durable incident store (3.9.0 §7).

    Best-effort: a storage failure must never break the alert tick - the
    engine state + alert_state.json remain the fallback. No parallel alert
    engine: same events, same engine, SQLite is only the durable timeline.
    """
    if not events:
        return
    try:
        store = get_infra_store()
        for ev in events:
            store.incident_upsert(
                str(ev.get("rule") or ""),
                infra_store.InfraStore.incident_event_from_engine(ev))
    except Exception as e:
        print(f"[incidents] persist error: {type(e).__name__}: {e}", flush=True)

# ---- Bot Health Center (3.9.0, A6) --------------------------------------
_JOB_REGISTRY = bot_health.JobRegistry()
_bot_health_state = {
    "loop_lag_ms": None, "loop_lag_ts": None,
    "sqlite": None, "sqlite_ts": None,
}

# ---- Access Center (этап 5.3: SSH-сертификаты, реестр устройств) ------------
# Конфигурация только из окружения (репозиторий публичный — ничего не
# захардкожено): SWBOT_OPS_HOST пуст -> функция честно показывает
# «центр не настроен». Канал — выделенный ключ swbot_ops + forced-command
# обёртка swbot-ops на VPS (whitelist операций; второй реестр не создаётся).
ACC_OPS_HOST = os.environ.get("SWBOT_OPS_HOST", "").strip()
ACC_OPS_USER = os.environ.get("SWBOT_OPS_USER", "adelf").strip() or "adelf"
ACC_OPS_KEY = os.environ.get("SWBOT_OPS_KEY", "/run/secrets/swbot_ops_key").strip()
ACC_STATE_FILE = os.path.join(DATA_DIR, "acc_events_state.json")
_ACC_GUARD = access_center.AccGuard()
_ACC_PENDING = access_center.PendingTargets()
_acc_ops_cache = None


def _acc_ops():
    """Ленивая сборка канала VPS; None если SWBOT_OPS_HOST не задан."""
    global _acc_ops_cache
    if not ACC_OPS_HOST:
        return None
    if _acc_ops_cache is None:
        _acc_ops_cache = access_center.VpsOps(
            ACC_OPS_HOST, ACC_OPS_USER, ACC_OPS_KEY)
    return _acc_ops_cache

# ---- Ops Action Registry (3.9.0, §4/§13) ----------------------------------
# Default-deny allowlist for container/service control. The allowlist file
# sits next to the metrics DB; editing it on the host takes effect without
# a restart (mtime-based reload).
OPS_ALLOWLIST_FILE = os.path.join(DATA_DIR, "ops_allowlist.json")
_ACTION_REGISTRY = action_registry.ActionRegistry(
    action_registry.load_allowlist(OPS_ALLOWLIST_FILE))
_ops_allowlist_mtime = None
UNIT_NAME_RE = re.compile(r"[A-Za-z0-9@._-]{1,128}")


def _refresh_ops_allowlist():
    global _ops_allowlist_mtime
    try:
        mtime = os.path.getmtime(OPS_ALLOWLIST_FILE)
    except OSError:
        mtime = None
    if mtime != _ops_allowlist_mtime:
        _ops_allowlist_mtime = mtime
        _ACTION_REGISTRY.set_allowlist(
            action_registry.load_allowlist(OPS_ALLOWLIST_FILE))


async def _ops_verify_container(name, action):
    """Poll container state against EXPECTED_STATE; never assume success."""
    expected = action_registry.EXPECTED_STATE.get(action)
    state = "?"
    for _ in range(10):
        try:
            state = docker_client.containers.get(name).status
        except Exception:
            state = "gone"
        if state == expected:
            return "ok"
        await asyncio.sleep(1.0)
    return f"state={state}"


async def _ops_verify_service(unit, action):
    """systemctl is-active verification loop (start->active, stop->inactive)."""
    expected = action_registry.EXPECTED_STATE.get(action)
    state = "?"
    for _ in range(10):
        out = await asyncio.to_thread(host_run, f"systemctl is-active {unit}")
        out = (out or "").strip()
        state = out.splitlines()[0] if out else "?"
        if (expected == "active" and state == "active") or (
                expected == "inactive" and state in ("inactive", "failed", "unknown")):
            return "ok"
        await asyncio.sleep(1.0)
    return f"state={state}"


def get_bot_health_state() -> dict:
    """Latest bot_health_job readings; UI reads this (never fabricates)."""
    return _bot_health_state


async def bot_health_job(context: ContextTypes.DEFAULT_TYPE):
    """30 s job: event-loop lag every tick, SQLite freshness every 5 min.

    SQLite health runs on bot_health.sqlite_health's OWN connection - it does
    not trust the store the bot normally uses (spec §9).
    """
    st = _bot_health_state
    try:
        lag = await bot_health.measure_loop_lag_ms()
        st["loop_lag_ms"] = lag
        st["loop_lag_ts"] = int(time.time())
    except Exception:
        pass
    now = int(time.time())
    if st["sqlite"] is None or now - (st["sqlite_ts"] or 0) >= bot_health.SQLITE_CHECK_INTERVAL_SEC:
        try:
            st["sqlite"] = await asyncio.to_thread(bot_health.sqlite_health, METRICS_DB_FILE, now)
            st["sqlite_ts"] = now
        except Exception:
            st["sqlite"] = {"error": "check_failed"}


ALERT_CONFIG_FILE = os.path.join(DATA_DIR, "alert_config.json")
ALERT_STATE_FILE = os.path.join(DATA_DIR, "alert_state.json")
_alert_engine = None

ALERT_RULE_LABELS = {
    "cpu": "CPU", "ram": "RAM", "temp": "Температура", "disk": "Диск",
    "internet": "Интернет", "telegram_api": "Telegram API", "docker_api": "Docker API",
    "backup_staleness": "Бэкапы", "service_down": "Сервис", "container_exit": "Контейнер",
    "net_internet": "Интернет (пробы)", "net_dns": "DNS", "net_gateway": "Шлюз",
    "net_default_route": "Default route", "net_phys_down": "Физ. интерфейсы",
    "net_tailscale": "Tailscale", "net_cloud_peer": "Cloud peer",
    "net_probe_failures": "Сбой проб", "net_iface_errors": "Ошибки интерфейсов",
}

def get_alert_engine():
    """Lazy Alert Engine; config and state persist in DATA_DIR (JSON, atomic)."""
    global _alert_engine
    if _alert_engine is None:
        ensure_data_dir()
        cfg = load_json_file(ALERT_CONFIG_FILE, {})
        st = load_json_file(ALERT_STATE_FILE, {})
        _alert_engine = alert_engine.AlertEngine(
            cfg if isinstance(cfg, dict) else {},
            st if isinstance(st, dict) else {},
        )
    return _alert_engine

def reload_alert_config():
    global _alert_engine
    _alert_engine = None
    return get_alert_engine()

def format_alert_event(ev: dict) -> str:
    label = ALERT_RULE_LABELS.get(ev.get("rule", ""), ev.get("rule", "?"))
    val = ev.get("value")
    if ev.get("type") == "alert":
        sev = "CRITICAL" if int(ev.get("level", 1)) >= 2 else "WARNING"
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            valtxt = str(val)
        else:
            valtxt = f"{val:.1f}"
        return f"🔥 {label}: `{valtxt}` — {sev}"
    return "✅ {0}: восстановлено".format(label)
docker_manual_stops = set()
docker_unexpected_exits = {}
docker_event_since = 0
docker_event_lock = threading.RLock()
docker_event_thread = None

DEFAULT_BACKUP_CONFIG = {
    "paths": ["/home/adelf/projects"],
    "retention_days": 14,
    "backup_root": "/home/adelf/backups",
    "last_file": "",
    "last_status": "",
    "last_run_ts": 0,
}
DEFAULT_AUTOHEAL_CONFIG = {
    "enabled": True,
    "services": {svc: True for svc in SERVICES},
    "max_restarts_per_hour": 6,
}

autoheal_restart_history = {}
plugin_registry = {}

# ═══════════════════════════════════════════════════════════════
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ═══════════════════════════════════════════════════════════════

def progress_bar(percent, length=10):
    try:
        percent = float(percent)
    except Exception:
        percent = 0
    filled = int(length * percent / 100)
    bar = "█" * filled + "░" * (length - filled)
    return f"[{bar}] {percent:.1f}%"

def get_cpu_temp():
    try:
        result = subprocess.run(["cat", "/sys/class/thermal/thermal_zone0/temp"],
                                capture_output=True, text=True)
        if result.returncode == 0:
            return f"{int(result.stdout.strip()) / 1000:.0f}°C"
    except Exception:
        pass
    return "н/д"

def ensure_data_dir():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except Exception:
        pass

def load_json_file(path: str, default: dict | list):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def save_json_file(path: str, data) -> None:
    ensure_data_dir()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)

def make_task_id() -> str:
    # urandom: time.time() имеет грубое разрешение (Windows ~15ms);
    # два вызова в одном тике давали одинаковый id (коллизия задач).
    raw = f"{time.time()}-{os.getpid()}-{os.urandom(8).hex()}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:10]

def now_ts() -> int:
    return int(time.time())

def human_dt(ts: int | float | None) -> str:
    if not ts:
        return "—"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%d.%m %H:%M")
    except Exception:
        return "—"

def compute_next_run(task: dict, base_ts: int | None = None) -> int:
    base_ts = int(base_ts or now_ts())
    t = task.get("schedule_type", "interval")
    if t == "interval":
        sec = int(task.get("interval_sec", 300))
        sec = max(30, sec)
        return base_ts + sec
    if t == "daily":
        hhmm = task.get("daily_time", "03:00")
        try:
            hh, mm = hhmm.split(":", 1)
            hh = int(hh)
            mm = int(mm)
            if not (0 <= hh <= 23 and 0 <= mm <= 59):
                raise ValueError("invalid")
        except Exception:
            hh, mm = 3, 0
        dt = datetime.fromtimestamp(base_ts)
        run = dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if run.timestamp() <= base_ts:
            run += timedelta(days=1)
        return int(run.timestamp())
    if t == "weekly":
        weekday = int(task.get("weekday", 0))  # 0=Monday
        hhmm = task.get("daily_time", "03:00")
        try:
            hh, mm = hhmm.split(":", 1)
            hh = int(hh)
            mm = int(mm)
        except Exception:
            hh, mm = 3, 0
        dt = datetime.fromtimestamp(base_ts)
        days = (weekday - dt.weekday()) % 7
        run = dt.replace(hour=hh, minute=mm, second=0, microsecond=0) + timedelta(days=days)
        if run.timestamp() <= base_ts:
            run += timedelta(days=7)
        return int(run.timestamp())
    if t == "once":
        return int(task.get("run_at_ts", base_ts + 60))
    return base_ts + 300

def task_kind_label(task: dict) -> str:
    kind = task.get("kind", "shell")
    if kind == "shell":
        return "cmd"
    if kind == "backup":
        return "backup"
    if kind == "service":
        return "service"
    if kind == "apt":
        return "apt"
    return kind

def load_runtime_configs():
    backup_cfg = load_json_file(BACKUP_CONFIG_FILE, DEFAULT_BACKUP_CONFIG.copy())
    if not isinstance(backup_cfg, dict):
        backup_cfg = DEFAULT_BACKUP_CONFIG.copy()
    for k, v in DEFAULT_BACKUP_CONFIG.items():
        backup_cfg.setdefault(k, v)

    autoheal_cfg = load_json_file(AUTOHEAL_CONFIG_FILE, DEFAULT_AUTOHEAL_CONFIG.copy())
    if not isinstance(autoheal_cfg, dict):
        autoheal_cfg = DEFAULT_AUTOHEAL_CONFIG.copy()
    autoheal_cfg.setdefault("enabled", True)
    autoheal_cfg.setdefault("services", {})
    autoheal_cfg.setdefault("max_restarts_per_hour", 6)
    for svc in SERVICES:
        autoheal_cfg["services"].setdefault(svc, True)

    schedules = load_json_file(SCHEDULES_FILE, [])
    if not isinstance(schedules, list):
        schedules = []
    for t in schedules:
        t.setdefault("id", make_task_id())
        t.setdefault("name", f"Task-{t['id'][:5]}")
        t.setdefault("enabled", True)
        t.setdefault("kind", "shell")
        t.setdefault("created_ts", now_ts())
        t.setdefault("schedule_type", "interval")
        t.setdefault("interval_sec", 300)
        t.setdefault("next_run_ts", compute_next_run(t))
        t.setdefault("last_run_ts", 0)
        t.setdefault("last_status", "")
    return backup_cfg, autoheal_cfg, schedules

def save_all_configs():
    save_json_file(BACKUP_CONFIG_FILE, backup_config)
    save_json_file(AUTOHEAL_CONFIG_FILE, autoheal_config)
    save_json_file(SCHEDULES_FILE, schedules)

backup_config, autoheal_config, schedules = load_runtime_configs()

def append_audit(user_id: int | None, action: str, status: str = "ok", details: str = "") -> None:
    ensure_data_dir()
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "user_id": user_id,
        "action": action,
        "status": status,
        "details": redact_sensitive_data(details or "")[:4000],
    }
    try:
        # Simple size-based rotation: >1 MB -> audit.log.1 (one generation).
        if os.path.exists(AUDIT_LOG_FILE) and os.path.getsize(AUDIT_LOG_FILE) > 1_000_000:
            os.replace(AUDIT_LOG_FILE, AUDIT_LOG_FILE + ".1")
    except Exception:
        pass
    try:
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass

def read_audit_tail(max_lines: int = 80) -> list[dict]:
    try:
        with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()[-max_lines:]
        out = []
        for ln in lines:
            try:
                out.append(json.loads(ln))
            except Exception:
                continue
        return out
    except Exception:
        return []

def export_audit_text(max_lines: int = 500) -> str:
    rows = read_audit_tail(max_lines=max_lines)
    if not rows:
        return "audit log is empty"
    lines = []
    for r in rows:
        lines.append(
            f"{r.get('ts')} | uid={r.get('user_id')} | {r.get('action')} | {r.get('status')} | {r.get('details')}"
        )
    return "\n".join(lines)

def register_plugin(name: str, description: str, command: str) -> None:
    plugin_registry[name] = {
        "name": name,
        "description": description,
        "command": command,
    }

def load_plugins() -> None:
    # Built-in plugins.
    register_plugin("disk_overview", "Сводка по дискам (lsblk+df)", "lsblk -o NAME,SIZE,FSTYPE,TYPE,MOUNTPOINT && df -h")
    register_plugin("network_quick", "Сеть и маршруты", "ip -brief a && ip route")
    register_plugin("docker_quick", "Docker summary", "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Image}}'")
    # Optional external plugins (JSON list of {name, description, command}).
    ext = load_json_file(PLUGIN_CONFIG_FILE, [])
    if isinstance(ext, list):
        for p in ext:
            if not isinstance(p, dict):
                continue
            name = str(p.get("name") or "").strip()
            cmd = str(p.get("command") or "").strip()
            desc = str(p.get("description") or "custom")
            if name and cmd:
                register_plugin(name, desc, cmd)

def plugin_menu_text() -> str:
    if not plugin_registry:
        return "🧩 *Плагины*\n\nПока пусто."
    lines = []
    for k, v in plugin_registry.items():
        lines.append(f"- `{k}`: {v.get('description')}")
    return "🧩 *Плагины*\n\n" + "\n".join(lines)

def plugin_menu_keyboard() -> list:
    kb = []
    row = []
    for k in plugin_registry.keys():
        row.append(InlineKeyboardButton(k, callback_data=f"plugin_run_{k[:32]}"))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([InlineKeyboardButton("🔄 Обновить", callback_data="plugins_menu")])
    return kb

def run_plugin(name: str) -> tuple[bool, str]:
    p = plugin_registry.get(name)
    if not p:
        return False, "plugin not found"
    out = host_run(p.get("command", ""), timeout=60)
    if out.startswith("❌") or out.startswith("⏰"):
        return False, out
    return True, truncate_long_output(sanitize_codeblock(out), max_total=3000, head_chars=1400, tail_chars=1400)

def diagnostics_text() -> str:
    checks = []
    ssh_ok = not (host_run("echo ok", timeout=8).startswith("❌"))
    checks.append(("SSH host run", ssh_ok))
    sudo_ok = host_run("sudo -n true", timeout=8)
    checks.append(("sudo -n", not (sudo_ok.startswith("❌") or sudo_ok.startswith("⏰") or "password" in sudo_ok.lower())))
    disk = host_collect_system_metrics(interval_seconds=0.2)
    checks.append(("metrics host", bool(disk.get("ok"))))
    sched_ok = isinstance(schedules, list)
    checks.append(("scheduler data", sched_ok))
    bkp_ok = isinstance(backup_config, dict) and bool(backup_config.get("backup_root"))
    checks.append(("backup config", bkp_ok))
    plug_ok = bool(plugin_registry)
    checks.append(("plugins loaded", plug_ok))
    lines = [f"{'✅' if ok else '❌'} {name}" for name, ok in checks]
    return "🩺 *Самодиагностика*\n\n" + "\n".join(lines)

def get_disk_info():
    """
    Возвращает:
    (fs_total_gb, fs_used_gb, fs_avail_gb, fs_percent, phys_total_gb, phys_device)
    """
    global disk_last_source, disk_last_error
    disk_last_source = "container"
    disk_last_error = ""
    try:
        # Ёмкость файловой системы для / (возможно LV/LVM — может отличаться от “физики”).
        out = host_run(
            "df -B1 --output=size,used,avail,pcent / 2>/dev/null | awk 'NR==2{print $1,$2,$3,$4}'",
            timeout=10,
        )
        parts = out.split()
        if len(parts) < 4:
            raise ValueError(f"Не удалось распарсить df: {out!r}")

        fs_total_gb = int(int(parts[0]) // 1024**3)
        fs_used_gb = int(int(parts[1]) // 1024**3)
        fs_avail_gb = int(int(parts[2]) // 1024**3)
        fs_percent = float(parts[3].replace("%", ""))

        # “Физический” диск: берём самый большой TYPE=disk из lsblk.
        phys_out = host_run(
            "lsblk -bno NAME,SIZE,TYPE 2>/dev/null | awk '$3==\"disk\"{if($2>max){max=$2; dev=$1}} END{if(dev==\"\") print \"unknown 0\"; else print dev, max}'",
            timeout=10,
        )
        phys_parts = phys_out.split()
        if len(phys_parts) >= 2 and phys_parts[0] and phys_parts[1].isdigit():
            phys_device = phys_parts[0]
            phys_total_gb = int(int(phys_parts[1]) // 1024**3)
        else:
            phys_device = "unknown"
            phys_total_gb = fs_total_gb

        disk_last_source = "host_ssh"
        return fs_total_gb, fs_used_gb, fs_avail_gb, fs_percent, phys_total_gb, phys_device
    except Exception as e:
        disk_last_source = "container"
        disk_last_error = str(e)
        disk = psutil.disk_usage('/')
        fs_total_gb = int(disk.total // 1024**3)
        fs_used_gb = int(disk.used // 1024**3)
        fs_avail_gb = int(disk.free // 1024**3)
        fs_percent = float(disk.percent)
        return fs_total_gb, fs_used_gb, fs_avail_gb, fs_percent, fs_total_gb, "container"

def get_real_disk():
    fs_total, fs_used, fs_avail, fs_percent, _, _ = get_disk_info()
    return fs_total, fs_used, fs_avail, fs_percent

def get_network_speed():
    global prev_net, prev_net_time
    current_net = psutil.net_io_counters()
    current_time = datetime.now()
    elapsed = (current_time - prev_net_time).total_seconds()
    if elapsed > 0:
        rx_speed = (current_net.bytes_recv - prev_net.bytes_recv) / elapsed
        tx_speed = (current_net.bytes_sent - prev_net.bytes_sent) / elapsed
    else:
        rx_speed = tx_speed = 0
    prev_net = current_net
    prev_net_time = current_time

    def fmt(b):
        if b > 1024*1024:
            return f"{b/1024/1024:.1f} MB/s"
        elif b > 1024:
            return f"{b/1024:.1f} KB/s"
        return f"{b:.0f} B/s"

    return fmt(rx_speed), fmt(tx_speed), current_net.bytes_recv, current_net.bytes_sent

def format_bytes(b):
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} TB"

def format_rate_bps(b: float) -> str:
    # Скорость в байт/сек в читаемом виде.
    try:
        b = float(b)
    except Exception:
        b = 0.0
    if b > 1024 * 1024:
        return f"{b/1024/1024:.1f} MB/s"
    if b > 1024:
        return f"{b/1024:.1f} KB/s"
    return f"{b:.0f} B/s"

def host_collect_system_metrics(interval_seconds: float = 1.0) -> dict:
    # Достаём метрики строго на хосте (через SSH), чтобы не было “контейнерной”
    # разницы из-за cgroups/лимитов.
    interval_seconds = float(interval_seconds)
    return host_run_json(
        f"HOST_INTERVAL={interval_seconds} python3 - <<'PY'\n"
        "import os, time, json, datetime, psutil, subprocess\n"
        "interval=float(os.environ.get('HOST_INTERVAL','1'))\n"
        "t_start=time.monotonic()\n"
        "psutil.cpu_percent(None)  # prime\n"
        "psutil.cpu_percent(None, percpu=True)  # prime per-core\n"
        "net0=psutil.net_io_counters()\n"
        "time.sleep(interval)\n"
        "cpu=psutil.cpu_percent(None)\n"
        "cpu_per_core=psutil.cpu_percent(None, percpu=True)\n"
        "net1=psutil.net_io_counters()\n"
        "vm=psutil.virtual_memory()\n"
        "swap=psutil.swap_memory()\n"
        "disk=psutil.disk_usage('/')\n"
        "ignored={'proc','sysfs','devtmpfs','tmpfs','devpts','overlay','squashfs','cgroup2','cgroup','pstore','tracefs','securityfs','configfs','fusectl','mqueue','hugetlbfs','rpc_pipefs','autofs','efivarfs','debugfs'}\n"
        "w_total=0\n"
        "w_used=0\n"
        "w_free=0\n"
        "seen=set()\n"
        "for p in psutil.disk_partitions(all=False):\n"
        "    fstype=(p.fstype or '').lower()\n"
        "    mnt=p.mountpoint or ''\n"
        "    if fstype in ignored:\n"
        "        continue\n"
        "    if mnt.startswith('/snap'):\n"
        "        continue\n"
        "    key=(p.device,mnt)\n"
        "    if key in seen:\n"
        "        continue\n"
        "    seen.add(key)\n"
        "    try:\n"
        "        du=psutil.disk_usage(mnt)\n"
        "    except Exception:\n"
        "        continue\n"
        "    w_total += int(du.total)\n"
        "    w_used += int(du.used)\n"
        "    w_free += int(du.free)\n"
        "phys_total_b=0\n"
        "phys_dev='unknown'\n"
        "disk_devices=[]\n"
        "try:\n"
        "    out=subprocess.check_output(['lsblk','-bno','NAME,SIZE,TYPE'], text=True, errors='ignore').splitlines()\n"
        "    max_size=-1\n"
        "    max_dev='unknown'\n"
        "    disks_total=0\n"
        "    for line in out:\n"
        "        parts=line.split()\n"
        "        if len(parts)>=3 and parts[2]=='disk':\n"
        "            name=parts[0]\n"
        "            size=int(parts[1])\n"
        "            disks_total += size\n"
        "            disk_devices.append({'name':name,'size_gb':int(size//1024//1024//1024)})\n"
        "            if size>max_size:\n"
        "                max_size=size\n"
        "                max_dev=name\n"
        "    if max_size>=0:\n"
        "        phys_total_b=max_size\n"
        "        phys_dev=max_dev\n"
        "    all_disks_total_b=disks_total\n"
        "except Exception:\n"
        "    all_disks_total_b=0\n"
        "cpu_count_log=psutil.cpu_count(logical=True)\n"
        "cpu_count_phys=psutil.cpu_count(logical=False)\n"
        "freq=psutil.cpu_freq()\n"
        "temp_c=None\n"
        "try:\n"
        "    with open('/sys/class/thermal/thermal_zone0/temp','r') as f:\n"
        "        temp_c=int(f.read().strip())/1000.0\n"
        "except Exception:\n"
        "    temp_c=None\n"
        "boot=datetime.datetime.fromtimestamp(psutil.boot_time())\n"
        "uptime_sec=(datetime.datetime.now()-boot).total_seconds()\n"
        "load=os.getloadavg()\n"
        "boot_id=None\n"
        "try:\n"
        "    with open('/proc/sys/kernel/random/boot_id','r') as f:\n"
        "        boot_id=f.read().strip()\n"
        "except Exception:\n"
        "    boot_id=None\n"
        "temps=[]\n"
        "try:\n"
        "    import glob as _glob\n"
        "    for zdir in sorted(_glob.glob('/sys/class/thermal/thermal_zone*')):\n"
        "        ztype=None\n"
        "        try:\n"
        "            with open(zdir+'/type','r') as f:\n"
        "                ztype=f.read().strip()\n"
        "        except Exception:\n"
        "            pass\n"
        "        try:\n"
        "            with open(zdir+'/temp','r') as f:\n"
        "                tval=int(f.read().strip())/1000.0\n"
        "            temps.append({'zone':os.path.basename(zdir),'type':ztype,'temp_c':tval})\n"
        "        except Exception:\n"
        "            continue\n"
        "except Exception:\n"
        "    temps=[]\n"
        "mounts=[]\n"
        "for p in psutil.disk_partitions(all=False):\n"
        "    fstype=(p.fstype or '').lower()\n"
        "    mnt=p.mountpoint or ''\n"
        "    if fstype in ignored or mnt.startswith('/snap'):\n"
        "        continue\n"
        "    entry={'mount':mnt,'device':p.device,'fstype':fstype}\n"
        "    try:\n"
        "        du=psutil.disk_usage(mnt)\n"
        "        entry['percent']=float(du.percent)\n"
        "        entry['used_gb']=int(du.used//1024//1024//1024)\n"
        "        entry['total_gb']=int(du.total//1024//1024//1024)\n"
        "    except Exception:\n"
        "        entry['error']='disk_usage_failed'\n"
        "    try:\n"
        "        st=os.statvfs(mnt)\n"
        "        if st.f_files:\n"
        "            used=st.f_files-st.f_ffree\n"
        "            entry['inode_percent']=float(used*100.0/st.f_files)\n"
        "    except Exception:\n"
        "        pass\n"
        "    mounts.append(entry)\n"
        "inode_root=None\n"
        "try:\n"
        "    st=os.statvfs('/')\n"
        "    if st.f_files:\n"
        "        used=st.f_files-st.f_ffree\n"
        "        inode_root=float(used*100.0/st.f_files)\n"
        "except Exception:\n"
        "    inode_root=None\n"
        "duration_sec=round(time.monotonic()-t_start,2)\n"
        "out={\n"
        "  'ok':True,\n"
        "  'cpu_percent':float(cpu),\n"
        "  'cpu_per_core':[float(c) for c in cpu_per_core],\n"
        "  'boot_id':boot_id,\n"
        "  'temps':temps,\n"
        "  'mounts':mounts,\n"
        "  'inode_root_percent':inode_root,\n"
        "  'duration_sec':duration_sec,\n"
        "  'cpu_count_logical':int(cpu_count_log) if cpu_count_log is not None else None,\n"
        "  'cpu_count_physical':int(cpu_count_phys) if cpu_count_phys is not None else None,\n"
        "  'cpu_freq_mhz':float(freq.current) if (freq and getattr(freq,'current',None) is not None) else None,\n"
        "  'temp_c':float(temp_c) if temp_c is not None else None,\n"
        "  'ram_used_mb':int(vm.used//1024//1024),\n"
        "  'ram_total_mb':int(vm.total//1024//1024),\n"
        "  'ram_percent':float(vm.percent),\n"
        "  'ram_available_mb':int(vm.available//1024//1024),\n"
        "  'swap_used_mb':int(swap.used//1024//1024),\n"
        "  'swap_total_mb':int(swap.total//1024//1024),\n"
        "  'swap_percent':float(swap.percent),\n"
        "  'disk_used_gb':int(disk.used//1024//1024//1024),\n"
        "  'disk_total_gb':int(disk.total//1024//1024//1024),\n"
        "  'disk_avail_gb':int(disk.free//1024//1024//1024),\n"
        "  'disk_percent':float(disk.percent),\n"
        "  'writable_total_gb':int(w_total//1024//1024//1024),\n"
        "  'writable_used_gb':int(w_used//1024//1024//1024),\n"
        "  'writable_avail_gb':int(w_free//1024//1024//1024),\n"
        "  'writable_percent':float((w_used*100.0/w_total) if w_total else 0.0),\n"
        "  'all_disks_total_gb':int(all_disks_total_b//1024//1024//1024),\n"
        "  'all_disks_used_gb':int(w_used//1024//1024//1024),\n"
        "  'all_disks_avail_gb':int(max(all_disks_total_b-w_used,0)//1024//1024//1024) if all_disks_total_b else int(w_free//1024//1024//1024),\n"
        "  'all_disks_percent':float((w_used*100.0/all_disks_total_b) if all_disks_total_b else ((w_used*100.0/w_total) if w_total else 0.0)),\n"
        "  'disk_devices':disk_devices[:12],\n"
        "  'phys_total_gb':int(phys_total_b//1024//1024//1024),\n"
        "  'phys_device':phys_dev,\n"
        "  'rx_speed_bps':float((net1.bytes_recv-net0.bytes_recv)/interval),\n"
        "  'tx_speed_bps':float((net1.bytes_sent-net0.bytes_sent)/interval),\n"
        "  'rx_total_bytes':int(net1.bytes_recv),\n"
        "  'tx_total_bytes':int(net1.bytes_sent),\n"
        "  'uptime_sec':float(uptime_sec),\n"
        "  'load1':float(load[0]) if load else None,\n"
        "  'load5':float(load[1]) if load else None,\n"
        "  'load15':float(load[2]) if load else None,\n"
        "}\n"
        "print(json.dumps(out, ensure_ascii=False))\n"
        "PY",
        timeout=int(interval_seconds) + 10,
    )

def host_collect_network_info(interval_seconds: float = 1.0) -> dict:
    interval_seconds = float(interval_seconds)
    return host_run_json(
        f"HOST_INTERVAL={interval_seconds} python3 - <<'PY'\n"
        "import os, time, json, psutil\n"
        "interval=float(os.environ.get('HOST_INTERVAL','1'))\n"
        "net0=psutil.net_io_counters()\n"
        "time.sleep(interval)\n"
        "net1=psutil.net_io_counters()\n"
        "net_if=psutil.net_if_stats()\n"
        "net_addr=psutil.net_if_addrs()\n"
        "interfaces=[]\n"
        "for iface, st in net_if.items():\n"
        "    if iface in ('lo','docker0') or iface.startswith('veth'):\n"
        "        continue\n"
        "    ipv4=None\n"
        "    for a in net_addr.get(iface,[]):\n"
        "        if getattr(a,'family',None) and a.family.name=='AF_INET':\n"
        "            ipv4=a.address\n"
        "            break\n"
        "    interfaces.append({'iface':iface,'isup':bool(st.isup),'ip':ipv4})\n"
        "out={\n"
        "  'ok':True,\n"
        "  'rx_speed_bps':float((net1.bytes_recv-net0.bytes_recv)/interval),\n"
        "  'tx_speed_bps':float((net1.bytes_sent-net0.bytes_sent)/interval),\n"
        "  'rx_total_bytes':int(net1.bytes_recv),\n"
        "  'tx_total_bytes':int(net1.bytes_sent),\n"
        "  'interfaces':interfaces,\n"
        "}\n"
        "print(json.dumps(out, ensure_ascii=False))\n"
        "PY",
        timeout=int(interval_seconds) + 10,
    )

def host_collect_sysinfo() -> dict:
    # Для “железобетона” тоже получаем системную инфу через SSH/psutil на хосте.
    return host_run_json(
        "python3 - <<'PY'\n"
        "import json, psutil, os, datetime, platform, socket\n"
        "load=os.getloadavg()\n"
        "vm=psutil.virtual_memory()\n"
        "boot=datetime.datetime.fromtimestamp(psutil.boot_time()).strftime('%d.%m.%Y %H:%M')\n"
        "out={\n"
        "  'ok':True,\n"
        "  'kernel':platform.uname().release,\n"
        "  'hostname':socket.gethostname(),\n"
        "  'boot':boot,\n"
        "  'load1':float(load[0]),\n"
        "  'load5':float(load[1]),\n"
        "  'load15':float(load[2]),\n"
        "  'cpu_phys':psutil.cpu_count(logical=False),\n"
        "  'cpu_log':psutil.cpu_count(logical=True),\n"
        "  'ram_gb':int(vm.total//1024//1024//1024)\n"
        "}\n"
        "print(json.dumps(out, ensure_ascii=False))\n"
        "PY",
        timeout=20,
    )

def sanitize_codeblock(text: str) -> str:
    # Telegram Markdown может “сломаться”, если в выводе пользователя встречаются ```.
    # Заменяем его безопасным вариантом.
    if not text:
        return ""
    return text.replace("```", "'''")

def truncate_long_output(text: str, max_total: int = 3500, head_chars: int = 1500, tail_chars: int = 1800) -> str:
    if not text:
        return text
    if len(text) <= max_total:
        return text
    # Подгоняем хвост/голову под max_total (чтобы не было лишнего).
    head_chars = min(head_chars, max_total // 2)
    tail_chars = min(tail_chars, max_total - head_chars - 10)
    if tail_chars < 0:
        tail_chars = 0
    return text[:head_chars] + "\n...\n" + (text[-tail_chars:] if tail_chars else "")

def fit_message(text: str, limit: int = 4096) -> str:
    """Guarantee a Telegram-safe length and keep code fences balanced."""
    if not isinstance(text, str):
        return text
    fence = chr(96) * 3
    if len(text) > limit:
        text = truncate_long_output(text, max_total=limit - 80,
                                    head_chars=(limit - 80) // 2,
                                    tail_chars=(limit - 80) // 2)
    if text.count(fence) % 2:
        text = text + "\n" + fence
    return text

def is_transient_telegram_error(error) -> bool:
    """True when the failure is a temporary transport/gateway problem.

    Telegram API sometimes answers through a Cloudflare 502 HTML page instead
    of JSON; PTB surfaces that as TelegramError('Invalid server response').
    Such failures are retried a few times instead of dropping the screen.
    """
    text = str(error).lower()
    markers = (
        "invalid server response",
        "bad gateway",
        "gateway",
        "timed out",
        "timeout",
        "connection",
        "temporarily unavailable",
        "502",
        "503",
        "504",
        "too many requests",
    )
    return any(marker in text for marker in markers)


def redact_sensitive_data(value):
    """Remove secrets from a string before it is persisted or shown.

    Uses env secrets and common token/password/API-key patterns. This is a
    best-effort central guard; callers should still avoid passing secrets.
    """
    if not value:
        return value
    text = str(value)
    for name in ("TELEGRAM_BOT_TOKEN", "BOT_ACCESS_PASSWORD", "WORKER_API_KEY"):
        secret = os.getenv(name, "")
        if secret and secret in text:
            text = text.replace(secret, "[" + name + "]")
    text = re.sub(r"(/bot)[A-Za-z0-9:_-]{10,}(/[A-Za-z0-9_]+)", r"\1[TOKEN]\2", text)
    text = re.sub(r"(?i)(authorization|proxy-authorization|x-worker-api-key)\s*[:=]\s*\S+", r"\1: [REDACTED]", text)
    text = re.sub(r"(?i)(bearer\s+)\S+", r"\1[TOKEN]", text)
    text = re.sub(r"(?i)((?:password|api[-_]?key|token|secret)\s*[:=]\s*)\S+", r"\1[REDACTED]", text)
    return text


def md_inline(value):
    """Render a value safely inside an inline code span (Markdown)."""
    if not value:
        return ""
    s = str(value).replace("`", "'").replace("\n", " ")
    return s[:200]


def run_shell_command(command: str, timeout: int = 30):
    # По умолчанию выполняем команды на хосте через SSH,
    # чтобы бот управлял “вне контейнера”.
    host_out = host_run(command, timeout=timeout)
    if not (host_out.startswith("❌") or host_out.startswith("⏰")):
        output = sanitize_codeblock(host_out)
        output = truncate_long_output(output, max_total=3500, head_chars=1500, tail_chars=1700)
        emoji = "✅"
        if host_out.lower().startswith("permission denied"):
            emoji = "❌"
        return emoji, output

    # SAFETY: never fall back to running a host command inside the container.
    # A failed/refused SSH session must not silently execute the same command
    # in the wrong environment. Return a clear, non-revealing diagnostic.
    if host_out.startswith("⏰"):
        return "❌", sanitize_codeblock("SSH timeout: команда не выполнена на хосте")
    if host_out.lower().startswith("permission denied"):
        return "❌", sanitize_codeblock("SSH: permission denied на хосте")
    err = host_out[2:].strip() if host_out.startswith("❌") else (host_out or "unknown error")
    err = sanitize_codeblock(err)
    return "❌", truncate_long_output(f"SSH не выполнил команду: {err}", max_total=1000, head_chars=500, tail_chars=400)

def get_system_stats():
    metrics = host_collect_system_metrics(interval_seconds=1.0)
    if not metrics.get("ok"):
        return f"❌ Ошибка сбора метрик: `{metrics.get('error') or metrics}`"

    cpu_percent = float(metrics.get("cpu_percent", 0.0))
    cpu_count_phys = metrics.get("cpu_count_physical")
    cpu_count_log = metrics.get("cpu_count_logical")
    cpu_count = cpu_count_phys if cpu_count_phys is not None else cpu_count_log

    cpu_freq_mhz = metrics.get("cpu_freq_mhz")
    freq_str = f"{cpu_freq_mhz:.0f} МГц" if cpu_freq_mhz is not None else "н/д"

    temp_c = metrics.get("temp_c")
    temp = f"{temp_c:.0f}°C" if temp_c is not None else "н/д"

    uptime_sec = float(metrics.get("uptime_sec", 0.0))
    days = int(uptime_sec // 86400)
    hours = int((uptime_sec % 86400) // 3600)
    minutes = int((uptime_sec % 3600) // 60)
    uptime_str = f"{days}д {hours}ч {minutes}м" if days > 0 else f"{hours}ч {minutes}м"

    ram_used_mb = int(metrics.get("ram_used_mb", 0))
    ram_total_mb = int(metrics.get("ram_total_mb", 0))
    ram_percent = float(metrics.get("ram_percent", 0.0))

    swap_used_mb = int(metrics.get("swap_used_mb", 0))
    swap_total_mb = int(metrics.get("swap_total_mb", 0))
    swap_percent = float(metrics.get("swap_percent", 0.0))

    disk_total = int(metrics.get("disk_total_gb", 0))
    disk_used = int(metrics.get("disk_used_gb", 0))
    disk_avail = int(metrics.get("disk_avail_gb", 0))
    disk_percent = float(metrics.get("disk_percent", 0.0))
    all_total = int(metrics.get("all_disks_total_gb", 0))
    all_used = int(metrics.get("all_disks_used_gb", 0))
    all_avail = int(metrics.get("all_disks_avail_gb", 0))
    all_percent = float(metrics.get("all_disks_percent", 0.0))
    wr_total = int(metrics.get("writable_total_gb", 0))
    wr_used = int(metrics.get("writable_used_gb", 0))
    wr_avail = int(metrics.get("writable_avail_gb", 0))
    wr_percent = float(metrics.get("writable_percent", 0.0))
    phys_total_gb = int(metrics.get("phys_total_gb", 0) or 0)
    phys_device = metrics.get("phys_device") or "unknown"
    disk_devices = metrics.get("disk_devices") or []
    disks_line = ", ".join([f"{d.get('name')}:{d.get('size_gb')}ГБ" for d in disk_devices[:4]]) or "н/д"

    rx_speed_str = format_rate_bps(metrics.get("rx_speed_bps", 0.0))
    tx_speed_str = format_rate_bps(metrics.get("tx_speed_bps", 0.0))
    rx_total_bytes = int(metrics.get("rx_total_bytes", 0))
    tx_total_bytes = int(metrics.get("tx_total_bytes", 0))

    return (
        f"🖥 *Сервер GMKtec K12*\n"
        f"🕐 `{datetime.now().strftime('%d.%m.%Y %H:%M:%S')}`\n"
        f"⏱ Аптайм: `{uptime_str}`\n\n"
        f"━━━━━━━━━━━━━━━\n"
        f"⚡️ *CPU* — {cpu_count} ядер, {freq_str}, 🌡{temp}\n"
        f"`{progress_bar(cpu_percent)}`\n\n"
        f"🧠 *RAM* — {ram_used_mb} МБ / {ram_total_mb} МБ\n"
        f"`{progress_bar(ram_percent)}`\n\n"
        f"💤 *SWAP* — {swap_used_mb} МБ / {swap_total_mb} МБ\n"
        f"`{progress_bar(swap_percent)}`\n\n"
        f"💽 *Все диски (общее)* — {all_used} ГБ / {all_total} ГБ (свободно {all_avail} ГБ)\n"
        f"`{progress_bar(all_percent)}`\n"
        f"🧷 Устройства: `{disks_line}`\n\n"
        f"🗂 *Смонтированные FS (сумма)* — {wr_used} ГБ / {wr_total} ГБ (свободно {wr_avail} ГБ)\n"
        f"`{progress_bar(wr_percent)}`\n\n"
        f"💾 *Диск (/)* — {disk_used} ГБ / {disk_total} ГБ (свободно {disk_avail} ГБ)\n"
        f"`{progress_bar(disk_percent)}`\n\n"
        f"💽 *Физический диск (max)* — {phys_total_gb} ГБ ({phys_device})\n\n"
        f"🌐 *Сеть*\n"
        f"⬇️ `{rx_speed_str}`  ⬆️ `{tx_speed_str}`\n"
        f"📥 Получено: `{format_bytes(rx_total_bytes)}`\n"
        f"📤 Отправлено: `{format_bytes(tx_total_bytes)}`"
    )

def get_processes():
    # Получаем процессы с хоста
    raw = host_run("ps aux --sort=-%cpu | head -11")
    raw_mem = host_run("ps aux --sort=-%mem | head -11")
    total_procs = host_run("ps aux | wc -l")
    load = host_run("cat /proc/loadavg")

    def parse_ps(output):
        lines = output.strip().split("\n")[1:]  # пропускаем заголовок
        result = []
        for line in lines:
            parts = line.split(None, 10)
            if len(parts) >= 11:
                result.append({
                    'user': parts[0][:8],
                    'pid': parts[1],
                    'cpu': parts[2],
                    'mem': parts[3],
                    'vsz': int(parts[4]) // 1024,
                    'rss': int(parts[5]) // 1024,
                    'stat': parts[7],
                    'cmd': parts[10][:25]
                })
        return result

    by_cpu = parse_ps(raw)
    by_mem = parse_ps(raw_mem)

    load_parts = load.split()
    load_str = f"{load_parts[0]} {load_parts[1]} {load_parts[2]}" if len(load_parts) >= 3 else "н/д"
    procs_str = str(int(total_procs) - 1) if total_procs.isdigit() else ""

    total_note = f" (всего: {procs_str})" if procs_str else ""
    text = f"📋 *Топ процессов*{total_note}" + "\n"
    text += f"📊 Нагрузка (1/5/15 мин): `{load_str}`\n\n"
    text += "⚡️ *По CPU:*\n```\n"
    text += f"{'PID':>6} {'USER':<8} {'CPU%':>5} {'MEM%':>5} {'RSS':>6} КОМАНДА\n"
    text += "-" * 48 + "\n"
    for p in by_cpu:
        text += f"{p['pid']:>6} {p['user']:<8} {p['cpu']:>5} {p['mem']:>5} {p['rss']:>5}M {p['cmd']}\n"
    text += "```\n🧠 *По RAM:*\n```\n"
    text += f"{'PID':>6} {'USER':<8} {'CPU%':>5} {'MEM%':>5} {'RSS':>6} КОМАНДА\n"
    text += "-" * 48 + "\n"
    for p in by_mem:
        text += f"{p['pid']:>6} {p['user']:<8} {p['cpu']:>5} {p['mem']:>5} {p['rss']:>5}M {p['cmd']}\n"
    text += "```"
    return text

def get_containers_text():
    if not docker_client:
        return "❌ Docker недоступен", []
    try:
        containers = docker_client.containers.list(all=True)
    except Exception as e:
        return f"❌ Ошибка: {e}", []
    if not containers:
        return "📦 Контейнеров нет", []
    running = sum(1 for c in containers if c.status == "running")
    text = f"📦 *Docker контейнеры*\n🟢 Запущено: {running}  🔴 Остановлено: {len(containers)-running}\n\n"
    keyboard = []

    # Группируем по compose-проекту
    groups = {}
    for c in containers:
        project = c.labels.get("com.docker.compose.project", "")
        groups.setdefault(project, []).append(c)

    for project, conts in sorted(groups.items()):
        if project:
            text += f"🗂 *{project}*\n"
        for c in conts:
            emoji = "🟢" if c.status == "running" else "🔴"
            image = c.image.tags[0].split('/')[-1] if c.image.tags else c.image.short_id[:12]
            text += f"  {emoji} *{c.name}*\n     `{image[:35]}` — {c.status}\n\n"
            keyboard.append([InlineKeyboardButton(f"{emoji} {c.name}", callback_data=f"cinfo_{c.id[:12]}")])

    keyboard.append([InlineKeyboardButton("🔄 Обновить", callback_data="containers")])
    return text, keyboard

def get_container_detail(cid):
    try:
        c = docker_client.containers.get(cid)
        emoji = "🟢" if c.status == "running" else "🔴"
        image = c.image.tags[0] if c.image.tags else c.image.short_id
        created = c.attrs.get('Created', '')[:19].replace('T', ' ')
        ports = c.attrs.get('NetworkSettings', {}).get('Ports', {})
        ports_str = ', '.join([f"{k}→{v[0]['HostPort']}" for k, v in ports.items() if v]) or "нет"
        text = (
            f"{emoji} *{c.name}*\n\n"
            f"🆔 `{c.id[:12]}`\n"
            f"📌 `{image[:40]}`\n"
            f"📊 Статус: `{c.status}`\n"
            f"📅 Создан: `{created}`\n"
            f"🔌 Порты: `{ports_str}`\n"
        )
        keyboard = []
        # 3.9.0 §4: control buttons appear ONLY for allowlisted targets,
        # keyed by container NAME (never by raw id prefix). Default deny.
        cname = c.name.lstrip("/")
        if c.status == "running":
            row = []
            if _ACTION_REGISTRY.is_allowed(cname, "container.stop"):
                row.append(InlineKeyboardButton("⏹ Стоп", callback_data=f"opsreq_c|stop|{cname}"))
            if _ACTION_REGISTRY.is_allowed(cname, "container.restart"):
                row.append(InlineKeyboardButton("🔄 Рестарт", callback_data=f"opsreq_c|restart|{cname}"))
            if row:
                keyboard.append(row)
        elif _ACTION_REGISTRY.is_allowed(cname, "container.start"):
            keyboard.append([InlineKeyboardButton("▶️ Старт", callback_data=f"opsreq_c|start|{cname}")])
        keyboard.append([
            InlineKeyboardButton("📋 Логи", callback_data=f"logs_{c.id[:12]}"),
            InlineKeyboardButton("◀️ Назад", callback_data="containers")
        ])
        return text, keyboard
    except Exception as e:
        return f"❌ {e}", [[InlineKeyboardButton("◀️ Назад", callback_data="containers")]]

def get_services():
    text = "⚙️ *Статус сервисов*\n\n"
    keyboard = []
    for svc in SERVICES:
        try:
            result = type("r", (), {"stdout": host_run(f"systemctl status {svc}"), "returncode": 0})()
            active = "Active: active" in result.stdout
        except Exception:
            active = False
        emoji = "🟢" if active else "🔴"
        status_line = "active" if active else "inactive"
        text += f"{emoji} `{svc:<20}` {status_line}\n"
        # 3.9.0 §4: service control ONLY via ops allowlist (default deny —
        # ssh/ufw/docker are read-only unless explicitly allowlisted).
        if active and _ACTION_REGISTRY.is_allowed(svc, "service.stop"):
            keyboard.append([InlineKeyboardButton(
                f"⏹ Стоп {svc}", callback_data=f"opsreq_s|stop|{svc}"
            )])
        if not active and _ACTION_REGISTRY.is_allowed(svc, "service.start"):
            keyboard.append([InlineKeyboardButton(
                f"▶️ Старт {svc}", callback_data=f"opsreq_s|start|{svc}"
            )])
    keyboard.append([InlineKeyboardButton("🔄 Обновить", callback_data="services")])
    return text, keyboard

def get_network_info():
    net = host_collect_network_info(interval_seconds=1.0)
    if not net.get("ok"):
        return f"❌ Ошибка сбора сетевых метрик: `{net.get('error') or net}`"

    rx_speed_str = format_rate_bps(net.get("rx_speed_bps", 0.0))
    tx_speed_str = format_rate_bps(net.get("tx_speed_bps", 0.0))
    rx_total_bytes = int(net.get("rx_total_bytes", 0))
    tx_total_bytes = int(net.get("tx_total_bytes", 0))
    interfaces = net.get("interfaces", []) or []

    text = "🌐 *Сетевая статистика*\n\n"
    text += f"⬇️ Входящий: `{rx_speed_str}`\n"
    text += f"⬆️ Исходящий: `{tx_speed_str}`\n"
    text += f"📥 Всего получено: `{format_bytes(rx_total_bytes)}`\n"
    text += f"📤 Всего отправлено: `{format_bytes(tx_total_bytes)}`\n\n"
    text += "*Интерфейсы:*\n"
    for it in interfaces:
        iface = it.get("iface", "")
        status_em = "🟢" if it.get("isup") else "🔴"
        ip = it.get("ip") or "нет IP"
        text += f"{status_em} `{iface}` — `{ip}`\n"
    return text

def get_systemd_journal_text(svc: str, lines: int = 120) -> str:
    if svc not in SERVICES:
        return "❌ Неизвестный сервис."
    out = host_run(
        f"journalctl -u {svc} -n {lines} --no-pager --output=short-iso-precise 2>&1",
        timeout=20,
    )
    out = sanitize_codeblock(out).strip()
    if not out:
        out = "(логи пусты)"
    out = truncate_long_output(out, max_total=3500, head_chars=1500, tail_chars=1700)
    return out

def make_journal_menu_keyboard():
    keyboard = []
    row = []
    for svc in SERVICES:
        row.append(InlineKeyboardButton(f"{svc}", callback_data=f"journal_{svc}"))
        if len(row) == 2:
            keyboard.append(row)
            row = []
    if row:
        keyboard.append(row)
    keyboard.append([InlineKeyboardButton("◀️ Назад", callback_data="services")])
    return keyboard

def tgv_menu_kb():
    kb = [
        [InlineKeyboardButton("📊 Статус", callback_data="tgv_status")],
        [InlineKeyboardButton("🚀 Открыть Mini App", web_app=WebAppInfo(url=TGV_PUBLIC_URL))],
    ]
    ru_url = tgv_ru_url()
    if ru_url:
        # Plan A (12.12.2026): вторая точка входа — отдельный ряд,
        # чтобы не перегружать мобильный экран. Показывается только при
        # валидном TGV_RU_PUBLIC_URL (env).
        kb.append([InlineKeyboardButton("🌐 Открыть (RU)", web_app=WebAppInfo(url=ru_url))])
    kb.extend([
        [InlineKeyboardButton("📂 Источники", callback_data="tgv_src"),
         InlineKeyboardButton("🗂 Категории", callback_data="tgv_cats")],
        [InlineKeyboardButton("📜 Журнал", callback_data="tgv_log")],
        [InlineKeyboardButton("⏳ Очередь", callback_data="tgv_queue")],
        [InlineKeyboardButton("📋 История", callback_data="tgv_hist_all"),
         InlineKeyboardButton("📊 Мониторинг", callback_data="tgv_monitor")],
        [InlineKeyboardButton("💾 Резервные копии", callback_data="tgv_backups")],
        [InlineKeyboardButton("🔌 MTProxy", callback_data="tgv_mtproxy")],
        [InlineKeyboardButton("🛠 Управление службой", callback_data="tgv_svc")],
        [InlineKeyboardButton("🔄 Обновить", callback_data="tgv_menu")],
    ])
    return kb


def tgv_svc_kb():
    return [
        [InlineKeyboardButton("▶️ Старт", callback_data="tgv_svc_start"),
         InlineKeyboardButton("⏹ Стоп", callback_data="tgv_svc_stop")],
        [InlineKeyboardButton("🔄 Рестарт", callback_data="tgv_svc_restart")],
[InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")],
    ]


def tgv_queue_kb():
    return [
        [InlineKeyboardButton("⏸ Пауза", callback_data="tgv_queue_pause"),
         InlineKeyboardButton("▶️ Продолжить", callback_data="tgv_queue_resume")],
        [InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")],
    ]


def tgv_queue_set_paused(paused: bool) -> bool:
    """Постапка/возобновление очереди tg-video (B5, 3.5.2).

    Бот не может вызывать HTTP API tg-video: его auth принимает только
    Telegram WebApp initData владельца. Общий доступ к БД на хосте —
    единственный доступный канал, поэтому пишем то же, что делает
    Queue.set_paused (та же SQL), плюс строку аудита, как API-эндпоинт,
    атомарно в одной транзакции; результат проверяется повторным чтением.
    """
    v = "1" if paused else "0"
    action = "queue.pause" if paused else "queue.resume"
    py = (
        "import sqlite3,json,time\n"
        "c=sqlite3.connect(%r,timeout=15)\n"
        "c.execute(\"INSERT INTO settings(key,value) VALUES('queue_paused',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value\",('%s',))\n"
        "c.execute('INSERT INTO admin_audit(ts,action,target,user_id,detail) "
        "VALUES(?,?,?,?,?)',(time.time(),%r,None,None,'mysw_bot'))\n"
        "c.commit()\n"
        "row=c.execute(\"SELECT value FROM settings WHERE key='queue_paused'\").fetchone()\n"
        "print(json.dumps({'value':row[0] if row else None}))"
        % (TGV_DB, v, action)
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    return bool(data) and str(data.get("value")) == v


def tgv_source_set_paused(source_id: int, paused: bool, until: float | None = None) -> bool:
    """Пауза/возобновление конкретного источника tg-video (B-8, 3.5.3; P2 3.5.5).

    Тот же паттерн, что и B5 (tgv_queue_set_paused): бот не может вызывать
    HTTP API tg-video (auth принимает только WebApp initData владельца),
    поэтому пишем то же, что PauseStore.pause/unpause (та же SQL в
    source_pause), плюс строку admin_audit в той же транзакции; результат
    проверяется повторным чтением (честный False при любой ошибке).

    until=None  -> бессрочная пауза (resume_at=NULL);
    until=<ts>  -> временная пауза до this ts (те же сроки, что Mini App:
                   1ч/6ч/12ч/24ч). Повторная пауза обновляет resume_at
                   (= now + срок), paused_at не меняется — идентично
                   upsert'у PauseStore в Mini App.
    """
    if isinstance(source_id, bool):
        return False
    try:
        sid = int(source_id)
    except (TypeError, ValueError):
        return False
    until_lit = "None"
    if paused and until is not None:
        try:
            until_lit = "%.6f" % float(until)
        except (TypeError, ValueError):
            until_lit = "None"
    if paused:
        op = (
            "c.execute('INSERT INTO source_pause(source_id,paused_at,resume_at,reason) "
            "VALUES(?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET "
            "resume_at=excluded.resume_at,reason=excluded.reason',"
            "(%d,time.time(),%s,'mysw_bot'));" % (sid, until_lit)
        )
    else:
        op = "c.execute('DELETE FROM source_pause WHERE source_id=?',(%d,));" % sid
    py = (
        "import sqlite3,json,time;"
        "c=sqlite3.connect(%r,timeout=15);"
        "%s"
        "c.execute('INSERT INTO admin_audit(ts,action,target,user_id,detail) "
        "VALUES(?,?,?,?,?)',(time.time(),%r,str(%d),None,'mysw_bot'));"
        "c.commit();"
        "row=c.execute('SELECT source_id FROM source_pause WHERE source_id=?',"
        "(%d,)).fetchone();"
        "print(json.dumps({'paused':row is not None}))"
        % (TGV_DB, op, "source.pause" if paused else "source.resume", sid, sid)
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=25)
    return bool(data) and data.get("paused") is paused


TGV_EVENT_LABELS = {
    "video.enqueued": ("📥", "в очередь"),
    "video.processed": ("🎞", "обработано"),
    "video.delivered": ("✅", "отправлено"),
    "video.delivery_failed": ("⚠️", "ошибка отправки"),
    "video.dead_letter": ("🛑", "не доставлено"),
    "video.filtered": ("🧹", "отфильтровано"),
    "video.duplicate": ("♻️", "дубликат"),
    "telegram.error": ("🔻", "ошибка Telegram"),
    "system.start": ("🚀", "запуск"),
    "system.stop": ("🛑", "остановка"),
    "queue.recovered": ("🛠", "очередь восстановлена"),
    "backup.created": ("💾", "создан бэкап"),
}
TGV_DETAIL_LABELS = {"created": "создано"}


def tgv_history_text(mode: str = "all") -> str:
    where = {"err": " WHERE etype IN ('video.delivery_failed','video.dead_letter','telegram.error','video.filtered') ",
             "ok": " WHERE etype IN ('video.delivered') ",
             "sys": " WHERE etype IN ('system.start','system.stop','queue.recovered','backup.created') "}.get(mode, " ")
    py = (
        "import sqlite3,json;c=sqlite3.connect('/home/adelf/projects/tg-video/data/data.db');"
        "c.row_factory=sqlite3.Row;"
        "print(json.dumps([dict(r) for r in c.execute("
        f"'SELECT ts,etype,source_title,source_id,status,error,detail FROM events{where}"
        "ORDER BY id DESC LIMIT 10')]))"
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    rows = data if isinstance(data, list) else []
    title = {"err": "\u043e\u0448\u0438\u0431\u043a\u0438", "ok": "\u0434\u043e\u0441\u0442\u0430\u0432\u043a\u0438",
             "sys": "\u0441\u0438\u0441\u0442\u0435\u043c\u043d\u044b\u0435"}.get(mode, "\u0441\u043e\u0431\u044b\u0442\u0438\u044f")
    if not rows:
        return "\U0001F4CB *TG-VIDEO \u2014 \u0438\u0441\u0442\u043e\u0440\u0438\u044f (" + title + ")*\n\n\u041d\u0435\u0442 \u0437\u0430\u043f\u0438\u0441\u0435\u0439."
    text = "\U0001F4CB *TG-VIDEO \u2014 \u0438\u0441\u0442\u043e\u0440\u0438\u044f (" + title + ")*\n\n"
    for r in rows:
        import time as _t
        ts = _t.strftime('%d.%m %H:%M', _t.localtime(r.get('ts', 0)))
        name = r.get('source_title') or r.get('source_id') or 'без названия'
        etype = str(r.get('etype') or '')
        icon, label = TGV_EVENT_LABELS.get(
            etype, ('•', etype.replace('.', ' · ') or 'событие')
        )
        text += '• `' + ts + '` ' + icon + ' ' + label + ' — ' + str(name) + '\n'
        if r.get('error'):
            text += '  ❌ ' + str(r.get('error'))[:80] + '\n'
        detail = TGV_DETAIL_LABELS.get(str(r.get('detail') or ''), r.get('detail'))
        if detail:
            text += '  ℹ ' + str(detail)[:60] + '\n'
    return text


def tgv_history_kb():
    return [
        [InlineKeyboardButton("\U0001F4CB \u0412\u0441\u0435", callback_data="tgv_hist_all"),
         InlineKeyboardButton("\u274c \u041e\u0448\u0438\u0431\u043a\u0438", callback_data="tgv_hist_err"),
         InlineKeyboardButton("\u2705 \u0414\u043e\u0441\u0442\u0430\u0432\u043a\u0438", callback_data="tgv_hist_ok")],
        [InlineKeyboardButton("\U0001F504 \u0421\u0438\u0441\u0442\u0435\u043c\u0430", callback_data="tgv_hist_sys")],
        [InlineKeyboardButton("\u25c0\ufe0f \u041d\u0430\u0437\u0430\u0434", callback_data="tgv_menu")],
    ]


def tgv_monitor_text() -> str:
    py = (
        "import sqlite3,json,time;c=sqlite3.connect('/home/adelf/projects/tg-video/data/data.db');"
        "c.row_factory=sqlite3.Row;"
        "q={r['status']:r['n'] for r in c.execute('SELECT status,COUNT(*) n FROM queue GROUP BY status')};"
        "e=c.execute('SELECT COUNT(*) n FROM events WHERE ts>?',(time.time()-86400,)).fetchone()['n'];"
        "print(json.dumps({'queue':q,'events24':e}))"
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    q = (data or {}).get("queue") or {}
    e24 = (data or {}).get("events24") or "\u043d/\u0434"
    def n(k):
        return q.get(k, 0)
    return (
        "\U0001F4CA *TG-VIDEO \u2014 \u043c\u043e\u043d\u0438\u0442\u043e\u0440\u0438\u043d\u0433*\n\n"
        f"\u23f3 \u0412 \u043e\u0447\u0435\u0440\u0435\u0434\u0438: `{n('pending')}`\n"
        f"\u2699 \u041e\u0431\u0440\u0430\u0431\u043e\u0442\u043a\u0430: `{n('processing')}` \u00b7 \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0430 : `{n('sending')}`\n"
        f"\u2753 \u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u043e: `{n('delivery_unknown')}`\n"
        f"\u2705 \u0423\u0441\u043f\u0435\u0448\u043d\u043e: `{n('succeeded')}` \u00b7 \u043d\u0435 \u0434\u043e\u0441\u0442\u0430\u0432\u043b\u0435\u043d\u043e `{n('dead_letter')}`\n"
        f"\U0001F4C5 \u0421\u043e\u0431\u044b\u0442\u0438\u0439 \u0437\u0430 24\u0447: `{e24}`\n\n"
        "\u041f\u043e\u0434\u0440\u043e\u0431\u043d\u043e \u043f\u043e \u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a\u0430\u043c \u2014 \u0432 Mini App."
    )


def tgv_query_health() -> dict:
    """\u0420\u0430\u0437\u0431\u0438\u0440\u0430\u0435\u0442 /healthz \u043a\u0430\u043a JSON. {api, telegram, status}."""
    out = host_run(f"curl -fsS --max-time 6 {TGV_HEALTH_URL}", timeout=12)
    if not out:
        return {"api": "unreachable", "telegram": None, "status": None}
    if out.startswith(("\u274c", "\u23f0")):
        return {"api": "error", "telegram": None, "status": None, "raw": out[:200]}
    try:
        data = json.loads(out)
    except Exception:
        return {"api": "error", "telegram": None, "status": None, "raw": out[:200]}
    api = "ok" if data.get("status") == "ok" else "down"
    tg = data.get("telegram_connected")
    return {"api": api, "telegram": bool(tg) if tg is not None else None,
            "status": data.get("status")}

def tgv_queue_text() -> str:
    py = (
        "import sqlite3,json;c=sqlite3.connect('/home/adelf/projects/tg-video/data/data.db');"
        "c.row_factory=sqlite3.Row;"
        "counts={r['status']:r['n'] for r in c.execute('SELECT status,COUNT(*) n FROM queue GROUP BY status')};"
        "paused=c.execute(\"SELECT value FROM settings WHERE key='queue_paused'\").fetchone();"
        "print(json.dumps({'counts':counts,'paused':bool(paused and paused['value']=='1')}))"
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    counts = (data or {}).get("counts") or {}
    paused = bool((data or {}).get("paused"))
    def nn(k):
        return counts.get(k, 0)
    p = "\u23f8\ufe0f" if paused else "\u25b6\ufe0f"
    stat = "\u043f\u0430\u0443\u0437\u0430" if paused else "\u0430\u043a\u0442\u0438\u0432\u043d\u0430"
    return (
        "\U0001F3AC *TG-VIDEO \u2014 \u043e\u0447\u0435\u0440\u0435\u0434\u044c*\n\n"
        f"{p} \u041e\u0447\u0435\u0440\u0435\u0434\u044c: `{stat}`\n"
        f"\u23f3 \u041e\u0436\u0438\u0434\u0430\u044e\u0442: `{nn('pending')}`\n"
        f"\u2699\ufe0f \u0412 \u043e\u0431\u0440\u0430\u0431\u043e\u0442\u043a\u0435: `{nn('processing')}`\n"
        f"\U0001F4E4 \u041e\u0442\u043f\u0440\u0430\u0432\u043a\u0430: `{nn('sending')}`\n"
        f"\U0001F501 \u041f\u043e\u0432\u0442\u043e\u0440\u044b: `{nn('retry_wait')}`\n"
        f"\u2753 \u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u043e: `{nn('delivery_unknown')}`\n"
        f"\u2705 \u0423\u0441\u043f\u0435\u0448\u043d\u043e: `{nn('succeeded')}`\n"
        f"\u274c Не доставлено: `{nn('dead_letter')}`\n\n"
        "\u041f\u043e\u0434\u0440\u043e\u0431\u043d\u043e \u2014 \u0432 Mini App."
    )



def tgv_status_text() -> str:
    active = (host_run(f"systemctl is-active {TGV_SERVICE}", timeout=15) or "неизвестно").strip()
    started = (host_run(f"systemctl show {TGV_SERVICE} -p ActiveEnterTimestamp --value", timeout=15) or "неизвестно").strip()
    health = tgv_query_health()
    api = host_run(f"curl -fsS -o /dev/null -w '%{{http_code}}' --max-time 6 {TGV_HEALTH_URL}", timeout=12).strip()
    if not api or not api.isdigit():
        api = "недоступен"
    mt_host, _, mt_port = TGV_MT_PROXY.partition(":")
    if mt_host and mt_port.isdigit():
        mt = host_run(
            f"timeout 2 bash -c 'cat < /dev/null > /dev/tcp/{mt_host}/{mt_port}'"
            " && echo open || echo closed",
            timeout=10,
        ).strip()
    else:
        mt = "unknown"
    mt_text = {"open": "открыт", "closed": "закрыт"}.get(mt, "неизвестно")
    if not started:
        started = "н/д"

    svc_emoji = "\U0001F7E2" if active == "active" else "\U0001F534"
    hapi = health.get("api")
    a_emoji = "\U0001F7E2" if hapi == "ok" else ("\U0001F7E0" if hapi == "down" else "\U0001F534")
    tg = health.get("telegram")
    h_emoji = "\U0001F7E2" if tg is True else ("\U0001F534" if tg is False else "\U0001F7E0")
    api2_emoji = "\U0001F7E2" if api.isdigit() and api.startswith("2") else "\U0001F534"
    m_emoji = "\U0001F7E2" if mt == "open" else "\U0001F534"
    api_state = {"ok": "\u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d",
                 "down": "\u043d\u0435 \u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442"}.get(hapi, "\u043d\u0435\u0442 \u0434\u0430\u043d\u043d\u044b\u0445")
    tg_state = "\u0434\u0430" if tg is True else ("\u043d\u0435\u0442" if tg is False else "\u043d\u0435\u0442 \u0434\u0430\u043d\u043d\u044b\u0445")

    return (
        "\U0001F3AC *TG-VIDEO \u2014 \u0441\u0442\u0430\u0442\u0443\u0441*\n\n"
        f"{svc_emoji} \u0421\u043b\u0443\u0436\u0431\u0430: `{active}`\n"
        f"\U0001F552 \u0421\u0442\u0430\u0440\u0442: `{started}`\n"
        f"{a_emoji} API: `{api_state}`\n"
        f"{h_emoji} Telegram: `{tg_state}`\n"
        f"{api2_emoji} \u041b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439 API: `{api}`\n"
        f"{m_emoji} MTProxy `{TGV_MT_PROXY}`: `{mt_text}`\n"
        f"\U0001F517 Mini App: [\u043e\u0442\u043a\u0440\u044b\u0442\u044c]({TGV_PUBLIC_URL})"
    )


def tgv_sources_data():
    """Источники tg-video: счётчики + top-8 по активности (B-8, 3.5.3).

    Read-only чтение БД на хосте одним запросом: имена источников — из
    events.source_title (самое свежее), активность — события за 7 дней,
    паузы — из source_pause (истёкшие считаются снятыми, как и в
    приложении). Возвращает (text, top); клавиатура — tgv_sources_kb.
    """
    py = (
        "import sqlite3,json,time;"
        "c=sqlite3.connect(%r,timeout=15);c.row_factory=sqlite3.Row;"
        "now=time.time();week=now-7*86400;"
        "active=c.execute('SELECT COUNT(*) FROM sources').fetchone()[0];"
        "arch=c.execute('SELECT COUNT(*) FROM archived').fetchone()[0];"
        "sent=c.execute('SELECT COUNT(*) FROM sent').fetchone()[0];"
        "sql=('SELECT e.source_id AS id,'"
        "'(SELECT source_title FROM events e2 WHERE e2.source_id=e.source_id '"
        "'AND e2.source_title IS NOT NULL ORDER BY e2.ts DESC LIMIT 1) AS title,'"
        "'SUM(CASE WHEN e.etype IN (?,?) THEN 1 ELSE 0 END) AS done,'"
        "'COUNT(*) AS evts,'"
        "'(SELECT COUNT(*) FROM queue q WHERE q.source_id=e.source_id AND '"
        "'q.status IN (?,?,?)) AS inq,'"
        "'(SELECT sp.paused_at FROM source_pause sp WHERE sp.source_id=e.source_id) AS pa,'"
        "'(SELECT sp.resume_at FROM source_pause sp WHERE sp.source_id=e.source_id) AS resume_at '"
        "'FROM events e WHERE e.source_id IS NOT NULL AND e.ts>=? '"
        "'GROUP BY e.source_id ORDER BY done DESC,evts DESC LIMIT 8');"
        "rows=c.execute(sql,('video.delivered','video.processed','pending','processing','failed',week)).fetchall();"
        "top=[{'id':r['id'],'title':r['title'] or str(r['id']),"
        "'done':r['done'] or 0,'inq':r['inq'] or 0,"
        "'paused':(r['pa'] is not None) and (r['resume_at'] is None or r['resume_at']>now),"
        "'resume_at':r['resume_at']} for r in rows];"
        "print(json.dumps({'active':active,'arch':arch,'sent':sent,'top':top}))"
        % TGV_DB
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=25)
    if not isinstance(data, dict):
        data = {"active": "н/д", "arch": "н/д", "sent": "н/д", "top": []}
    top = data.get("top") if isinstance(data.get("top"), list) else []
    text = (
        "📂 *TG-VIDEO — источники*\n\n"
        f"🔢 Активных: `{data.get('active')}` · Архив: `{data.get('arch')}`\n"
        f"📤 Отправлено всего: `{data.get('sent')}`\n"
    )
    if top:
        text += "\n🔥 *Активность за 7 дней:*\n"
        for i, s in enumerate(top, 1):
            line = f"{i}. `{s['title']}` — ✅ `{s['done']}`, очередь `{s['inq']}`"
            if s.get("paused"):
                if s.get("resume_at") is None:
                    line += " ⏸∞"
                else:
                    line += (" ⏸до " + time.strftime(
                        "%d.%m %H:%M", time.localtime(s["resume_at"])))
            text += line + "\n"
    else:
        text += "\nСобытий за 7 дней не найдено."
    text += (
        "\n⏸/▶️ — пауза/возобновление источника (∞); "
        "сроки и полное управление — в Mini App.\n"
        f"🔗 [Открыть Mini App]({TGV_PUBLIC_URL})"
    )
    return text, top


def tgv_sources_kb(top):
    rows = []
    for s in top[:8]:
        name = s.get("title") or str(s.get("id"))
        if len(name) > 24:
            name = name[:23] + "…"
        if s.get("paused"):
            rows.append([InlineKeyboardButton("▶️ " + name,
                                              callback_data=f"tgv_srr_{s['id']}")])
        else:
            rows.append([InlineKeyboardButton("⏸ " + name,
                                              callback_data=f"tgv_srp_{s['id']}")])
    rows.append([InlineKeyboardButton("🔄 Обновить", callback_data="tgv_src"),
                 InlineKeyboardButton("📋 Все", callback_data="tgv_sfl")])
    rows.append([InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")])
    return rows


# --- P2 3.5.5: выбор продолжительности паузы источника в боте (как в Mini App) ---
# Те же сроки, что _resume_ts в Mini App (app/api/ops.py): 1ч/6ч/12ч/24ч/бессрочно.
TGV_PAUSE_DURATIONS = (
    ("1h", "1 ч", 3600),
    ("6h", "6 ч", 6 * 3600),
    ("12h", "12 ч", 12 * 3600),
    ("24h", "24 ч", 24 * 3600),
    ("inf", "♾️ Бессрочно", None),
)
TGV_PAUSE_SECONDS = {code: secs for code, _label, secs in TGV_PAUSE_DURATIONS}


def tgv_source_name(source_id) -> str:
    """Название источника (свежее events.source_title), как в tgv_sources_data."""
    try:
        sid = int(source_id)
    except (TypeError, ValueError):
        return str(source_id)
    py = (
        "import sqlite3,json;c=sqlite3.connect(%r,timeout=15);"
        "r=c.execute('SELECT source_title FROM events WHERE source_id=%d "
        "AND source_title IS NOT NULL ORDER BY ts DESC LIMIT 1').fetchone();"
        "print(json.dumps({'name': r[0] if r else None}))" % (TGV_DB, sid)
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=15)
    name = (data.get("name") or "").strip() if isinstance(data, dict) else ""
    return name or str(sid)


def tgv_pause_duration_kb(source_id: int):
    """Меню выбора срока паузы для конкретного источника (P2 3.5.5)."""
    rows, line = [], []
    for code, label, _secs in TGV_PAUSE_DURATIONS:
        line.append(InlineKeyboardButton(label, callback_data=f"tgv_spd_{source_id}_{code}"))
        if len(line) == 2:
            rows.append(line)
            line = []
    if line:
        rows.append(line)
    rows.append([InlineKeyboardButton("◀️ К источникам", callback_data="tgv_src")])
    return rows


def tgv_pause_confirm_text(name: str, until: float | None) -> str:
    if until is None:
        return f"⏸ *{name}*\nПауза: **бессрочно** (до возобновления)"
    end = time.strftime("%d.%m.%Y %H:%M", time.localtime(until))
    return f"⏸ *{name}*\nПауза установлена до **{end}**"


# --- P3 3.5.5: полный список источников (пагинация/сортировка/фильтр) ---
TGV_FULL_PER_PAGE = 10
TGV_SORT_LABELS = {"a": "📊 активность", "n": "🏷 имя"}
TGV_FILTER_LABELS = {"all": "Все", "act": "⚪ Активные", "pau": "⏸ На паузе"}
_TGV_VIEW = {}  # chat_id -> ("top",) | ("full", sort, filt, page); last tg-video view


def tgv_sources_all() -> list:
    """P3 3.5.5: ВСЕ активные источники (не только top-8) для полного списка.

    Те же источники данных, что и tgv_sources_data (таблица sources + events
    для имени/активности + source_pause для паузы), но возвращает каждый
    источник, чтобы UI мог пагинировать/сортировать/фильтровать локально.
    Чистое read-only чтение одним запросом; SQL — одна строка (без фрагментов).
    """
    py = '''import sqlite3,json,time
c=sqlite3.connect(%r,timeout=15);c.row_factory=sqlite3.Row
now=time.time();week=now-7*86400
sql=("SELECT s.channel_id AS id,"
     "(SELECT source_title FROM events e WHERE e.source_id=s.channel_id AND e.source_title IS NOT NULL ORDER BY e.ts DESC LIMIT 1) AS title,"
     "(SELECT COUNT(*) FROM events e WHERE e.source_id=s.channel_id AND e.etype IN (?,?) AND e.ts>=?) AS done,"
     "(SELECT COUNT(*) FROM queue q WHERE q.source_id=s.channel_id AND q.status IN (?,?,?)) AS inq,"
     "(SELECT sp.paused_at FROM source_pause sp WHERE sp.source_id=s.channel_id) AS pa,"
     "(SELECT sp.resume_at FROM source_pause sp WHERE sp.source_id=s.channel_id) AS resume_at"
     " FROM sources s")
rows=c.execute(sql,('video.delivered','video.processed',week,'pending','processing','failed')).fetchall()
out=[{'id':r['id'],'title':r['title'] or ('Источник '+str(r['id'])),'done':r['done'] or 0,'inq':r['inq'] or 0,'paused':(r['pa'] is not None) and (r['resume_at'] is None or r['resume_at']>now),'resume_at':r['resume_at']} for r in rows]
print(json.dumps(out))''' % TGV_DB
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=25)
    return data if isinstance(data, list) else []


def tgv_sources_page(items, sort="a", filt="all", page=1, per_page=None):
    """Фильтр + сортировка + пагинация списка источников (на стороне бота)."""
    per_page = per_page or TGV_FULL_PER_PAGE
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    flt = [s for s in items
           if (filt == "all" or (filt == "act" and not s.get("paused"))
               or (filt == "pau" and s.get("paused")))]
    if sort == "n":
        flt = sorted(flt, key=lambda s: (s.get("title") or "").lower())
    else:  # activity: done desc, inq desc, then name
        flt = sorted(flt, key=lambda s: (-(s.get("done") or 0),
                                         -(s.get("inq") or 0),
                                         (s.get("title") or "").lower()))
    total = len(flt)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    start = (page - 1) * per_page
    return flt[start:start + per_page], total, pages, page


def tgv_sources_full_text(page_items, page, pages, sort, filt, total) -> str:
    lines = [
        "📋 *Все источники* — стр. {0}/{1}".format(page, pages),
        "{0} · {1} · всего: {2}".format(TGV_SORT_LABELS.get(sort, sort),
                                        TGV_FILTER_LABELS.get(filt, filt), total),
        "",
    ]
    if page_items:
        for i, s in enumerate(page_items, (page - 1) * TGV_FULL_PER_PAGE + 1):
            line = "{0}. `{1}` — ✅ `{2}".format(i, s.get("title"), s.get("done") or 0)
            if s.get("inq"):
                line += ", оч. `{0}`".format(s["inq"])
            if s.get("paused"):
                if s.get("resume_at") is None:
                    line += " ⏸∞"
                else:
                    line += " ⏸до " + time.strftime("%d.%m %H:%M", time.localtime(s["resume_at"]))
            lines.append(line)
    else:
        lines.append("— пусто —")
    return "\n".join(lines)


def tgv_sources_full_kb(page_items, page, pages, sort, filt):
    rows = []
    for s in page_items:
        name = s.get("title") or str(s.get("id"))
        if len(name) > 22:
            name = name[:21] + "…"
        if s.get("paused"):
            rows.append([InlineKeyboardButton("▶️ " + name, callback_data=f"tgv_srr_{s['id']}")])
        else:
            rows.append([InlineKeyboardButton("⏸ " + name, callback_data=f"tgv_srp_{s['id']}")])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton("← стр.", callback_data=f"tgv_sf_{sort}_{filt}_{page - 1}"))
    if page < pages:
        nav.append(InlineKeyboardButton("стр. →", callback_data=f"tgv_sf_{sort}_{filt}_{page + 1}"))
    if nav:
        rows.append(nav)
    other_sort = "n" if sort == "a" else "a"
    next_filt = {"all": "act", "act": "pau", "pau": "all"}.get(filt, "all")
    rows.append([
        InlineKeyboardButton(TGV_SORT_LABELS.get(sort, "📊"), callback_data=f"tgv_sf_{other_sort}_{filt}_{page}"),
        InlineKeyboardButton(TGV_FILTER_LABELS.get(filt, "Все"), callback_data=f"tgv_sf_{sort}_{next_filt}_{page}"),
    ])
    rows.append([
        InlineKeyboardButton("🔥 Топ-8", callback_data="tgv_src"),
        InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu"),
    ])
    return rows


def tgv_categories_text() -> str:
    py = (
        "import sqlite3,json;c=sqlite3.connect('/home/adelf/projects/tg-video/data/data.db');"
        "c.row_factory=sqlite3.Row;"
        "print(json.dumps([dict(r) for r in c.execute("
        "'SELECT c.id,c.name,c.topic_id,COUNT(s.channel_id) AS cnt FROM categories c "
        "LEFT JOIN sources s ON s.category_id=c.id GROUP BY c.id ORDER BY c.id')]))"
    )
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    rows = data if isinstance(data, list) else []
    if not rows:
        return "\U0001F5C2 *TG-VIDEO \u2014 \u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438*\n\n\u041a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438 \u043d\u0435 \u043d\u0430\u0439\u0434\u0435\u043d\u044b \u0438\u043b\u0438 \u0411\u0414 \u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u0430."
    text = "\U0001F5C2 *TG-VIDEO \u2014 \u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438 ({})*\n\n".format(len(rows))
    for r in rows:
        name = r.get("name", "?")
        topic = r.get("topic_id", "?")
        cnt = r.get("cnt", "?")
        text += "\u2022 `{}` \u2014 topic `{}`, \u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a\u043e\u0432 `{}`\n".format(name, topic, cnt)
    text += "\n\u0420\u0435\u0434\u0430\u043a\u0442\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u0435 \u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0439 \u2014 \u0432 Mini App."
    return text


def tgv_log_text() -> str:
    out = host_run(
        f"journalctl -u {TGV_SERVICE} -n 25 --no-pager --output=short-iso-precise 2>&1",
        timeout=20,
    )
    out = sanitize_codeblock(out).strip()
    if not out:
        out = "(логи пусты)"
    out = truncate_long_output(out, max_total=3500, head_chars=1500, tail_chars=1700)
    return out


def tgv_backup() -> str:
    """\u0417\u0430\u043f\u0443\u0441\u043a\u0430\u0435\u0442 \u0446\u0435\u043d\u0442\u0440\u0430\u043b\u0438\u0437\u043e\u0432\u0430\u043d\u043d\u044b\u0439 \u0431\u044d\u043a\u0430\u043f \u0438 \u043f\u043e\u043a\u0430\u0437\u044b\u0432\u0430\u0435\u0442 \u0440\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442."""
    out = host_run("/usr/bin/python3 /home/adelf/bin/backup_tg_video_db.py", timeout=60)
    ok = False
    path = "?"
    size = "?"
    integrity = "?"
    for ln in (out or "").splitlines():
        if ln.startswith("Backup OK:"):
            ok = True
            path = ln.split("Backup OK:", 1)[1].strip()
        elif ln.startswith("Size:"):
            size = ln.split("Size:", 1)[1].strip()
        elif ln.startswith("Integrity:"):
            integrity = ln.split("Integrity:", 1)[1].strip()
    if not ok:
        return ("\U0001F4BE *TG-VIDEO \u2014 \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u0430\u044f \u043a\u043e\u043f\u0438\u044f*\n\n"
                "\u274c \u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u044c \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u043e\u0435 \u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u0435:\n`"
                + truncate_long_output(out or "(\u043f\u0443\u0441\u0442\u043e)", max_total=600) + "`")
    return ("\U0001F4BE *TG-VIDEO \u2014 \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u0430\u044f \u043a\u043e\u043f\u0438\u044f*\n\n"
            "\u2705 \u0424\u0430\u0439\u043b: `" + path + "`\n"
            "\U0001F4E6 \u0420\u0430\u0437\u043c\u0435\u0440: `" + size + "`\n"
            "\U0001F6E1 \u0426\u0435\u043b\u043e\u0441\u0442\u043d\u043e\u0441\u0442\u044c: `" + integrity + "`\n\n"
            "\u041a\u043e\u043f\u0438\u0438: `/home/adelf/backups/tg-video/` (\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u0435 30 \u0434\u043d\u0435\u0439)")



def tgv_mtproxy_kb():
    return [
        [InlineKeyboardButton("\U0001F501 \u041f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c", callback_data="tgv_mt_restart")],
        [InlineKeyboardButton("\U0001F504 \u041e\u0431\u043d\u043e\u0432\u0438\u0442\u044c", callback_data="tgv_mtproxy")],
        [InlineKeyboardButton("\u25c0\ufe0f \u041d\u0430\u0437\u0430\u0434", callback_data="tgv_menu")],
    ]

def tgv_mtproxy_text() -> str:
    cstate = (host_run("docker inspect -f '{{.State.Running}}' tg-ws-proxy-test", timeout=15) or "?").strip()
    proc = (host_run("pgrep -f tg_ws_proxy | head -1", timeout=10) or "").strip()
    port = host_run(f"timeout 2 bash -c 'cat < /dev/null > /dev/tcp/{TGV_MT_PROXY}' && echo open || echo closed", timeout=10).strip()
    health = tgv_query_health()
    ce = "\U0001F7E2" if cstate == "true" else "\U0001F534"
    pe = "\U0001F7E2" if proc else "\U0001F534"
    pte = "\U0001F7E2" if port == "open" else "\U0001F534"
    he = "\U0001F7E2" if health.get("telegram") is True else "\U0001F534"
    proc_label = "\u0437\u0430\u043f\u0443\u0449\u0435\u043d" if proc else "\u043e\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442"
    return (
        "\U0001F50C *TG-VIDEO \u2014 MTProxy*\n\n"
        f"{ce} \u041a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440 `tg-ws-proxy-test`: `{cstate}`\n"
        f"{pe} \u041f\u0440\u043e\u0446\u0435\u0441\u0441: `{proc_label}`\n"
        f"{pte} \u041f\u043e\u0440\u0442 `{TGV_MT_PROXY}`: `{port}`\n"
        f"{he} Telegram (tg-video): `{health.get('telegram')}`\n"
    )

def tgv_mt_restart() -> str:
    # \u0421\u043d\u0430\u0447\u0430\u043b\u0430 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430: \u043d\u0435 \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0435\u043c \u0438\u0441\u043f\u0440\u0430\u0432\u043d\u044b\u0439 \u043f\u0440\u043e\u043a\u0441\u0438 \u0431\u0435\u0437 \u043d\u0435\u043e\u0431\u0445\u043e\u0434\u0438\u043c\u043e\u0441\u0442\u0438.
    cstate = (host_run("docker inspect -f '{{.State.Running}}' tg-ws-proxy-test", timeout=15) or "").strip()
    port = host_run(f"timeout 2 bash -c 'cat < /dev/null > /dev/tcp/{TGV_MT_PROXY}' && echo open || echo closed", timeout=10).strip()
    hb = tgv_query_health()
    if cstate == "true" and port == "open" and hb.get("telegram") is True:
        return "\u2705 MTProxy \u0438\u0441\u043f\u0440\u0430\u0432\u0435\u043d: \u043a\u043e\u043d\u0442\u0435\u0439\u043d\u0435\u0440 \u0437\u0430\u043f\u0443\u0449\u0435\u043d, \u043f\u043e\u0440\u0442 \u043e\u0442\u043a\u0440\u044b\u0442, Telegram \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d. \u041f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u043a \u043d\u0435 \u0442\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044f."

    host_run("docker restart tg-ws-proxy-test", timeout=90)
    import time
    ok = False
    for _ in range(15):
        if host_run(f"timeout 2 bash -c 'cat < /dev/null > /dev/tcp/{TGV_MT_PROXY}' && echo open || echo closed", timeout=10).strip() == "open":
            ok = True
            break
        time.sleep(1)
    host_run(f"sudo -n systemctl restart {TGV_SERVICE}", timeout=60)
    import time
    time.sleep(2)
    health_after = tgv_query_health()
    tg_ok = health_after.get("telegram") is True
    if ok and tg_ok:
        return "\u2705 MTProxy \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0435\u043d, \u043f\u043e\u0440\u0442 \u043e\u0442\u043a\u0440\u044b\u0442, tg-video \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0435\u043d, Telegram \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d."
    if not ok:
        return "\u26a0\ufe0f MTProxy \u043f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0449\u0435\u043d, \u043d\u043e \u043f\u043e\u0440\u0442 \u043d\u0435 \u043f\u043e\u044f\u0432\u0438\u043b\u0441\u044f. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0432\u0440\u0443\u0447\u043d\u0443\u044e."
    return "\u26a0\ufe0f \u041f\u043e\u0440\u0442 \u043e\u0442\u043a\u0440\u044b\u0442, \u043d\u043e Telegram \u043d\u0435 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0441\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u0435 tg-video."



def tgv_backups_kb():
    return [
        [InlineKeyboardButton("\U0001F4BE \u0421\u043e\u0437\u0434\u0430\u0442\u044c \u0441\u0435\u0439\u0447\u0430\u0441", callback_data="tgv_backup_now")],
        [InlineKeyboardButton("\u25c0\ufe0f \u041d\u0430\u0437\u0430\u0434", callback_data="tgv_menu")],
    ]

def tgv_backups_text() -> str:
    timer = (host_run("systemctl is-active tg-video-backup.timer", timeout=15) or "?").strip()
    nxt = (host_run("systemctl show tg-video-backup.timer -p NextElapseUSecRealtime --value", timeout=15) or "?").strip()
    py = ("import os,glob,time,datetime;"
          "fs=sorted(glob.glob('/home/adelf/backups/tg-video/tg-video-*.sqlite3'),key=os.path.getmtime,reverse=True)[:3];"
          "import json;"
          "print(json.dumps([{'n':os.path.basename(f),'s':os.path.getsize(f),'t':datetime.datetime.fromtimestamp(os.path.getmtime(f)).strftime('%Y-%m-%d %H:%M')} for f in fs]))")
    data = host_run_json(f"python3 -c {shlex.quote(py)}", timeout=20)
    rows = data if isinstance(data, list) else []
    body = "\U0001F4BE *TG-VIDEO \u2014 \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u044b\u0435 \u043a\u043e\u043f\u0438\u0438*\n\n"
    body += f"\u23f1 \u0422\u0430\u0439\u043c\u0435\u0440: `{timer}`\n"
    body += f"\u23f3 \u0421\u043b\u0435\u0434\u0443\u044e\u0449\u0438\u0439: `{nxt}`\n\n"
    if not rows:
        body += "\u0411\u044d\u043a\u0430\u043f\u043e\u0432 \u043f\u043e\u043a\u0430 \u043d\u0435\u0442."
    else:
        for r in rows:
            body += f"\u2022 `{r.get('n')}`\n   `{r.get('t')}` \u00b7 `{r.get('s')}` \u0431\u0430\u0439\u0442\n"
    body += "\n\u0426\u0435\u043d\u0442\u0440\u0430\u043b\u0438\u0437\u043e\u0432\u0430\u043d\u043d\u044b\u0439 \u043c\u0435\u0445\u0430\u043d\u0438\u0437\u043c (\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u0435 30 \u0434\u043d\u0435\u0439)."
    return body

def tgv_backup_now() -> str:
    # \u0428\u0442\u0430\u0442\u043d\u044b\u0439 systemd-\u043c\u0435\u0445\u0430\u043d\u0438\u0437\u043c: tg-video-backup.service
    out = host_run(f"sudo -n systemctl start {TGV_BACKUP_SERVICE} && systemctl show {TGV_BACKUP_SERVICE} -p Result --value && systemctl show {TGV_BACKUP_SERVICE} -p ExecMainStatus --value", timeout=90)
    # ExecMainStatus 0 \u0437\u043d\u0430\u0447\u0438\u0442 \u0443\u0441\u043f\u0435\u0445
    result = "ok"
    main = None
    for ln in (out or "").splitlines():
        ln = ln.strip()
        if ln in ("success", "failed", "exit-code"):
            result = ln
        elif ln.isdigit():
            main = ln
    if result != "success" or main not in (None, "0"):
        return ("\U0001F4BE *TG-VIDEO \u2014 \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u043e\u0435 \u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u0438\u0435*\n\n"
                "\u274c \u0421\u043b\u0443\u0436\u0431\u0430 \u0432\u0435\u0440\u043d\u0443\u043b\u0430 Result=`" + str(result) + "` ExecMainStatus=`" + str(main) + "`\n"
                "\u041f\u043e\u0434\u0440\u043e\u0431\u043d\u043e\u0441\u0442\u0438 \u0432: `journalctl -u tg-video-backup.service -n 20`")
    return tgv_backups_text()


def get_ufw_status_text() -> str:
    out = host_run("sudo -n ufw status verbose 2>&1 | awk 'NR<=250{print}'", timeout=20)
    out = sanitize_codeblock(out).strip()
    if not out:
        out = "(нет данных)"
    out = truncate_long_output(out, max_total=3500, head_chars=1500, tail_chars=1700)
    return out

def get_updates_check_text() -> str:
    # Убираем “служебный” предупреждающий вывод, чтобы не мешал списку пакетов.
    out = host_run(
        "apt list --upgradable 2>&1 | sed -e '/WARNING: apt does not have a stable CLI interface/d' | head -n 200",
        timeout=90,
    )
    out = sanitize_codeblock(out).strip()
    if not out:
        out = "(нет данных)"
    out = truncate_long_output(out, max_total=3500, head_chars=1500, tail_chars=1700)
    return out

def _run_backup_now_unlocked(paths: list[str] | None = None, label: str = "manual", retention_days: int | None = None) -> dict:
    paths = paths or backup_config.get("paths") or ["/home/adelf/projects"]
    retention_days = int(retention_days if retention_days is not None else backup_config.get("retention_days", 14))
    backup_root = str(backup_config.get("backup_root") or "/home/adelf/backups")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_label = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in label)[:40] or "backup"
    archive_name = f"{ts}-{safe_label}.tar.gz"
    archive_path = backup_root.rstrip("/") + "/" + archive_name
    checksum_path = archive_path + ".sha256"
    meta_path = archive_path + ".json"
    quoted_paths = " ".join(shlex.quote(p) for p in paths)
    cmd = (
        f"mkdir -p -- {shlex.quote(backup_root)} && "
        f"tar -czf {shlex.quote(archive_path)} {quoted_paths} 2>&1 && "
        f"sha256sum {shlex.quote(archive_path)} > {shlex.quote(checksum_path)} && "
        f"python3 - <<'PY'\n"
        f"import json\n"
        f"meta={{'created':'{ts}','label':'{safe_label}','archive':'{archive_path}','paths':{json.dumps(paths)},'retention_days':{max(1, retention_days)}}}\n"
        f"open('{meta_path}','w',encoding='utf-8').write(json.dumps(meta,ensure_ascii=False,indent=2))\n"
        f"PY\n"
        f"find {shlex.quote(backup_root)} -maxdepth 1 -type f -name '*.tar.gz' -mtime +{max(1, retention_days)} -delete"
    )
    out = host_run(cmd, timeout=3600)
    if out.startswith("❌") or out.startswith("⏰"):
        backup_config["last_status"] = out
        save_json_file(BACKUP_CONFIG_FILE, backup_config)
        return {"ok": False, "error": out}
    backup_config["last_file"] = archive_path
    backup_config["last_checksum"] = checksum_path
    backup_config["last_meta"] = meta_path
    backup_config["last_status"] = "ok"
    backup_config["last_run_ts"] = int(time.time())
    save_json_file(BACKUP_CONFIG_FILE, backup_config)
    return {"ok": True, "archive": archive_path, "checksum": checksum_path, "meta": meta_path, "output": out}

def run_backup_now(paths: list[str] | None = None, label: str = "manual", retention_days: int | None = None) -> dict:
    with _BACKUP_LOCK:
        return _run_backup_now_unlocked(paths=paths, label=label, retention_days=retention_days)


def verify_backup_archive(archive_path: str) -> dict:
    if not archive_path:
        return {"ok": False, "error": "archive path is empty"}
    checksum_path = archive_path + ".sha256"
    cmd = (
        f"test -f {shlex.quote(archive_path)} && "
        f"test -f {shlex.quote(checksum_path)} && "
        f"sha256sum -c {shlex.quote(checksum_path)} 2>&1 && "
        f"tar -tzf {shlex.quote(archive_path)} >/dev/null 2>&1 && echo VERIFY_OK"
    )
    out = host_run(cmd, timeout=120)
    if out.startswith("❌") or out.startswith("⏰") or "VERIFY_OK" not in out:
        return {"ok": False, "error": out}
    return {"ok": True, "output": out}

def get_backup_menu_text() -> str:
    paths = backup_config.get("paths") or []
    ptxt = "\n".join([f"- `{p}`" for p in paths]) if paths else "- (пусто)"
    return (
        "🗄 *Бэкапы*\n\n"
        f"Пути:\n{ptxt}\n\n"
        f"Retention: `{backup_config.get('retention_days', 14)}` дней\n"
        f"Папка бэкапов: `{backup_config.get('backup_root', '/home/adelf/backups')}`\n"
        f"Последний файл: `{backup_config.get('last_file') or '—'}`\n"
        f"SHA256: `{backup_config.get('last_checksum') or '—'}`\n"
        f"Статус: `{backup_config.get('last_status') or '—'}`"
    )

def get_backup_menu_keyboard() -> list:
    return [
        [
            InlineKeyboardButton("▶️ Сделать сейчас", callback_data="backup_run_now"),
            InlineKeyboardButton("📁 Быстрый путь projects", callback_data="backup_set_projects"),
        ],
        [InlineKeyboardButton("✅ Проверить последний", callback_data="backup_verify_last")],
        [
            InlineKeyboardButton("✏️ Указать пути", callback_data="backup_set_paths_prompt"),
            InlineKeyboardButton("♻️ Retention", callback_data="backup_set_retention_prompt"),
        ],
        [
            InlineKeyboardButton("📦 Инвентарь", callback_data="backup_inventory"),
            InlineKeyboardButton("📊 Каталоги", callback_data="backup_dirs"),
        ],
        [
            InlineKeyboardButton("🖵 Backup-manager", callback_data="backup_manager_status"),
        ],
        [InlineKeyboardButton("🔄 Обновить", callback_data="backup_menu")],
    ]

def get_autoheal_text() -> str:
    enabled = "ON" if autoheal_config.get("enabled", True) else "OFF"
    lines = []
    for svc in SERVICES:
        state = "ON" if autoheal_config.get("services", {}).get(svc, True) else "OFF"
        lines.append(f"- `{svc}`: `{state}`")
    return (
        "🩺 *Автопочинка сервисов*\n\n"
        f"Глобально: `{enabled}`\n"
        f"Лимит рестартов/час: `{autoheal_config.get('max_restarts_per_hour', 6)}`\n\n"
        + "\n".join(lines)
    )

def get_autoheal_keyboard() -> list:
    kb = [
        [
            InlineKeyboardButton("🔁 Toggle Global", callback_data="autoheal_toggle_global"),
            InlineKeyboardButton("🧪 Проверить сейчас", callback_data="autoheal_run_check"),
        ],
        [InlineKeyboardButton("🧮 Лимит/час", callback_data="autoheal_limit_prompt")],
    ]
    row = []
    for svc in SERVICES:
        row.append(InlineKeyboardButton(f"{svc}", callback_data=f"autoheal_tog_{svc}"))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([InlineKeyboardButton("🔄 Обновить", callback_data="autoheal_menu")])
    return kb

def find_task(task_id: str) -> dict | None:
    for t in schedules:
        if t.get("id") == task_id:
            return t
    return None

def scheduler_text() -> str:
    if not schedules:
        return "⏰ *Планировщик*\n\nЗадач пока нет."
    lines = []
    for t in schedules[:30]:
        en = "✅" if t.get("enabled", True) else "⛔"
        lines.append(
            f"{en} `{t.get('id')}` {t.get('name')} [{task_kind_label(t)}]\n"
            f"next: `{human_dt(t.get('next_run_ts'))}` | last: `{human_dt(t.get('last_run_ts'))}`"
        )
    return "⏰ *Планировщик*\n\n" + "\n\n".join(lines)

def scheduler_keyboard() -> list:
    kb = [
        [
            InlineKeyboardButton("➕ Shell interval", callback_data="sched_new_shell"),
            InlineKeyboardButton("➕ Backup daily", callback_data="sched_new_backup"),
        ],
        [
            InlineKeyboardButton("➕ Service interval", callback_data="sched_new_service"),
            InlineKeyboardButton("➕ Apt daily", callback_data="sched_new_apt"),
        ],
        [InlineKeyboardButton("🧷 По ID (управление)", callback_data="sched_manage_prompt")],
        [InlineKeyboardButton("▶️ Выполнить due", callback_data="sched_run_due_now")],
        [InlineKeyboardButton("🔄 Обновить", callback_data="sched_menu")],
    ]
    return kb

def scheduler_task_detail_text(task: dict) -> str:
    return (
        f"🧩 *Задача:* `{task.get('name')}`\n"
        f"ID: `{task.get('id')}`\n"
        f"Тип: `{task_kind_label(task)}`\n"
        f"Enabled: `{'yes' if task.get('enabled', True) else 'no'}`\n"
        f"Schedule: `{task.get('schedule_type')}`\n"
        f"Next: `{human_dt(task.get('next_run_ts'))}`\n"
        f"Last: `{human_dt(task.get('last_run_ts'))}`\n"
        f"Status: `{task.get('last_status') or '—'}`"
    )

def scheduler_task_detail_kb(task_id: str) -> list:
    return [
        [
            InlineKeyboardButton("🔁 Enable/Disable", callback_data=f"sched_toggle_{task_id}"),
            InlineKeyboardButton("▶️ Run now", callback_data=f"sched_run_{task_id}"),
        ],
        [InlineKeyboardButton("🗑 Delete", callback_data=f"sched_del_{task_id}")],
        [InlineKeyboardButton("◀️ Назад", callback_data="sched_menu")],
    ]

def _execute_scheduler_task_unlocked(task: dict) -> tuple[bool, str]:
    kind = task.get("kind")
    if kind == "shell":
        cmd = str(task.get("command") or "").strip()
        if not cmd:
            return False, "empty command"
        out = host_run(cmd, timeout=task.get("timeout", 600))
        if out.startswith("❌") or out.startswith("⏰"):
            return False, out
        return True, out[:800]
    if kind == "service":
        svc = str(task.get("service") or "")
        action = str(task.get("action") or "restart")
        if svc not in SERVICES:
            return False, "unknown service"
        out = host_run(f"sudo -n systemctl {action} {shlex.quote(svc)}", timeout=120)
        if out.startswith("❌") or out.startswith("⏰"):
            return False, out
        return True, f"{action} {svc}"
    if kind == "backup":
        r = run_backup_now(paths=task.get("paths") or backup_config.get("paths"), label=task.get("name") or "task", retention_days=task.get("retention_days"))
        return (True, r.get("archive", "")) if r.get("ok") else (False, r.get("error", "backup error"))
    if kind == "apt":
        out = host_run(
            "DEBIAN_FRONTEND=noninteractive sudo -n apt-get update && "
            "DEBIAN_FRONTEND=noninteractive sudo -n apt-get -y full-upgrade "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold",
            timeout=1800,
        )
        if out.startswith("❌") or out.startswith("⏰"):
            return False, out
        return True, "apt full-upgrade done"
    return False, "unknown task kind"

def execute_scheduler_task(task: dict) -> tuple[bool, str]:
    with _SCHEDULER_LOCK:
        return _execute_scheduler_task_unlocked(task)


def _autoheal_tick_unlocked() -> list[str]:
    if not autoheal_config.get("enabled", True):
        return []
    alerts = []
    max_per_hour = int(autoheal_config.get("max_restarts_per_hour", 6))
    for svc in SERVICES:
        if not autoheal_config.get("services", {}).get(svc, True):
            continue
        st = host_run(f"systemctl is-active {shlex.quote(svc)}", timeout=10).strip()
        if st == "active":
            continue
        now = now_ts()
        hist = autoheal_restart_history.get(svc, [])
        hist = [x for x in hist if now - x < 3600]
        if len(hist) >= max_per_hour:
            autoheal_restart_history[svc] = hist
            alerts.append(f"🧯 `{svc}` down, но лимит рестартов/час достигнут")
            continue
        out = host_run(f"sudo -n systemctl restart {shlex.quote(svc)}", timeout=120)
        hist.append(now)
        autoheal_restart_history[svc] = hist
        if out.startswith("❌") or out.startswith("⏰"):
            alerts.append(f"❌ autoheal `{svc}`: {out}")
        else:
            alerts.append(f"🩺 autoheal: `{svc}` перезапущен (был `{st}`)")
    return alerts

def autoheal_tick() -> list[str]:
    with _AUTOHEAL_LOCK:
        return _autoheal_tick_unlocked()


def _scheduler_tick_unlocked() -> list[str]:
    now = now_ts()
    events = []
    changed = False
    for task in schedules:
        if not task.get("enabled", True):
            continue
        next_run = int(task.get("next_run_ts") or 0)
        if next_run <= 0:
            task["next_run_ts"] = compute_next_run(task, now)
            changed = True
            continue
        if next_run > now:
            continue
        ok, msg = execute_scheduler_task(task)
        task["last_run_ts"] = now
        task["last_status"] = ("OK: " if ok else "ERR: ") + str(msg)[:400]
        if task.get("schedule_type") == "once":
            task["enabled"] = False
        task["next_run_ts"] = compute_next_run(task, now)
        changed = True
        events.append(f"⏰ {task.get('name')} ({task_kind_label(task)}): {'OK' if ok else 'ERR'}")
    if changed:
        save_json_file(SCHEDULES_FILE, schedules)
    return events

def scheduler_tick() -> list[str]:
    with _SCHEDULER_LOCK:
        return _scheduler_tick_unlocked()


async def systemd_logs_menu_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        "🧾 Выберите сервис для логов:",
        reply_markup=InlineKeyboardMarkup(make_journal_menu_keyboard()),
    )

async def ufw_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    msg = await update.message.reply_text("⏳ Проверяю UFW...")
    text = await asyncio.to_thread(get_ufw_status_text)
    await msg.edit_text(
        f"🧯 *UFW статус*\n\n```\n{text}\n```",
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("🔄 Обновить", callback_data="ufw")]]),
    )

async def updates_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    msg = await update.message.reply_text("⏳ Проверяю обновления...")
    text = await asyncio.to_thread(get_updates_check_text)
    await msg.edit_text(
        "🧰 *Обновления (проверка)*\n\n"
        f"```\n{text}\n```",
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([
            [
                InlineKeyboardButton("🔄 Обновить", callback_data="updates_check"),
                InlineKeyboardButton("⬆️ Обновить пакеты", callback_data="updates_upgrade_prompt"),
            ]
        ]),
    )

async def backup_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        get_backup_menu_text(),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(get_backup_menu_keyboard()),
    )

async def autoheal_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        get_autoheal_text(),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(get_autoheal_keyboard()),
    )

async def scheduler_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        scheduler_text(),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(scheduler_keyboard()),
    )

async def diagnostics_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        await asyncio.to_thread(diagnostics_text),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("🔄 Обновить", callback_data="diag_menu")]]),
    )

async def audit_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    rows = await asyncio.to_thread(read_audit_tail, 40)
    if not rows:
        txt = "🧾 *Аудит*\n\nЛог пуст."
    else:
        tail = []
        for r in rows[-20:]:
            tail.append(f"`{r.get('ts')}` uid={r.get('user_id')} {r.get('action')} [{r.get('status')}]")
        txt = "🧾 *Аудит (последние записи)*\n\n" + "\n".join(tail)
    await update.message.reply_text(
        txt,
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([
            [InlineKeyboardButton("📤 Экспорт", callback_data="audit_export"), InlineKeyboardButton("🔄 Обновить", callback_data="audit_menu")]
        ]),
    )

async def plugins_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        plugin_menu_text(),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(plugin_menu_keyboard()),
    )

# ═══════════════════════════════════════════════════════════════
# ФАЙЛОВЫЙ МЕНЕДЖЕР
# ═══════════════════════════════════════════════════════════════

FS_PAGE_LIMIT = 25
FS_PATH_BY_TOKEN = {}

FS_BLOCKED_PREFIXES = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
]


def fs_is_blocked_path(path: str) -> bool:
    for p in FS_BLOCKED_PREFIXES:
        if path == p or path.startswith(p + "/"):
            return True
    return False


def fs_token_for_path(path: str) -> str:
    # Делаем короткий token под callback_data.
    return hashlib.sha1(path.encode("utf-8", errors="replace")).hexdigest()[:12]


def fs_register_path(path: str) -> str:
    token = fs_token_for_path(path)
    FS_PATH_BY_TOKEN[token] = path
    return token


def fs_get_path(token: str) -> str | None:
    return FS_PATH_BY_TOKEN.get(token)


def fs_parent_dir(path: str) -> str:
    if path == "/":
        return "/"
    parent = path.rstrip("/").rsplit("/", 1)[0]
    return parent if parent else "/"


def fs_format_path(path: str) -> str:
    # В Telegram Markdown удобнее всегда показывать пути в inline-code.
    return f"`{path}`"


def host_run_json(command: str, timeout: int = 30) -> dict:
    raw = host_run(command, timeout=timeout)
    try:
        return json.loads(raw)
    except Exception:
        # SSH может добавлять предупреждения/лишний текст в stderr.
        # Пытаемся вырезать JSON-объект из сырого вывода.
        try:
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end != -1 and end > start:
                candidate = raw[start : end + 1]
                return json.loads(candidate)
        except Exception:
            pass
        return {"ok": False, "error": "Invalid JSON from host", "raw": raw[:2000]}


def host_ls_dir(path: str, limit: int = FS_PAGE_LIMIT) -> dict:
    # Список папки на хосте. Возвращает JSON.
    # Примечание: сортируем dirs first, потом files по имени (без учета регистра).
    qpath = shlex.quote(path)
    cmd = (
        "python3 - "
        f"{qpath} {int(limit)} <<'PY'\n"
        "import os,sys,json\n"
        "p=sys.argv[1]\n"
        "lim=int(sys.argv[2])\n"
        "items=[]\n"
        "try:\n"
        "    entries=list(os.scandir(p))\n"
        "except Exception as e:\n"
        "    print(json.dumps({'ok':False,'error':str(e)}, ensure_ascii=False))\n"
        "    sys.exit(0)\n"
        "for e in entries:\n"
        "    try:\n"
        "        is_dir=e.is_dir()  # follow symlinks: links to dirs must open as dirs\n"
        "    except Exception:\n"
        "        is_dir=False\n"
        "    try:\n"
        "        st=e.stat(follow_symlinks=False)\n"
        "        size=int(getattr(st,'st_size',0))\n"
        "    except Exception:\n"
        "        size=0\n"
        "    items.append({'name':e.name,'is_dir':bool(is_dir),'size':size})\n"
        "items.sort(key=lambda x:(not x['is_dir'], x['name'].lower()))\n"
        "print(json.dumps({'ok':True,'path':p,'total':len(items),'entries':items[:lim]}, ensure_ascii=False))\n"
        "PY"
    )
    return host_run_json(cmd, timeout=25)


def host_preview_file(path: str, max_bytes: int = 200000) -> dict:
    qpath = shlex.quote(path)
    qmax = int(max_bytes)
    cmd = (
        "python3 - "
        f"{qpath} {qmax} <<'PY'\n"
        "import os,sys,json\n"
        "p=sys.argv[1]\n"
        "mb=int(sys.argv[2])\n"
        "out={'ok':True}\n"
        "try:\n"
        "    st=os.stat(p, follow_symlinks=False)\n"
        "    out['size']=int(st.st_size)\n"
        "except Exception as e:\n"
        "    out['size']=0\n"
        "    out['stat_error']=str(e)\n"
        "try:\n"
        "    b=open(p,'rb').read(mb)\n"
        "except Exception as e:\n"
        "    out.update({'ok':False,'error':str(e)})\n"
        "    print(json.dumps(out, ensure_ascii=False))\n"
        "    sys.exit(0)\n"
        "is_bin=(b[:1024].find(b'\\x00')!=-1)\n"
        "txt=b.decode('utf-8','replace')\n"
        "out['is_binary']=bool(is_bin)\n"
        "out['preview']=txt\n"
        "print(json.dumps(out, ensure_ascii=False))\n"
        "PY"
    )
    return host_run_json(cmd, timeout=30)


def fs_build_dir_keyboard(path: str, entries: list, clipboard_path: str | None) -> list:
    keyboard = []
    row = []
    for it in entries:
        name = it.get("name", "?")
        is_dir = bool(it.get("is_dir"))
        full_path = path.rstrip("/") + "/" + name if path != "/" else "/" + name
        token = fs_register_path(full_path)
        if is_dir:
            btn = InlineKeyboardButton(f"📁 {name}", callback_data=f"fs_cd_{token}")
        else:
            btn = InlineKeyboardButton(f"📄 {name}", callback_data=f"fs_view_{token}")
        row.append(btn)
        if len(row) == 2:
            keyboard.append(row)
            row = []
    if row:
        keyboard.append(row)

    row1 = []
    row1.append(InlineKeyboardButton("⬆️ Вверх", callback_data="fs_up"))
    row1.append(InlineKeyboardButton("🔄 Обновить", callback_data="fs_ls"))
    keyboard.append(row1)

    row2 = []
    row2.append(InlineKeyboardButton("➕ Папка", callback_data="fs_mkdir_prompt"))
    row2.append(InlineKeyboardButton("➕ Файл", callback_data="fs_touch_prompt"))
    keyboard.append(row2)

    row3 = []
    row3.append(InlineKeyboardButton("📍 Перейти по пути", callback_data="fs_goto_prompt"))
    row3.append(InlineKeyboardButton("📂 Projects", callback_data="fs_quick_projects"))
    keyboard.append(row3)

    if clipboard_path:
        keyboard.append([InlineKeyboardButton("📋 Вставить сюда", callback_data="fs_paste")])
    keyboard.append([InlineKeyboardButton("🏠 Главное меню", callback_data="fs_menu")])
    return keyboard


async def files_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    context.user_data["fs_current_dir"] = "/"
    context.user_data["fs_return_dir"] = "/"
    context.user_data["fs_clipboard_path"] = None
    context.user_data["fs_clipboard_mode"] = "copy"
    context.user_data.pop("fs_goto_pending", None)
    context.user_data.pop("fs_goto_prev_dir", None)
    context.user_data.pop("fs_rename_pending", None)
    context.user_data.pop("fs_mkdir_pending", None)
    context.user_data.pop("fs_touch_pending", None)
    data = await asyncio.to_thread(host_ls_dir, "/", FS_PAGE_LIMIT)
    if not data.get("ok"):
        await update.message.reply_text(f"❌ Ошибка чтения `/`: {data.get('error') or data}")
        return
    entries = data.get("entries", [])
    clipboard = context.user_data.get("fs_clipboard_path")
    total = data.get("total", len(entries))
    text = f"📁 Каталог {fs_format_path('/')}\n\nНайдено: `{total}` элементов.\n\nВыбирай папки/файлы."
    await update.message.reply_text(
        text,
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(fs_build_dir_keyboard("/", entries, clipboard)),
    )

# ═══════════════════════════════════════════════════════════════
# КЛАВИАТУРЫ
# ═══════════════════════════════════════════════════════════════
async def suspend_handler(update, context):
    # Симметрично reboot: сначала подтверждение, затем пароль (risk_pending).
    await update.message.reply_text(
        "⚠️ *Перевести сервер в suspend?*\n\n"
        "Все сервисы и контейнеры будут приостановлены до пробуждения (Wake-on-LAN).",
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([[
            InlineKeyboardButton("✅ Да!", callback_data="suspend_yes"),
            InlineKeyboardButton("❌ Нет", callback_data="suspend_no"),
        ]]),
    )


def main_kb():
    return ReplyKeyboardMarkup(
        [[KeyboardButton(t) for t in row] for row in menu_ui.main_rows()],
        resize_keyboard=True)

def terminal_kb():
    return ReplyKeyboardMarkup([
        [KeyboardButton("df -h"), KeyboardButton("free -h")],
        [KeyboardButton("docker ps -a"), KeyboardButton("uptime")],
        [KeyboardButton("ip a"), KeyboardButton("who")],
        [KeyboardButton("🏠 Главное меню")]
    ], resize_keyboard=True)

# ═══════════════════════════════════════════════════════════════
# КОМАНДЫ И ОБРАБОТЧИКИ
# ═══════════════════════════════════════════════════════════════

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    # Spec 3.8.0 §3: ANY Telegram account may reach /start. Access is granted
    # only after a successful password check; /start itself never assigns
    # privileges. ADMIN_IDS is optional metadata and never gates this handler.
    global _owner_pw_warned
    uid = update.effective_user.id
    user = update.effective_user
    now = time.time()
    try:
        store = get_security_store()
    except Exception:
        await update.message.reply_text(
            "⚠️ Бот временно недоступен. Попробуйте позже.")
        return

    # Живая сессия => сразу в меню (сессии живут в security store).
    if store.user_is_authenticated(uid, now):
        context.user_data["shell_mode"] = False
        await update.message.reply_text(
            f"🚀 *Добро пожаловать, Admin!*\n\n"
            f"🖥 Сервер: `GMKtec K12`\n"
            f"🐧 Ubuntu Server 24.04 LTS\n"
            f"💾 RAM: 32GB | SSD: 1TB\n"
            f"🆔 Твой ID: `{uid}`\n\n"
            f"Используй кнопки меню 👇",
            parse_mode="Markdown",
            reply_markup=main_kb()
        )
        return

    # Пароль не настроен => безопасный отказ + уведомление владельца (§3).
    if not store.has_password():
        await update.message.reply_text(
            "⚠️ Бот не настроен: пароль доступа не задан.\n"
            "Административный доступ без пароля невозможен.")
        if not _owner_pw_warned and ADMIN_IDS:
            _owner_pw_warned = True
            for rid in ADMIN_IDS:
                try:
                    await context.bot.send_message(
                        chat_id=rid,
                        text="⚠️ mybot: пароль доступа не задан. "
                             "Задайте BOT_ACCESS_PASSWORD и перезапустите "
                             "бот для однократной миграции пароля.")
                except Exception:
                    pass
        return

    # Защита от перебора (§6): per-user и глобальный rate limit.
    blocked, retry_after = store.check_block(uid, now)
    if blocked:
        store.log_attempt(uid, False, "blocked", now=now)
        mins = max(1, int(retry_after // 60) + 1)
        await update.message.reply_text(
            f"⏳ Вход временно заблокирован. Попробуйте через ~{mins} мин.")
        return
    if not store.global_rate_ok(now):
        await update.message.reply_text(
            "⏳ Слишком много попыток входа. Попробуйте позже.")
        return

    # Новый login challenge с TTL (§6 item 7).
    cfg = store.get_settings()
    _AUTH_CHALLENGES[uid] = time.monotonic() + cfg["password_prompt_timeout"]
    for old_uid in [u for u, d in _AUTH_CHALLENGES.items()
                    if time.monotonic() > d]:
        _AUTH_CHALLENGES.pop(old_uid, None)
    context.user_data["awaiting_password"] = True
    await update.message.reply_text(
        "🔐 Введите пароль доступа к боту.\n"
        "Для отмены: /start"
    )

# --- Server Overview (mysw_bot 3.6.0, Etap D) --------------------------------

def _ov_buttons(rows):
    """Convert [(label, callback_data)] rows into InlineKeyboardButton rows."""
    return [[InlineKeyboardButton(t, callback_data=d) for t, d in row] for row in rows]


async def build_overview_data() -> dict:
    """Gather overview data in one parallel pass; every source is optional.

    Returns a plain dict consumed by overview_ui.render_overview(). Sources that
    fail or are unavailable yield None so the screen shows UNKNOWN, never green.
    """
    async def _safe(coro_fn):
        try:
            return await coro_fn()
        except Exception:
            return None

    async def _metrics():
        return await asyncio.to_thread(host_collect_system_metrics, interval_seconds=1.0)

    async def _docker():
        def _count():
            if docker_client is None:
                return None
            cs = docker_client.containers.list(all=True)
            return {"running": sum(1 for c in cs if c.status == "running"), "total": len(cs)}
        return await asyncio.to_thread(_count)

    async def _tgv():
        return await asyncio.to_thread(tgv_query_health)

    async def _heartbeat():
        try:
            with open(HEARTBEAT_FILE, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    metrics, docker, tgv, hb = await asyncio.gather(
        _safe(_metrics), _safe(_docker), _safe(_tgv), _safe(_heartbeat))

    backup_age = None
    try:
        _last = int(backup_config.get("last_run_ts") or 0)
        if _last > 0:
            backup_age = int(time.time()) - _last
    except Exception:
        pass

    try:
        incidents = get_alert_engine().active_incidents()
    except Exception:
        incidents = []

    polling_ok = None
    polling_error = None
    if _poll_state.get("unavailable_since") is None:
        polling_ok = True
    else:
        polling_ok = False
        us = _poll_state.get("unavailable_since")
        polling_error = ("с " + time.strftime("%H:%M", time.localtime(us))) if us else ""
        err = str(_poll_state.get("last_error") or "").strip()
        polling_error = (polling_error + " " + err).strip()

    return {
        "metrics": metrics if metrics and metrics.get("ok") else None,
        "docker": docker,
        "tgv": tgv,
        "backup_age_sec": backup_age,
        "polling_ok": polling_ok,
        "polling_error": polling_error,
        "incidents": incidents,
        "incident_labels": dict(ALERT_RULE_LABELS),
    }


async def overview_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    msg = await update.message.reply_text("⏳ Собираю данные сервера...")
    try:
        data = await build_overview_data()
        text, _overall = overview_ui.render_overview(data)
        await msg.edit_text(
            fit_message(text), parse_mode="Markdown",
            reply_markup=InlineKeyboardMarkup(_ov_buttons(overview_ui.overview_kb_rows())))
    except Exception as e:
        try:
            await msg.edit_text(f"❌ Ошибка сбора данных: {e}")
        except Exception:
            pass



def _apps_status_sync() -> dict:
    """Live states for registry apps: one batched systemctl call + one docker list."""
    statuses = {}
    units = apps_registry.systemd_units()
    if units:
        try:
            out = host_run("systemctl is-active " + " ".join(units) + " 2>/dev/null || true", timeout=15)
            valid = {"active", "inactive", "failed", "activating", "deactivating", "unknown"}
            lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip() in valid]
            for unit, state in zip(units, lines):
                app = next((a for a in apps_registry.APPS if a["target"] == unit), None)
                if app:
                    statuses[app["id"]] = state
        except Exception:
            pass
    exact, prefixes = apps_registry.docker_targets()
    if (exact or prefixes) and docker_client is not None:
        try:
            names = {c.name: c.status for c in docker_client.containers.list(all=True)}
            for app in apps_registry.APPS:
                if app["kind"] == "docker":
                    statuses[app["id"]] = names.get(app["target"])
                elif app["kind"] == "docker_prefix":
                    matched = [s for n, s in names.items() if n.startswith(app["target"])]
                    if matched:
                        if all(s == "running" for s in matched):
                            statuses[app["id"]] = "running"
                        elif any(s == "running" for s in matched):
                            statuses[app["id"]] = "mixed"
                        else:
                            statuses[app["id"]] = "exited"
        except Exception:
            pass
    return statuses


async def apps_live_status() -> dict:
    try:
        return await asyncio.to_thread(_apps_status_sync)
    except Exception:
        return {}


def _alerts_view():
    engine = get_alert_engine()
    levels = {rid: int((st or {}).get("level", 0) or 0)
              for rid, st in (engine.state.get("rules") or {}).items()}
    return engine.rules, bool(engine.config.get("maintenance", False)), levels


def _alerts_screen():
    rules, maint, levels = _alerts_view()
    text = alerts_ui.render_alerts(rules, ALERT_RULE_LABELS, maint, levels)
    return text, alerts_ui.alerts_kb_rows(rules, ALERT_RULE_LABELS, maint)


def _save_alert_config(cfg: dict) -> None:
    save_json_file(ALERT_CONFIG_FILE, cfg)
    reload_alert_config()


async def alerts_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("\u26d4 \u0414\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d.")
        return
    text, rows = _alerts_screen()
    await update.message.reply_text(text, parse_mode="Markdown",
                                    reply_markup=InlineKeyboardMarkup(_ov_buttons(rows)))


async def status_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    msg = await update.message.reply_text("⏳ Собираю данные...")
    try:
        stats = await asyncio.to_thread(get_system_stats)
        await msg.edit_text(stats, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup([[
            InlineKeyboardButton("🔄 Обновить", callback_data="status"),
            InlineKeyboardButton("📋 Процессы", callback_data="processes")
        ]]))
    except Exception as e:
        await msg.edit_text(f"❌ Ошибка: {e}")

async def sysinfo_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    info = await asyncio.to_thread(host_collect_sysinfo)
    if not info.get("ok"):
        await update.message.reply_text(f"❌ Ошибка sysinfo: `{info.get('error') or info}`")
        return

    kernel = info.get("kernel") or "н/д"
    hostname = info.get("hostname") or "н/д"
    boot = info.get("boot") or "н/д"
    load1 = float(info.get("load1") or 0.0)
    load5 = float(info.get("load5") or 0.0)
    load15 = float(info.get("load15") or 0.0)
    cpu_phys = info.get("cpu_phys") or 0
    cpu_log = info.get("cpu_log") or 0
    ram_gb = info.get("ram_gb") or 0
    storage = await asyncio.to_thread(host_collect_system_metrics, interval_seconds=0.2)
    all_total = int(storage.get("all_disks_total_gb", 0)) if storage.get("ok") else 0
    all_used = int(storage.get("all_disks_used_gb", 0)) if storage.get("ok") else 0
    all_avail = int(storage.get("all_disks_avail_gb", 0)) if storage.get("ok") else 0
    all_pct = float(storage.get("all_disks_percent", 0.0)) if storage.get("ok") else 0.0
    wr_total = int(storage.get("writable_total_gb", 0)) if storage.get("ok") else 0
    wr_used = int(storage.get("writable_used_gb", 0)) if storage.get("ok") else 0
    wr_avail = int(storage.get("writable_avail_gb", 0)) if storage.get("ok") else 0
    wr_pct = float(storage.get("writable_percent", 0.0)) if storage.get("ok") else 0.0
    disk_devices = storage.get("disk_devices") if storage.get("ok") else []
    disks_line = ", ".join([f"{d.get('name')}:{d.get('size_gb')}ГБ" for d in (disk_devices or [])[:8]]) or "н/д"
    text = (
        f"ℹ️ *Информация о системе*\n\n"
        f"🏠 Хост: `{hostname}`\n"
        f"🐧 Ядро: `{kernel}`\n"
        f"📅 Загружен: `{boot}` (время последней загрузки ОС)\n"
        f"📊 Нагрузка (1/5/15 мин): `{load1:.2f} {load5:.2f} {load15:.2f}` (норма < {cpu_log or cpu_phys})\n"
        f"⚡️ CPU: `{cpu_phys} физ. / {cpu_log} лог.`\n"
        f"🧠 RAM: `{ram_gb} GB`\n\n"
        f"💽 Все диски (общее): `{all_used} / {all_total} ГБ` (свободно `{all_avail}`)\n"
        f"{progress_bar(all_pct)}\n"
        f"🗂 Смонтированные FS: `{wr_used} / {wr_total} ГБ` (свободно `{wr_avail}`)\n"
        f"{progress_bar(wr_pct)}\n"
        f"🧷 Диски: `{disks_line}`\n"
        f"🕐 Время: `{datetime.now().strftime('%d.%m.%Y %H:%M:%S')}`"
    )
    await update.message.reply_text(text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup([[
        InlineKeyboardButton("🔄 Обновить", callback_data="sysinfo")
    ]]))

async def docker_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    text, keyboard = await asyncio.to_thread(get_containers_text)
    if isinstance(keyboard, list) and keyboard:
        await update.message.reply_text(text, parse_mode="Markdown",
                                         reply_markup=InlineKeyboardMarkup(keyboard))
    else:
        await update.message.reply_text(text, parse_mode="Markdown")

async def processes_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    text = await asyncio.to_thread(get_processes)
    await update.message.reply_text(text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup([[
        InlineKeyboardButton("🔄 Обновить", callback_data="processes")
    ]]))

async def network_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    text = await asyncio.to_thread(get_network_info)
    await update.message.reply_text(text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup([[
        InlineKeyboardButton("🔄 Обновить", callback_data="network")
    ]]))

# ═══════════════════════════════════════════════════════════════
# NETWORK CENTER (3.7.0) — read-only диагностика сети
# ═══════════════════════════════════════════════════════════════

def _netc_snapshot():
    """One-shot host snapshot -> parsed interfaces/routes/rules, or None."""
    snap = host_run_json(network_collector.SNAPSHOT_SCRIPT, timeout=30)
    if not isinstance(snap, dict) or snap.get("addr") is None:
        return None
    routes = network_collector.parse_routes(
        (snap.get("route4") or []) + (snap.get("route6") or []))
    return {
        "interfaces": network_collector.parse_interfaces(
            snap.get("addr"), snap.get("link")),
        "routes": routes,
        "rules": network_collector.parse_rules(snap.get("rules")),
        "counters": network_collector.counters_from_snapshot(snap),
    }


# Previous counter sample for reset-safe traffic rates (Etap E). Module
# state only; never fabricated - first view shows "no previous sample".
_netc_rate_prev = {"ts": None, "counters": None}


def _netc_tailscale_safe():
    """`tailscale status --json` -> whitelist of display-safe fields only.

    Private keys/UUIDs are never read out of the raw payload (§8, §20).
    """
    raw = host_run_json("tailscale status --peers=true --json", timeout=20)
    if not isinstance(raw, dict) or not isinstance(raw.get("Self"), dict):
        return None
    s = raw.get("Self") or {}
    out = {"self": {
        "hostname": s.get("HostName"), "os": s.get("OS"),
        "backend": s.get("BackendState"),
        "ips": [str(x) for x in (s.get("TailscaleIPs") or [])][:2],
    }}
    peers = []
    for p in (raw.get("Peer") or {}).values():
        if not isinstance(p, dict):
            continue
        peers.append({
            "name": p.get("HostName"), "os": p.get("OS"),
            "online": bool(p.get("Online")), "relay": p.get("Relay"),
            "exit_node": bool(p.get("ExitNode")),
        })
    out["peers"] = peers[:20]
    return out


# Gateway reliability series (3.8.1 section 4). Parallel-run protection:
# a button press during a scheduled tick must not start a second series
# (two concurrent tailscale ping loops would distort timings and double
# host load). A busy call returns an honest UNKNOWN busy summary instead
# of queueing.
_netc_gw_series_lock = asyncio.Lock()


def _netc_host_cmd(command: str, timeout_sec: int) -> str:
    """Host adapter injected into the series runner (tests fake this)."""
    return host_run(command, timeout=timeout_sec) or ""


async def _netc_gateway_series(gw_cfg):
    """Run the gateway reliability series (blocking SSH inside a thread).

    Returns the series summary dict from network_diagnostics. The runner
    re-validates the peer, clamps all parameters and enforces the series
    wall-clock cap; UNKNOWN (ok=None) is never reported as 0 ms / 0% loss.
    """
    gw_cfg = gw_cfg or {}
    peer = str(gw_cfg.get("peer") or "mysw-gw")[:64]
    if _netc_gw_series_lock.locked():
        return {"peer": peer, "ok": None, "error": "probe already running",
                "status": "unknown", "attempts": 0, "attempts_done": 0,
                "replies": 0, "failures": 0, "unknown": 0,
                "latency_ms": None, "loss_pct": None, "path": "unknown",
                "complete": False}
    async with _netc_gw_series_lock:
        return await asyncio.to_thread(
            network_diagnostics.run_gateway_ping_series,
            peer, gw_cfg, _netc_host_cmd)


_netc_prune_counter = {"n": 0}


async def _netc_save_gateway_summary(gw_summary, cfg):
    """Persist one gateway series to SQLite history (3.8.1 §5).

    Best-effort: a storage failure is printed and swallowed so neither the
    UI dispatch nor the alerts tick can crash. Only real measurements are
    stored (busy-summaries carry no attempts_detail). Retention prunes once
    per ~12 saves (≈1 h at the 300 s tick).
    """
    if not isinstance(gw_summary, dict) or not gw_summary.get("attempts_detail"):
        return
    try:
        store = get_net_store()
        await asyncio.to_thread(store.record_gateway_series, gw_summary)
        _netc_prune_counter["n"] += 1
        if _netc_prune_counter["n"] >= 12:
            _netc_prune_counter["n"] = 0
            days = (cfg or {}).get("history", {}).get("retention_days", 30)
            await asyncio.to_thread(store.prune, None, days)
    except Exception as e:
        print(f"[netc_history] store error: {e}", flush=True)


def _netc_dns_info():
    """resolv.conf + resolvectl parsed; returns (rc, link_dns, servers[:3])."""
    conf = host_run("cat /etc/resolv.conf", timeout=10) or ""
    rc = network_collector.parse_resolv_conf(conf)
    rl = host_run("resolvectl status 2>/dev/null | head -80", timeout=15) or ""
    links = network_collector.parse_resolvectl_dns(rl)
    servers = []
    for entry in links:
        for s in entry.get("dns_servers") or []:
            if s not in servers:
                servers.append(s)
    return rc, links, servers[:3]


def _netc_docker_networks():
    raw = host_run(
        "docker network ls --format '{{.Name}} {{.Driver}}' 2>/dev/null | head -25",
        timeout=20) or ""
    nets = []
    for line in raw.strip().splitlines():
        parts = line.split()
        if parts:
            nets.append({"name": parts[0],
                         "driver": parts[1] if len(parts) > 1 else "?"})
    return nets or None


def _netc_kb(show30: bool = False):
    """Network Center inline keyboard from (text, data) tuples.

    show30 adds the "30 дней" history button — bot.py only sets it when the
    store actually has data older than the 1h window (no dead buttons).
    """
    return [[InlineKeyboardButton(label, callback_data=data)
             for label, data in row]
            for row in network_ui.netc_kb_rows(show_30d=show30)]


async def netcenter_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    snap = await asyncio.to_thread(_netc_snapshot)
    if snap:
        text = network_ui.render_menu(snap["interfaces"], snap["routes"])
    else:
        text = network_ui.render_menu(None, None)
    await update.message.reply_text(
        text, parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(_netc_kb()))


def _sec_kb(rows):
    return InlineKeyboardMarkup([[InlineKeyboardButton(t, callback_data=c)
                                  for t, c in row] for row in rows])


def _sec_text(text, markup):
    """Render a security_ui screen as a telegram reply kwargs dict."""
    return {"text": fit_message(text), "parse_mode": "Markdown", "reply_markup": markup}


async def security_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Opens the Security Center root screen (spec 3.8.0 §4)."""
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    text, rows = security_ui.root(get_security_store(), update.effective_user.id)
    await update.message.reply_text(**_sec_text(text, _sec_kb(rows)))


# ---- Access Center handlers (этап 5.3) --------------------------------------

ACC_PLACEHOLDER_AFTER = 2.0  # секунды; плейсхолдер только при медленном статусе


async def acc_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Открывает главный экран центра доступа (статус с реального VPS).

    Статус считается ПЕРВЫМ (SSH до VPS занимает ~1 с), затем уходит ОДИН
    round-trip к Telegram — раньше схема «плейсхолдер -> статус -> правка»
    делала два дорогих вызова и на медленном транспорте удваивала задержку.
    Плейсхолдер «⏳ Проверяю...» отправляется только если расчёт статуса
    затянулся дольше ACC_PLACEHOLDER_AFTER секунд (медленный/недоступный VPS).
    """
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    ops = _acc_ops()
    if ops is None:
        text, rows = access_center.not_configured_screen()
        await update.message.reply_text(**_sec_text(text, _sec_kb(rows)))
        return
    task = asyncio.ensure_future(asyncio.to_thread(ops.status))
    _done, _pending = await asyncio.wait({task}, timeout=ACC_PLACEHOLDER_AFTER)
    msg = None
    if not _done:
        try:
            msg = await update.message.reply_text("⏳ Проверяю центр доступа...")
        except Exception:
            msg = None
    try:
        res = await task
    except Exception:
        res = {"ok": False, "error": "transport:exception"}
    if res.get("ok"):
        text, rows = access_center.status_screen(res)
    else:
        text, rows = access_center.error_screen(res.get("error"))
    try:
        if msg is not None:
            await msg.edit_text(**_sec_text(text, _sec_kb(rows)))
        else:
            await update.message.reply_text(**_sec_text(text, _sec_kb(rows)))
    except Exception:
        await update.message.reply_text(**_sec_text(text, _sec_kb(rows)))


async def _acc_edit(q, text, rows):
    """Правка сообщения по образцу вложенного edit() из callback() (этап 5.3).

    Те же три попытки, тот же фолбэк «parse entities» -> plain text, тот же
    delete+reply при фатальной ошибке. rows — список рядов (label, callback).
    """
    text = fit_message(text)
    kb = [[InlineKeyboardButton(t, callback_data=c) for t, c in row]
          for row in rows] if rows else None
    markup = InlineKeyboardMarkup(kb) if kb else None
    for attempt in range(3):
        try:
            await q.edit_message_text(text, parse_mode="Markdown",
                                      reply_markup=markup)
            return
        except Exception as exc:
            reason = str(exc)
            if "Message is not modified" in reason:
                return
            if "parse entities" in reason.lower():
                try:
                    await q.edit_message_text(text, reply_markup=markup)
                    return
                except Exception as plain_exc:
                    exc = plain_exc
            if not is_transient_telegram_error(exc):
                break
        await asyncio.sleep(0.5 * (attempt + 1))
    try:
        await q.message.delete()
    except Exception:
        pass
    await q.message.reply_text(text, reply_markup=markup)


def _acc_device_of(text):
    """device_id из вывода swcert show (для кнопки отзыва устройства)."""
    m = re.search(r"(?m)^device_id:\s*(\S+)", text or "")
    return m.group(1) if m else ""


async def _acc_callback(q, d, context):
    """Обработчик acc:* (этап 5.3). user_is_admin уже проверен во внешнем
    callback(), но мутирующие операции дополнительно аудируются, а отзыв
    защищён одноразовым токеном AccGuard (TTL 120 с, cooldown 60 с на цель).
    Все SSH-вызовы — через asyncio.to_thread; в логах только тип исключения.
    """
    uid = q.from_user.id
    op = d[len("acc:"):]
    ops = _acc_ops()

    async def deny_alert(reason):
        await _safe_answer(q, access_center.deny_answer(reason), show_alert=True)

    try:
        if op in ("root", "refresh"):
            if ops is None:
                text, rows = access_center.not_configured_screen()
            else:
                res = await asyncio.to_thread(ops.status)
                if res.get("ok"):
                    text, rows = access_center.status_screen(res)
                else:
                    text, rows = access_center.error_screen(res.get("error"))
            await _acc_edit(q, text, rows)
            return
        if ops is None:
            text, rows = access_center.not_configured_screen()
            await _acc_edit(q, text, rows)
            return

        if op == "list":
            res = await asyncio.to_thread(ops.list_certs)
            if res.get("ok"):
                serials = access_center.parse_list_rows(res.get("text") or "")
                text, rows = access_center.list_screen(res.get("text") or "",
                                                       serials=serials)
            else:
                text, rows = access_center.error_screen(res.get("error"),
                                                        back="list")
            await _acc_edit(q, text, rows)
            return

        if op.startswith("show:"):
            try:
                serial = access_center.check_serial(op[5:])
            except access_center.BadArgument:
                await _safe_answer(q, "Некорректный серийный номер.", show_alert=True)
                return
            res = await asyncio.to_thread(ops.show, serial)
            if not res.get("ok"):
                text, rows = access_center.error_screen(res.get("error"),
                                                        back="list")
                await _acc_edit(q, text, rows)
                return
            device = _acc_device_of(res.get("text"))
            dtok = None
            if device:
                try:
                    dtok = _ACC_PENDING.issue(
                        access_center.check_device(device))
                except access_center.BadArgument:
                    dtok = None
            text, rows = access_center.show_screen(serial, res.get("text") or "",
                                                   dtok=dtok, device=device)
            await _acc_edit(q, text, rows)
            return

        if op.startswith("verify:"):
            try:
                serial = access_center.check_serial(op[7:])
            except access_center.BadArgument:
                await _safe_answer(q, "Некорректный серийный номер.", show_alert=True)
                return
            res = await asyncio.to_thread(ops.verify, serial)
            if res.get("ok"):
                verdict = access_center.parse_verify(res.get("text") or "")
                text, rows = access_center.verify_screen(
                    serial, res.get("text") or "", verdict=verdict)
            else:
                text, rows = access_center.error_screen(res.get("error"),
                                                        back="list")
            await _acc_edit(q, text, rows)
            return

        if op.startswith("revreq:"):
            try:
                serial = access_center.check_serial(op[7:])
            except access_center.BadArgument:
                await _safe_answer(q, "Некорректный серийный номер.", show_alert=True)
                return
            device = ""
            res = await asyncio.to_thread(ops.show, serial)
            if res.get("ok"):
                device = _acc_device_of(res.get("text"))
            try:
                token = _ACC_GUARD.request(uid, "serial:%s" % serial,
                                           "cert.revoke")
            except access_center.ActionDenied as e:
                append_audit(uid, "acc_revoke", "deny",
                             "serial=%s reason=%s" % (serial, e.reason))
                await deny_alert(e.reason)
                return
            text, rows = access_center.confirm_screen(serial, device, token)
            await _acc_edit(q, text, rows)
            return

        if op.startswith("revconf:"):
            token = op[8:]
            try:
                spec = _ACC_GUARD.confirm(uid, token)
            except access_center.ActionDenied as e:
                append_audit(uid, "acc_revoke_confirm", "deny",
                             "reason=%s" % e.reason)
                await deny_alert(e.reason)
                return
            target = str(spec.get("target") or "")
            if (spec.get("action") != "cert.revoke"
                    or not target.startswith("serial:")):
                append_audit(uid, "acc_revoke_confirm", "deny", "bad_spec")
                await _safe_answer(q, "Операция не подходит.", show_alert=True)
                return
            serial = target[len("serial:"):]
            append_audit(uid, "acc_revoke", "executed", "serial=%s" % serial)
            res = await asyncio.to_thread(ops.revoke, serial)
            _ACC_GUARD.release(target, executed=bool(res.get("ok")))
            text, rows = access_center.result_screen("serial", serial, res)
            await _acc_edit(q, text, rows)
            return

        if op.startswith("devreq:"):
            device = _ACC_PENDING.resolve(op[7:])
            if not device:
                await _safe_answer(q, "Цель устарела — откройте экран сертификата заново.",
                                   show_alert=True)
                return
            try:
                token = _ACC_GUARD.request(uid, "dev:%s" % device,
                                           "cert.revoke_device")
            except access_center.ActionDenied as e:
                append_audit(uid, "acc_revoke_device", "deny",
                             "device=%s reason=%s" % (device, e.reason))
                await deny_alert(e.reason)
                return
            text, rows = access_center.confirm_device_screen(device, token)
            await _acc_edit(q, text, rows)
            return

        if op.startswith("devconf:"):
            token = op[8:]
            try:
                spec = _ACC_GUARD.confirm(uid, token)
            except access_center.ActionDenied as e:
                append_audit(uid, "acc_revoke_device_confirm", "deny",
                             "reason=%s" % e.reason)
                await deny_alert(e.reason)
                return
            target = str(spec.get("target") or "")
            if (spec.get("action") != "cert.revoke_device"
                    or not target.startswith("dev:")):
                append_audit(uid, "acc_revoke_device_confirm", "deny",
                             "bad_spec")
                await _safe_answer(q, "Операция не подходит.", show_alert=True)
                return
            device = target[len("dev:"):]
            append_audit(uid, "acc_revoke_device", "executed",
                         "device=%s" % device)
            res = await asyncio.to_thread(ops.revoke_device, device)
            _ACC_GUARD.release(target, executed=bool(res.get("ok")))
            text, rows = access_center.result_screen("device", device, res)
            await _acc_edit(q, text, rows)
            return

        await _safe_answer(q, "Неизвестная операция.", show_alert=True)
    except Exception as e:
        print(f"[acc] callback error: {type(e).__name__}", flush=True)
        await _safe_answer(q, "Временная ошибка — повторите.", show_alert=True)


async def services_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    msg = await update.message.reply_text("⏳ Проверяю сервисы...")
    text, keyboard = await asyncio.to_thread(get_services)
    await msg.edit_text(text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup(keyboard))

async def terminal_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    context.user_data['shell_mode'] = True
    await update.message.reply_text(
        "💻 *Режим терминала*\n\nПросто пиши команды.\nДля выхода: *🏠 Главное меню*",
        parse_mode="Markdown",
        reply_markup=terminal_kb()
    )

async def logout_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    try:
        get_security_store().revoke_all_sessions(uid, actor_id=uid)
    except Exception:
        pass
    _AUTH_CHALLENGES.pop(uid, None)
    context.user_data.clear()
    append_audit(uid, "logout", "ok")
    await update.message.reply_text("🔒 Вы вышли из аккаунта. Для входа снова нажмите /start.")

async def deploy_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return

    await update.message.reply_text(
        "🚀 *Обновление mybot из GitHub*\n\n"
        "Будет проверена ветка `main`. Если появился новый коммит, "
        "система соберёт образ, проверит его и переключит контейнер.\n\n"
        "При ошибке будет выполнен автоматический откат. "
        "Во время переключения бот может быть недоступен несколько секунд.",
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup([
            [InlineKeyboardButton("⬆️ Проверить и обновить", callback_data="deploy_prompt")],
            [InlineKeyboardButton("📊 Статус обновления", callback_data="deploy_status")],
        ]),
    )


async def help_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    await update.message.reply_text(
        "📖 *Помощь*\n\n"
        "📊 Статус — CPU, RAM, диск, сеть\n"
        "🖥 Система — информация об ОС\n"
        "📦 Docker — управление контейнерами\n"
        "📋 Процессы — топ процессов\n"
        "💻 Терминал — выполнение команд\n"
        "🌐 Сеть — сетевая статистика\n"
        "⚙️ Сервисы — статус systemd\n\n"
        "🧾 Логи сервисов — journalctl (tail)\n"
        "🧯 UFW — статус firewall\n"
        "🧰 Обновления — проверка apt и обновление пакетов\n"
        "🗄 Бэкапы — архивы по путям + retention\n"
        "🩺 Автопочинка — контроль/перезапуск сервисов\n"
        "⏰ Планировщик — автозадачи (cmd/service/backup/apt)\n\n"
        "🩻 Диагностика — самопроверка бота и прав\n"
        "🧾 Аудит — журнал действий + экспорт\n"
        "🧩 Плагины — расширяемые команды\n\n"
        "⚠️ Опасные действия подтверждаются паролем\n\n"
        "📁 Файлы — файловый менеджер (просмотр, копирование, перенос, удаление, переход по пути)\n"
        "🎬 TG-VIDEO — статус, источники, категории, журнал, бэкап, управление службой\n"
        "🔐 Выйти из аккаунта — завершить сессию, вход снова по паролю\n\n"
        "В терминале просто пиши команды!",
        parse_mode="Markdown",
        reply_markup=main_kb()
    )

async def _finish_login(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str):
    """Complete a pending password login challenge via the security store.

    §6: challenge TTL, per-user progressive blocks (persistent), global rate
    limit, attempt history without the password. §4: the password never
    appears in logs, audit rows or replies.
    """
    uid = update.effective_user.id
    user = update.effective_user
    username = getattr(user, "username", None)
    display = getattr(user, "full_name", None) or username
    now = time.time()
    try:
        store = get_security_store()
    except Exception:
        context.user_data["awaiting_password"] = False
        await update.message.reply_text(
            "⚠️ Бот временно недоступен. Попробуйте позже.")
        return

    # Безопасное завершение просроченного диалога (§6 item 7).
    deadline = _AUTH_CHALLENGES.get(uid)
    _AUTH_CHALLENGES.pop(uid, None)
    if deadline is None or time.monotonic() > deadline:
        try:
            await update.message.delete()
        except Exception:
            pass
        context.user_data["awaiting_password"] = False
        store.log_attempt(uid, False, "challenge_expired", username=username,
                          display_name=display, now=now)
        await update.message.reply_text(
            "⌛ Сессия входа истекла. Начните заново: /start")
        return

    # Удаление сообщения с паролем до любых проверок (§4).
    blocked, retry_after = store.check_block(uid, now)
    if blocked:
        try:
            await update.message.delete()
        except Exception:
            pass
        store.log_attempt(uid, False, "blocked", username=username,
                          display_name=display, now=now)
        mins = max(1, int(retry_after // 60) + 1)
        await update.message.reply_text(
            f"⏳ Вход заблокирован. Повторите через ~{mins} мин.")
        return
    if not store.global_rate_ok(now):
        try:
            await update.message.delete()
        except Exception:
            pass
        await update.message.reply_text(
            "⏳ Слишком много попыток входа. Попробуйте позже.")
        return
    try:
        await update.message.delete()
    except Exception:
        await update.message.reply_text(
            "⚠️ Не удалось удалить сообщение с паролем. Удалите его вручную.")

    if store.verify_password(text):
        store.clear_failures(uid)
        store.log_attempt(uid, True, "ok", username=username,
                          display_name=display, now=now)
        store.create_session(uid, now)
        context.user_data["awaiting_password"] = False
        context.user_data["shell_mode"] = False
        append_audit(uid, "login", "ok")
        await update.message.reply_text("✅ Вход выполнен.", reply_markup=main_kb())
    else:
        res = store.register_failure(uid, now)
        store.log_attempt(uid, False, "bad_password", username=username,
                          display_name=display, attempt_no=res["streak"], now=now)
        append_audit(uid, "login", "fail",
                     "blocked" if res["blocked"] else "bad password")
        if res["blocked"]:
            context.user_data["awaiting_password"] = False
            mins = max(1, int(res["block_seconds"] // 60))
            await update.message.reply_text(
                "⏳ Слишком много неверных попыток. "
                f"Вход заблокирован на {mins} мин.")
        else:
            await update.message.reply_text("❌ Неверный пароль. Попробуйте ещё раз.")


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    # Spec 3.8.0 §6: drop duplicate updates; per-user sliding-window limit
    # protects text input as well as callbacks.
    if _seen_update(getattr(update, "update_id", None)):
        return
    if not _rate_ok(uid):
        return
    text = (update.message.text or "").strip()

    # Шаг аутентификации паролем (spec 3.8.0 §3/§4/§6): проверяется через
    # security store; пароль никогда не сравнивается с env-значением напрямую.
    if context.user_data.get("awaiting_password"):
        await _finish_login(update, context, text)
        return

    if not user_is_admin(uid):
        # Разрешаем только /start-подобный вход и кнопку logout.
        if text == "🔐 Выйти из аккаунта":
            await update.message.reply_text("Вы не авторизованы.")
            return
        await update.message.reply_text("⛔ Доступ запрещен. Нажмите /start для входа.")
        return

    # Смена пароля через Security Center (spec 3.8.0 §4):
    # два шага — текущий пароль, затем новый. Пароль никогда не логируется,
    # не попадает в audit и удаляется из сообщения сразу после получения.
    if context.user_data.get("chpw_state"):
        step = context.user_data.get("chpw_state")
        if text in menu_ui.ALL_BUTTONS or text == "🏠 Главное меню":
            # Любой клик по меню во время смены пароля отменяет диалог.
            context.user_data.pop("chpw_state", None)
            await update.message.reply_text("Смена пароля отменена.", reply_markup=main_kb())
            return
        try:
            await update.message.delete()
        except Exception:
            pass
        if text.lower() in ("отмена", "/cancel"):
            context.user_data.pop("chpw_state", None)
            await update.message.reply_text("Отменено. Возврат в главное меню.", reply_markup=main_kb())
            return
        try:
            store = get_security_store()
        except Exception:
            context.user_data.pop("chpw_state", None)
            await update.message.reply_text("❌ Хранилище недоступно. Попробуйте позже.", reply_markup=main_kb())
            return
        if step == "old":
            if not store.verify_password(text):
                await update.message.reply_text(
                    "❌ Неверный текущий пароль. Отмените и попробуйте снова "
                    "через 🔐 Безопасность → Сменить пароль.")
                context.user_data.pop("chpw_state", None)
                append_audit(uid, "password_change", "fail", "wrong current password")
                return
            context.user_data["chpw_state"] = "new"
            await update.message.reply_text(
                "✅ Текущий пароль подтверждён.\n"
                f"Введите новый пароль (минимум {security_store.PASSWORD_MIN_LEN} символов, "
                "без пробелов по краям).\nОтмена: /cancel")
            return
        if step == "new":
            ok, reason = security_store.validate_password(text)
            if not ok:
                await update.message.reply_text(f"❌ Новый пароль не принят: {reason}.")
                append_audit(uid, "password_change", "fail", "policy")
                return
            if store.verify_password(text):
                await update.message.reply_text("❌ Новый пароль совпадает с текущим.")
                return
            ok, why = store.set_password(text, actor_id=uid)
            if not ok:
                await update.message.reply_text(f"❌ Не удалось сменить пароль: {why}.")
                append_audit(uid, "password_change", "fail", "store")
                return
            # 3.8.0 security fix: set_password атомарно отзывает ВСЕ сессии
            # (все Telegram-аккаунты, включая инициатора). Текущая сессия
            # тоже недействительна — требуется повторный вход через /start.
            # Локальное состояние диалогов сбрасываем, чтобы не оставлять
            # полу-активного состояния у инициатора.
            context.user_data.clear()
            _AUTH_CHALLENGES.pop(uid, None)
            append_audit(uid, "password_change", "ok")
            await update.message.reply_text(
                "✅ Пароль изменён. Все сессии отозваны — повторный вход "
                "необходим на всех устройствах, включая это (/start).")
            return

    # Отменяем незавершённые операции файлового менеджера, если пользователь уходит в меню.
    if text == "🏠 Главное меню":
        context.user_data.pop("fs_rename_pending", None)
        context.user_data.pop("fs_mkdir_pending", None)
        context.user_data.pop("fs_touch_pending", None)
        context.user_data.pop("fs_goto_pending", None)
        context.user_data.pop("backup_paths_pending", None)
        context.user_data.pop("backup_retention_pending", None)
        context.user_data.pop("autoheal_limit_pending", None)
        context.user_data.pop("sched_pending", None)
        context.user_data["shell_mode"] = False
        await update.message.reply_text("🏠 Главное меню", reply_markup=main_kb())
        return

    if text == "🔐 Выйти из аккаунта":
        try:
            get_security_store().revoke_all_sessions(uid, actor_id=uid)
        except Exception:
            pass
        _AUTH_CHALLENGES.pop(uid, None)
        context.user_data.clear()
        append_audit(uid, "logout", "ok")
        await update.message.reply_text("🔒 Вы вышли из аккаунта. Для входа снова нажмите /start.")
        return

    # Подтверждение высокого риска паролем (spec 3.8.0 §4: проверка через
    # security store, а не сравнение с env-значением).
    risk = context.user_data.get("risk_pending")
    if risk:
        try:
            await update.message.delete()
        except Exception:
            pass
        try:
            _risk_ok = get_security_store().verify_password(text)
        except Exception:
            _risk_ok = False
        if not _risk_ok:
            append_audit(uid, "risk_confirm", "fail", f"action={risk.get('action')}")
            await update.message.reply_text("❌ Неверный пароль. Опасное действие отменено.")
            context.user_data.pop("risk_pending", None)
            return
        action = risk.get("action")
        cmd = risk.get("command")
        context.user_data.pop("risk_pending", None)
        append_audit(uid, "risk_confirm", "ok", f"action={action}")
        if action == "reboot_yes":
            await update.message.reply_text("🔄 *Перезагружаю...* Бот вернётся через ~30 сек.", parse_mode="Markdown")
            try:
                await asyncio.to_thread(host_run, "sudo -n reboot", timeout=20)
            except Exception:
                pass
            return
        if action == "suspend_yes":
            await update.message.reply_text("😴 *Suspend...* Сервер засыпает.", parse_mode="Markdown")
            try:
                await asyncio.to_thread(host_run, "sudo ethtool -s eno1 wol g && sudo systemctl suspend", timeout=20)
            except Exception:
                pass
            return
        if action == "updates_upgrade_yes":
            msg = await update.message.reply_text("🔄 Запускаю обновления... (это может занять несколько минут)")
            result = await asyncio.to_thread(host_run, "DEBIAN_FRONTEND=noninteractive sudo -n apt-get update && "
                "DEBIAN_FRONTEND=noninteractive sudo -n apt-get -y full-upgrade "
                "-o APT::Get::Assume-Yes=true "
                "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
                "-o Acquire::Retries=5 -o Acquire::http::Timeout=30", timeout=1800)
            result = sanitize_codeblock(result).strip() or "(нет вывода)"
            remaining = await asyncio.to_thread(host_run, "apt list --upgradable 2>&1 | sed -e '/WARNING: apt does not have a stable CLI interface/d' | head -n 120", timeout=60)
            remaining = sanitize_codeblock(remaining).strip() or "(нет вывода)"
            remaining_count = len([ln for ln in remaining.splitlines() if "upgradable from" in ln])
            result = truncate_long_output(result, max_total=3500, head_chars=1600, tail_chars=1700)
            await msg.edit_text(
                "✅ Обновления завершены.\n\n"
                f"🧾 Осталось обновлений: `{remaining_count}`\n\n"
                f"```\n{result}\n```",
                parse_mode="Markdown",
            )
            append_audit(uid, "updates_full_upgrade", "ok", f"remaining={remaining_count}")
            return
        if action == "shell_dangerous":
            if cmd is None:
                return
            emoji, output = await asyncio.to_thread(run_shell_command, cmd, timeout=30)
            append_audit(uid, "shell", "ok" if emoji == "✅" else "fail", cmd)
            await update.message.reply_text(
                f"{emoji} `$ {md_inline(redact_sensitive_data(cmd))}`\n```\n{output}\n```",
                parse_mode="Markdown",
            )
            return
        if action == "fs_del_yes":
            tpath = context.user_data.get("fs_delete_target")
            current_dir = context.user_data.get("fs_current_dir", "/")
            if not tpath:
                await update.message.reply_text("❌ Нет цели для удаления.")
                return
            if tpath == "/" or fs_is_blocked_path(tpath):
                await update.message.reply_text("⛔ Удаление запрещено.")
                return
            await asyncio.to_thread(host_run, f"rm -rf -- {shlex.quote(tpath)}", timeout=120)
            context.user_data["fs_delete_target"] = None
            data = await asyncio.to_thread(host_ls_dir, current_dir, FS_PAGE_LIMIT)
            if not data.get("ok"):
                await update.message.reply_text(f"✅ Удалено, но не могу прочитать папку: {data.get('error') or data}")
                return
            entries = data.get("entries", [])
            total = data.get("total", len(entries))
            clipboard = context.user_data.get("fs_clipboard_path")
            await update.message.reply_text(
                f"📁 Каталог {fs_format_path(current_dir)}\n\nНайдено: `{total}` элементов.",
                parse_mode="Markdown",
                reply_markup=InlineKeyboardMarkup(fs_build_dir_keyboard(current_dir, entries, clipboard)),
            )
            append_audit(uid, "fs_delete", "ok", tpath)
            return

    # Файловый менеджер: ожидание ввода (rename/mkdir/touch)
    pending_cancel_inputs = {"отмена", "cancel", "/cancel", "❌ Отмена", "⛔ Отмена", "Отмена"}
    pending_text = (text or "").strip()

    async def reply_file_list(dir_path: str):
        if fs_is_blocked_path(dir_path):
            await update.message.reply_text("⛔ Этот каталог заблокирован для безопасности.")
            return
        data = await asyncio.to_thread(host_ls_dir, dir_path, FS_PAGE_LIMIT)
        if not data.get("ok"):
            await update.message.reply_text(f"❌ Ошибка чтения папки: `{data.get('error') or data}`", parse_mode="Markdown")
            return
        entries = data.get("entries", [])
        total = data.get("total", len(entries))
        clipboard = context.user_data.get("fs_clipboard_path")
        await update.message.reply_text(
            f"📁 Каталог {fs_format_path(dir_path)}\n\nНайдено: `{total}` элементов.",
            parse_mode="Markdown",
            reply_markup=InlineKeyboardMarkup(fs_build_dir_keyboard(dir_path, entries, clipboard)),
        )

    if context.user_data.get("fs_goto_pending"):
        prev_dir = context.user_data.get("fs_goto_prev_dir") or context.user_data.get("fs_current_dir") or "/"
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("fs_goto_pending", None)
            context.user_data.pop("fs_goto_prev_dir", None)
            await reply_file_list(prev_dir)
            return
        if not pending_text.startswith("/"):
            await update.message.reply_text("⛔ Для перехода введи абсолютный путь, начиная с `/`.")
            return
        if fs_is_blocked_path(pending_text):
            await update.message.reply_text("⛔ Этот путь заблокирован для безопасности.")
            return

        context.user_data["fs_return_dir"] = prev_dir
        context.user_data["fs_current_dir"] = pending_text
        context.user_data.pop("fs_goto_pending", None)
        context.user_data.pop("fs_goto_prev_dir", None)
        await reply_file_list(pending_text)
        return

    if context.user_data.get("fs_rename_pending"):
        src = context.user_data.get("fs_rename_src_path")
        base_dir = context.user_data.get("fs_rename_base_dir") or context.user_data.get("fs_current_dir") or "/"
        if not src:
            context.user_data.pop("fs_rename_pending", None)
            await reply_file_list(context.user_data.get("fs_current_dir") or "/")
            return

        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("fs_rename_pending", None)
            context.user_data.pop("fs_rename_src_path", None)
            await reply_file_list(context.user_data.get("fs_current_dir") or "/")
            return

        # Если ввели не абсолютный путь — трактуем как имя (только в той же папке).
        if pending_text.startswith("/"):
            dst = pending_text
        else:
            if "/" in pending_text or "\\" in pending_text:
                await update.message.reply_text("⛔ Для rename без '/' введи только имя (например `newname.txt`).")
                return
            base_dir = base_dir.rstrip("/") if base_dir != "/" else "/"
            dst = (base_dir + "/" + pending_text) if base_dir != "/" else ("/" + pending_text)

        if dst == src or dst == "/" or fs_is_blocked_path(dst):
            await update.message.reply_text("⛔ Некорректный/заблокированный новый путь.")
            return

        rc = await asyncio.to_thread(host_run, f"mv -n -- {shlex.quote(src)} {shlex.quote(dst)}", timeout=300)
        if rc and (rc.startswith("❌") or rc.startswith("⏰")):
            await update.message.reply_text(f"❌ Не смог переименовать/переместить:\n`{truncate_long_output(sanitize_codeblock(rc), max_total=1500)}`", parse_mode="Markdown")
            return

        context.user_data.pop("fs_rename_pending", None)
        context.user_data.pop("fs_rename_src_path", None)
        new_dir = fs_parent_dir(dst) or "/"
        context.user_data["fs_current_dir"] = new_dir
        context.user_data["fs_return_dir"] = fs_parent_dir(src) or "/"
        await reply_file_list(new_dir)
        return

    if context.user_data.get("fs_mkdir_pending"):
        dir_path = context.user_data.get("fs_mkdir_dir") or context.user_data.get("fs_current_dir") or "/"
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("fs_mkdir_pending", None)
            context.user_data.pop("fs_mkdir_dir", None)
            await reply_file_list(dir_path)
            return
        if "/" in pending_text or "\\" in pending_text:
            await update.message.reply_text("⛔ Для создания папки введи только имя (без '/').")
            return
        base = dir_path.rstrip("/") if dir_path != "/" else "/"
        new_dir = (base + "/" + pending_text) if base != "/" else ("/" + pending_text)
        if new_dir == "/" or fs_is_blocked_path(new_dir):
            await update.message.reply_text("⛔ Некорректный/заблокированный путь.")
            return
        rc = await asyncio.to_thread(host_run, f"mkdir -p -- {shlex.quote(new_dir)}", timeout=120)
        if rc and (rc.startswith("❌") or rc.startswith("⏰")):
            await update.message.reply_text(f"❌ Не смог создать папку:\n`{truncate_long_output(sanitize_codeblock(rc), max_total=1500)}`", parse_mode="Markdown")
            return
        context.user_data.pop("fs_mkdir_pending", None)
        context.user_data.pop("fs_mkdir_dir", None)
        await reply_file_list(dir_path)
        return

    if context.user_data.get("fs_touch_pending"):
        dir_path = context.user_data.get("fs_touch_dir") or context.user_data.get("fs_current_dir") or "/"
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("fs_touch_pending", None)
            context.user_data.pop("fs_touch_dir", None)
            await reply_file_list(dir_path)
            return
        if "/" in pending_text or "\\" in pending_text:
            await update.message.reply_text("⛔ Для файла введи только имя (без '/').")
            return
        base = dir_path.rstrip("/") if dir_path != "/" else "/"
        new_file = (base + "/" + pending_text) if base != "/" else ("/" + pending_text)
        if new_file == "/" or fs_is_blocked_path(new_file):
            await update.message.reply_text("⛔ Некорректный/заблокированный путь.")
            return
        rc = await asyncio.to_thread(host_run, f"touch -- {shlex.quote(new_file)}", timeout=120)
        if rc and (rc.startswith("❌") or rc.startswith("⏰")):
            await update.message.reply_text(f"❌ Не смог создать файл:\n`{truncate_long_output(sanitize_codeblock(rc), max_total=1500)}`", parse_mode="Markdown")
            return
        context.user_data.pop("fs_touch_pending", None)
        context.user_data.pop("fs_touch_dir", None)
        await reply_file_list(dir_path)
        return

    # Бэкапы: ввод путей/retention.
    if context.user_data.get("backup_paths_pending"):
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("backup_paths_pending", None)
            await update.message.reply_text("❌ Изменение путей бэкапа отменено.")
            return
        paths = [p.strip() for p in pending_text.replace("\n", ",").split(",") if p.strip()]
        if not paths:
            await update.message.reply_text("⛔ Укажите хотя бы один путь.")
            return
        backup_config["paths"] = paths
        save_json_file(BACKUP_CONFIG_FILE, backup_config)
        context.user_data.pop("backup_paths_pending", None)
        await update.message.reply_text("✅ Пути бэкапа обновлены.")
        return

    if context.user_data.get("backup_retention_pending"):
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("backup_retention_pending", None)
            await update.message.reply_text("❌ Изменение retention отменено.")
            return
        if not pending_text.isdigit():
            await update.message.reply_text("⛔ Введите число дней, например `14`.", parse_mode="Markdown")
            return
        days = max(1, min(365, int(pending_text)))
        backup_config["retention_days"] = days
        save_json_file(BACKUP_CONFIG_FILE, backup_config)
        context.user_data.pop("backup_retention_pending", None)
        await update.message.reply_text(f"✅ Retention обновлен: `{days}` дней.", parse_mode="Markdown")
        return

    # Автопочинка: лимит рестартов.
    if context.user_data.get("autoheal_limit_pending"):
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("autoheal_limit_pending", None)
            await update.message.reply_text("❌ Изменение лимита отменено.")
            return
        if not pending_text.isdigit():
            await update.message.reply_text("⛔ Введите число, например `6`.", parse_mode="Markdown")
            return
        val = max(1, min(60, int(pending_text)))
        autoheal_config["max_restarts_per_hour"] = val
        save_json_file(AUTOHEAL_CONFIG_FILE, autoheal_config)
        context.user_data.pop("autoheal_limit_pending", None)
        await update.message.reply_text(f"✅ Лимит рестартов/час: `{val}`", parse_mode="Markdown")
        return

    # Планировщик: создание задач и управление по ID.
    sp = context.user_data.get("sched_pending")
    if sp:
        if (pending_text.lower() in pending_cancel_inputs) or not pending_text:
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text("❌ Действие планировщика отменено.")
            return

        mode = sp.get("mode")
        if mode == "new_shell":
            # Формат: name | interval_sec | command
            parts = [p.strip() for p in pending_text.split("|", 2)]
            if len(parts) < 3:
                await update.message.reply_text("Формат: `name | interval_sec | command`", parse_mode="Markdown")
                return
            name, sec_s, cmd = parts
            if not sec_s.isdigit():
                await update.message.reply_text("`interval_sec` должен быть числом.", parse_mode="Markdown")
                return
            task = {
                "id": make_task_id(),
                "name": name or "shell-task",
                "kind": "shell",
                "command": cmd,
                "enabled": True,
                "schedule_type": "interval",
                "interval_sec": max(30, int(sec_s)),
                "created_ts": now_ts(),
                "last_run_ts": 0,
                "last_status": "",
            }
            task["next_run_ts"] = compute_next_run(task)
            schedules.append(task)
            save_json_file(SCHEDULES_FILE, schedules)
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text(f"✅ Задача создана: `{task['id']}`", parse_mode="Markdown")
            return

        if mode == "new_backup":
            # Формат: name | HH:MM | /path1,/path2
            parts = [p.strip() for p in pending_text.split("|", 2)]
            if len(parts) < 3:
                await update.message.reply_text("Формат: `name | HH:MM | /path1,/path2`", parse_mode="Markdown")
                return
            name, hhmm, ptxt = parts
            paths = [x.strip() for x in ptxt.split(",") if x.strip()]
            task = {
                "id": make_task_id(),
                "name": name or "backup-task",
                "kind": "backup",
                "paths": paths,
                "enabled": True,
                "schedule_type": "daily",
                "daily_time": hhmm,
                "retention_days": int(backup_config.get("retention_days", 14)),
                "created_ts": now_ts(),
                "last_run_ts": 0,
                "last_status": "",
            }
            task["next_run_ts"] = compute_next_run(task)
            schedules.append(task)
            save_json_file(SCHEDULES_FILE, schedules)
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text(f"✅ Backup-задача создана: `{task['id']}`", parse_mode="Markdown")
            return

        if mode == "new_service":
            # Формат: name | interval_sec | service | action(start/stop/restart)
            parts = [p.strip() for p in pending_text.split("|", 3)]
            if len(parts) < 4:
                await update.message.reply_text("Формат: `name | interval_sec | service | action`", parse_mode="Markdown")
                return
            name, sec_s, svc, action = parts
            if svc not in SERVICES:
                await update.message.reply_text(f"⛔ service должен быть одним из: `{', '.join(SERVICES)}`", parse_mode="Markdown")
                return
            if action not in ("start", "stop", "restart"):
                await update.message.reply_text("⛔ action: `start|stop|restart`", parse_mode="Markdown")
                return
            if not sec_s.isdigit():
                await update.message.reply_text("`interval_sec` должен быть числом.", parse_mode="Markdown")
                return
            task = {
                "id": make_task_id(),
                "name": name or f"service-{svc}",
                "kind": "service",
                "service": svc,
                "action": action,
                "enabled": True,
                "schedule_type": "interval",
                "interval_sec": max(30, int(sec_s)),
                "created_ts": now_ts(),
                "last_run_ts": 0,
                "last_status": "",
            }
            task["next_run_ts"] = compute_next_run(task)
            schedules.append(task)
            save_json_file(SCHEDULES_FILE, schedules)
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text(f"✅ Service-задача создана: `{task['id']}`", parse_mode="Markdown")
            return

        if mode == "new_apt":
            # Формат: name | HH:MM
            parts = [p.strip() for p in pending_text.split("|", 1)]
            if len(parts) < 2:
                await update.message.reply_text("Формат: `name | HH:MM`", parse_mode="Markdown")
                return
            name, hhmm = parts
            task = {
                "id": make_task_id(),
                "name": name or "apt-daily",
                "kind": "apt",
                "enabled": True,
                "schedule_type": "daily",
                "daily_time": hhmm,
                "created_ts": now_ts(),
                "last_run_ts": 0,
                "last_status": "",
            }
            task["next_run_ts"] = compute_next_run(task)
            schedules.append(task)
            save_json_file(SCHEDULES_FILE, schedules)
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text(f"✅ Apt-задача создана: `{task['id']}`", parse_mode="Markdown")
            return

        if mode == "manage_by_id":
            task = find_task(pending_text)
            if not task:
                await update.message.reply_text("❌ Задача с таким ID не найдена.")
                return
            context.user_data.pop("sched_pending", None)
            await update.message.reply_text(
                scheduler_task_detail_text(task),
                parse_mode="Markdown",
                reply_markup=InlineKeyboardMarkup(scheduler_task_detail_kb(task["id"])),
            )
            return

    if text == menu_ui.BACK_TEXT:
        await update.message.reply_text("\U0001F3E0 \u0413\u043b\u0430\u0432\u043d\u043e\u0435 \u043c\u0435\u043d\u044e", reply_markup=main_kb())
        return
    _section = menu_ui.SECTION_TITLES.get(text)
    if _section:
        await update.message.reply_text(
            menu_ui.SECTIONS[_section]["title"],
            reply_markup=ReplyKeyboardMarkup(
                [[KeyboardButton(t) for t in row] for row in menu_ui.section_rows(_section)],
                resize_keyboard=True),
        )
        return

    menu = {
        "📊 Статус": status_handler,
        "📊 Обзор": overview_handler,
        "🚨 Алерты": alerts_handler,
        "🖥 Система": sysinfo_handler,
        "📦 Docker": docker_handler,
        "📋 Процессы": processes_handler,
        "💻 Терминал": terminal_handler,
        "🌐 Сеть": network_handler,
        "🌐 Net Center": netcenter_handler,
        "⚙️ Сервисы": services_handler,
        "🧾 Логи сервисов": systemd_logs_menu_handler,
        "🧯 UFW": ufw_handler,
        "🧰 Обновления": updates_handler,
        "🗄 Бэкапы": backup_handler,
        "🩺 Автопочинка": autoheal_handler,
        "⏰ Планировщик": scheduler_handler,
        "🩻 Диагностика": diagnostics_handler,
        "🧾 Аудит": audit_handler,
        "🧩 Плагины": plugins_handler,
        "\U0001F4F1 \u041f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u044f": apps_handler,
        "🚀 Обновить бота": deploy_handler,
        "📁 Файлы": None,
        "🔐 Выйти из аккаунта": logout_handler,
        "🔐 Безопасность": security_handler,
        "🔐 Доступ и сертификаты": acc_handler,
        "😴 Suspend": suspend_handler,
        "🔄 Перезагрузить": lambda u, c: u.message.reply_text("⚠️ Перезагрузить?", reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("✅ Да!", callback_data="reboot_yes"), InlineKeyboardButton("❌ Нет", callback_data="reboot_no")]])),
        "📖 Помощь": help_handler,
    }
    # Добавляем файловый менеджер после построения menu-словаря, чтобы не мешать структуре.
    menu["📁 Файлы"] = lambda u, c: files_handler(u, c)
    if text in menu:
        await menu[text](update, context)
        return

    if context.user_data.get('shell_mode', False):
        await run_shell(update, context, text)
        return

    await update.message.reply_text("Используй кнопки меню 👇", reply_markup=main_kb())

_DANGEROUS_PATTERNS = [
    r"\brm\s+-[a-z]*r[fF]\b", r"\bmkfs", r"\bdd\b",
    r"\bshutdown\b", r"\breboot\b", r"\bpoweroff\b",
    r"\bsystemctl\s+stop\b", r"\bdocker\s+rm\b",
    r"\bdocker\s+compose\s+down\b", r"\brm\s+-fr\b",
]


def classify_dangerous(command):
    c = re.sub(r"\s+", " ", (command or "").strip().lower())
    if not c:
        return False
    return any(re.search(p, c) for p in _DANGEROUS_PATTERNS)


async def run_shell(update: Update, context: ContextTypes.DEFAULT_TYPE, command: str):
    global command_history
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Доступ запрещен.")
        return
    if classify_dangerous(command):
        context.user_data["risk_pending"] = {"action": "shell_dangerous", "command": command}
        await update.message.reply_text(
            "⚠️ Команда распознана как потенциально опасная. Подтвердите паролем доступа.")
        return
    command_history.append({'cmd': command, 'time': datetime.now().strftime('%H:%M:%S')})
    if len(command_history) > 20:
        command_history = command_history[-20:]

    context.user_data["last_shell_cmd"] = command
    cmd_disp = md_inline(redact_sensitive_data(command))
    msg = await update.message.reply_text(f"⚙️ `{cmd_disp}`...", parse_mode="Markdown")
    try:
        emoji, output = await asyncio.to_thread(run_shell_command, command, timeout=30)
        append_audit(update.effective_user.id, "shell", "ok" if emoji == "✅" else "fail", command)
        await msg.edit_text(
            f"{emoji} `$ {cmd_disp}`\n```\n{output}\n```",
            parse_mode="Markdown",
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton("🔁 Повторить", callback_data="rep_last_shell")
            ]])
        )
    except subprocess.TimeoutExpired:
        append_audit(update.effective_user.id, "shell", "fail", f"timeout: {command}")
        await msg.edit_text("⏰ Таймаут (>30с)")
    except Exception as e:
        append_audit(update.effective_user.id, "shell", "fail", f"{command} :: {e}")
        await msg.edit_text(f"❌ `{e}`", parse_mode="Markdown")

# ═══════════════════════════════════════════════════════════════
# CALLBACK ОБРАБОТЧИК
# ═══════════════════════════════════════════════════════════════

# ── Приложения ────────────────────────────────────────────────────────
# Расширяемый реестр приложений, управляемых ботом.
APPS_REGISTRY = [
    {
        "id": "tgvideo",
        "name": "TG-VIDEO",
        "emoji": "\U0001F3AC",
        "description": "\u041f\u0430\u043d\u0435\u043b\u044c \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u044f \u043f\u0435\u0440\u0435\u0441\u044b\u043b\u043a\u043e\u0439 \u0432\u0438\u0434\u0435\u043e",
        "callback": "app_tgvideo",
        "admin": True,
    },
]

def apps_kb():
    return [[InlineKeyboardButton(t, callback_data=d) for t, d in row]
            for row in apps_registry.apps_kb_rows()]

async def apps_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("\u26d4 \u0414\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d.")
        return
    statuses = await apps_live_status()
    await update.message.reply_text(
        apps_registry.apps_list_text(statuses),
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(apps_kb()),
    )

async def show_tgvideo_menu(context, chat_id):
    await context.bot.send_message(
        chat_id,
        "\U0001F3AC *TG-VIDEO*\n\n"
        "\u0423\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u0435\u0440\u0432\u0438\u0441\u043e\u043c TG-VIDEO: "
        "\u0441\u0442\u0430\u0442\u0443\u0441, \u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a\u0438, "
        "\u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438, \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u044b\u0435 "
        "\u043a\u043e\u043f\u0438\u0438 \u0438 \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u043b\u0443\u0436\u0431\u043e\u0439.",
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(tgv_menu_kb()),
    )

async def tgvideo_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not user_is_admin(update.effective_user.id):
        await update.message.reply_text("\u26d4 \u0414\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d.")
        return
    await show_tgvideo_menu(context, update.effective_chat.id)


async def callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    # Spec 3.8.0 §6: update dedup + per-user command/callback rate limit.
    if _seen_update(getattr(update, "update_id", None)):
        return
    if not _rate_ok(q.from_user.id):
        return
    d = q.data
    chat_id = getattr(getattr(update, "effective_chat", None), "id", None)
    if not user_is_admin(q.from_user.id):
        await _safe_answer(q, "Нет доступа.", show_alert=True)
        return
    # _safe_answer: при деградированном транспорте ответ может не уложиться в
    # TTL запроса — это больше не убивает обработчик, экран уходит через edit().
    await _safe_answer(q)

    async def edit(text, kb=None):
        text = fit_message(text)
        # sec:* screens pass plain (label, callback) tuples; convert them here.
        if kb and isinstance(kb[0][0], tuple):
            kb = [[InlineKeyboardButton(t, callback_data=c) for t, c in row] for row in kb]
        markup = InlineKeyboardMarkup(kb) if kb else None
        for attempt in range(3):
            try:
                await q.edit_message_text(text, parse_mode="Markdown", reply_markup=markup)
                return
            except Exception as exc:
                reason = str(exc)
                if "Message is not modified" in reason:
                    return
                if "parse entities" in reason.lower():
                    # Dynamic content broke the Markdown entity: show it as text
                    # instead of dropping the whole screen.
                    try:
                        await q.edit_message_text(text, reply_markup=markup)
                        return
                    except Exception as plain_exc:
                        exc = plain_exc
                if not is_transient_telegram_error(exc):
                    break
            await asyncio.sleep(0.5 * (attempt + 1))
        try:
            await q.message.delete()
        except Exception:
            pass
        await q.message.reply_text(text, reply_markup=markup)

    async def refresh_tgv_view(confirm: str):
        # P3 3.5.5: после операции с источником показать то же самое представление,
        # которое пользователь смотрел (top-8 или полный список на той же стр./сортировке).
        view = _TGV_VIEW.get(chat_id, ("top",))
        if view and view[0] == "full":
            _, sort, filt, page = view
            items = await asyncio.to_thread(tgv_sources_all)
            p_items, total, pages, page = tgv_sources_page(items, sort, filt, page)
            await edit(confirm + "\n\n" + tgv_sources_full_text(p_items, page, pages, sort, filt, total),
                       tgv_sources_full_kb(p_items, page, pages, sort, filt))
        else:
            text, top = await asyncio.to_thread(tgv_sources_data)
            await edit(confirm + "\n\n" + text, tgv_sources_kb(top))

    # Security Center (spec 3.8.0 §4).
    # Скрытие кнопок НЕ считается защитой: каждое критическое действие
    # ниже повторно проверяется через user_is_admin() на backend.
    if d.startswith("sec:"):
        try:
            store = get_security_store()
        except Exception:
            await q.answer("Бот временно недоступен.", show_alert=True)
            return
        op = d[len("sec:"):]
        if not user_is_admin(q.from_user.id):
            append_audit(q.from_user.id, "sec_center", "deny")
            await q.answer("Нет доступа.", show_alert=True)
            return

        async def sec_show(text, rows, alert=None):
            if alert:
                await q.answer(alert, show_alert=True)
            await edit(text, rows)

        try:
            if op == "root":
                text, rows = security_ui.root(store, q.from_user.id)
                await sec_show(text, rows)
            elif op == "mypersist":
                # §3.3 (ФТЗ) «Всегда оставаться в системе»: личный
                # переключатель. Действует только на сессии текущего
                # пользователя; вход в ветку sec: уже перепроверил права
                # (user_is_admin выше), политика не выдаёт доступ сама по себе.
                uid = q.from_user.id
                cur = store.get_auth_policy(uid)
                store.set_auth_policy(uid, not cur, actor_id=uid)
                append_audit(uid, "sec_persist_toggle", "ok",
                             f"persistent={'on' if not cur else 'off'}")
                text, rows = security_ui.root(store, uid)
                await sec_show(
                    text, rows,
                    alert=("🔓 Всегда оставаться в системе: ВКЛ.\n"
                           "Сессия продлевается любой активностью (скользящий"
                           "срок); без активности дольше 30 дней истекает."
                           "Отключается сменой пароля, блокировкой или отзывом"
                           "сессий."
                           if not cur else
                           "🔒 Всегда оставаться в системе: ВЫКЛ.\n"
                           "Действует стандартный авто-выход по неактивности."))
            elif op == "chpw":
                context.user_data["chpw_state"] = "old"
                text, rows = security_ui.root(store, q.from_user.id)
                await edit(text, rows)
                await q.message.reply_text(
                    "🔑 Введите текущий пароль.\n"
                    "Новый пароль (≥12 символов) будет запрошен следующим сообщением.\n"
                    "Отмена: отправьте любое другое сообщение вне этого диалога.")
            elif op == "acc":
                text, rows = security_ui.accounts(store)
                await sec_show(text, rows)
            elif op.startswith("acc_"):
                try:
                    target_uid = int(op[4:])
                except ValueError:
                    await q.answer("Некорректный аккаунт.", show_alert=True)
                    return
                text, rows = security_ui.account(store, target_uid)
                await sec_show(text, rows)
            elif op.startswith("arev_"):
                try:
                    target_uid = int(op[5:])
                except ValueError:
                    await q.answer("Некорректный аккаунт.", show_alert=True)
                    return
                n = store.revoke_all_sessions(target_uid, actor_id=q.from_user.id)
                append_audit(q.from_user.id, "sec_revoke_sessions", "ok", f"user={target_uid} n={n}")
                text, rows = security_ui.account(store, target_uid)
                await sec_show(text, rows, alert=f"Отозвано сессий: {n}")
            elif op.startswith("blk_"):
                try:
                    target_uid = int(op[4:])
                except ValueError:
                    await q.answer("Некорректный аккаунт.", show_alert=True)
                    return
                if target_uid == q.from_user.id:
                    await q.answer("Нельзя заблокировать свой аккаунт.", show_alert=True)
                    return
                current = store.accounts()
                blocked = any(a["user_id"] == target_uid and a.get("blocked") for a in current)
                new_state = not blocked
                ok = store.set_account_blocked(target_uid, new_state, actor_id=q.from_user.id)
                append_audit(q.from_user.id, "sec_block" if new_state else "sec_unblock",
                             "ok" if ok else "fail", f"user={target_uid}")
                text, rows = security_ui.account(store, target_uid)
                await sec_show(text, rows, alert="Аккаунт заблокирован." if new_state else "Аккаунт разблокирован.")
            elif op.startswith("ntg_"):
                try:
                    target_uid = int(op[4:])
                except ValueError:
                    await q.answer("Некорректный аккаунт.", show_alert=True)
                    return
                current = store.accounts()
                enabled = any(a["user_id"] == target_uid and a.get("notify_enabled") for a in current)
                new_state = not enabled
                store.set_notify_enabled(target_uid, new_state, actor_id=q.from_user.id)
                append_audit(q.from_user.id, "sec_notify_toggle", "ok",
                             f"user={target_uid} state={'on' if new_state else 'off'}")
                text, rows = security_ui.account(store, target_uid)
                await sec_show(text, rows, alert="Уведомления включены." if new_state else "Уведомления выключены.")
            elif op.startswith("hist_"):
                rest = op[5:].rsplit("_", 1)
                if len(rest) == 2 and rest[0] in ("all", "ok", "fail"):
                    filt, page_s = rest
                    try:
                        page = int(page_s)
                    except ValueError:
                        page = 0
                else:
                    filt, page = "all", 0
                text, rows = security_ui.history(store, filt, page)
                await sec_show(text, rows)
            elif op == "set":
                text, rows = security_ui.settings(store)
                await sec_show(text, rows)
            elif op.startswith("adj_"):
                rest = op[4:].rsplit("_", 1)
                if len(rest) != 2 or rest[1] not in ("-", "+"):
                    await q.answer("Некорректное действие.", show_alert=True)
                    return
                key, sign = rest
                ok, msg = security_ui.adjust_setting(store, key, sign, q.from_user.id)
                if ok:
                    append_audit(q.from_user.id, "sec_setting", "ok", f"{key}={sign}")
                text, rows = security_ui.settings(store)
                await sec_show(text, rows, alert=msg)
            elif op == "ops":
                # Stage E / A9: ops. Settings Center (admin gate выше).
                text, rows = security_ui.ops_settings(store)
                await sec_show(text, rows)
            elif op.startswith("opsadj_"):
                rest = op[7:].rsplit("_", 1)
                if len(rest) != 2 or rest[1] not in ("-", "+"):
                    await q.answer("Некорректное действие.", show_alert=True)
                    return
                key, sign = rest
                ok, msg = security_ui.adjust_ops_setting(store, key, sign, q.from_user.id)
                append_audit(q.from_user.id, "ops_setting",
                             "ok" if ok else "fail", f"{key}{sign}")
                text, rows = security_ui.ops_settings(store)
                await sec_show(text, rows, alert=msg)
            elif op.startswith("opsreset_"):
                key = op[9:]
                ok, msg = security_ui.reset_ops_setting(store, key, q.from_user.id)
                append_audit(q.from_user.id, "ops_setting_reset",
                             "ok" if ok else "fail", key)
                text, rows = security_ui.ops_settings(store)
                await sec_show(text, rows, alert=msg)
            elif op == "ntf":
                text, rows = security_ui.outbox(store)
                await sec_show(text, rows)
            elif op == "tsend":
                recipients = store.notify_recipients()
                if not recipients:
                    await q.answer("Нет получателей с включёнными уведомлениями.", show_alert=True)
                    return
                import time as _t
                key = security_store.make_idempotency_key("manual_test", str(_t.time()))
                store.outbox_enqueue(
                    incident="manual_test",
                    payload={"text": "🧪 Тестовое уведомление из Security Center."},
                    idempotency_key=key,
                    recipients=recipients,
                )
                append_audit(q.from_user.id, "sec_test_send", "ok", f"recipients={len(recipients)}")
                await q.answer(f"Поставлено в очередь для {len(recipients)} получателей.", show_alert=True)
            elif op.startswith("drl_"):
                try:
                    outbox_id = int(op[4:])
                except ValueError:
                    await q.answer("Некорректная задача.", show_alert=True)
                    return
                n = store.outbox_retry_dead(outbox_id, actor_id=q.from_user.id)
                append_audit(q.from_user.id, "sec_dlq_retry", "ok", f"outbox={outbox_id} n={n}")
                text, rows = security_ui.dlq(store, 0)
                await sec_show(text, rows, alert=f"Возвращено в очередь: {n}")
            elif op.startswith("dlq_"):
                try:
                    page = int(op[4:])
                except ValueError:
                    page = 0
                text, rows = security_ui.dlq(store, page)
                await sec_show(text, rows)
            elif op.startswith("aud_"):
                try:
                    page = int(op[4:])
                except ValueError:
                    page = 0
                text, rows = security_ui.audit(store, page)
                await sec_show(text, rows)
            else:
                await q.answer("Неизвестный экран.", show_alert=True)
        except Exception as exc:
            append_audit(q.from_user.id, "sec_center", "error", f"{d}: {exc}"[:200])
            await q.answer("Ошибка Security Center.", show_alert=True)
        return

    # Access Center (этап 5.3): повторная проверка прав уже выполнена выше
    # (user_is_admin до q.answer()); мутирующие операции аудируются внутри.
    if d.startswith("acc:"):
        await _acc_callback(q, d, context)
        return

    # Файловый менеджер
    if d.startswith("fs_"):
        try:
            current_dir = context.user_data.get("fs_current_dir", "/")

            if d == "fs_menu":
                context.user_data.pop("fs_rename_pending", None)
                context.user_data.pop("fs_mkdir_pending", None)
                context.user_data.pop("fs_touch_pending", None)
                context.user_data.pop("fs_goto_pending", None)
                context.user_data.pop("fs_goto_prev_dir", None)
                await q.message.reply_text("🏠 Главное меню", reply_markup=main_kb())
                return

            if d == "fs_pending_cancel":
                context.user_data.pop("fs_rename_pending", None)
                context.user_data.pop("fs_rename_src_path", None)
                context.user_data.pop("fs_mkdir_pending", None)
                context.user_data.pop("fs_mkdir_dir", None)
                context.user_data.pop("fs_touch_pending", None)
                context.user_data.pop("fs_touch_dir", None)
                context.user_data.pop("fs_goto_pending", None)
                context.user_data.pop("fs_goto_prev_dir", None)
                clipboard = context.user_data.get("fs_clipboard_path")
                data = await asyncio.to_thread(host_ls_dir, current_dir, FS_PAGE_LIMIT)
                if not data.get("ok"):
                    await edit(f"❌ Ошибка чтения папки: {data.get('error') or data}")
                    return
                entries = data.get("entries", [])
                total = data.get("total", len(entries))
                text = f"📁 Каталог {fs_format_path(current_dir)}\n\nНайдено: `{total}` элементов."
                await edit(text, fs_build_dir_keyboard(current_dir, entries, clipboard))
                return

            if d == "fs_goto_prompt":
                context.user_data["fs_goto_pending"] = True
                context.user_data["fs_goto_prev_dir"] = current_dir
                await edit(
                    "📍 Введите абсолютный путь (пример: `/home/adelf/projects`).\n\n"
                    "Отменить: кнопка ниже.",
                    [[InlineKeyboardButton("❌ Отмена", callback_data="fs_pending_cancel")]],
                )
                return

            if d == "fs_quick_projects":
                path = "/home/adelf/projects"
                if fs_is_blocked_path(path):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                data = await asyncio.to_thread(host_ls_dir, path, FS_PAGE_LIMIT)
                if not data.get("ok"):
                    await edit(f"❌ Не могу открыть {fs_format_path(path)}: {data.get('error') or data}")
                    return
                entries = data.get("entries", [])
                total = data.get("total", len(entries))
                context.user_data["fs_return_dir"] = current_dir
                context.user_data["fs_current_dir"] = path
                clipboard = context.user_data.get("fs_clipboard_path")
                text = f"📁 Каталог {fs_format_path(path)}\n\nНайдено: `{total}` элементов."
                await edit(text, fs_build_dir_keyboard(path, entries, clipboard))
                return

            if d == "fs_mkdir_prompt":
                context.user_data["fs_mkdir_pending"] = True
                context.user_data["fs_mkdir_dir"] = current_dir
                await edit(
                    "➕ Введите имя папки (без '/').\n\nПример: `logs`",
                    [[InlineKeyboardButton("❌ Отмена", callback_data="fs_pending_cancel")]],
                )
                return

            if d == "fs_touch_prompt":
                context.user_data["fs_touch_pending"] = True
                context.user_data["fs_touch_dir"] = current_dir
                await edit(
                    "➕ Введите имя файла (без '/').\n\nПример: `readme.txt`",
                    [[InlineKeyboardButton("❌ Отмена", callback_data="fs_pending_cancel")]],
                )
                return

            if d.startswith("fs_rename_prompt_"):
                token = d[len("fs_rename_prompt_") :]
                src = fs_get_path(token)
                if not src:
                    await edit("❌ Неизвестная цель.")
                    return
                if src == "/" or fs_is_blocked_path(src):
                    await edit("⛔ Некорректный источник для переименования/перемещения.")
                    return
                context.user_data["fs_rename_pending"] = True
                context.user_data["fs_rename_src_path"] = src
                context.user_data["fs_rename_base_dir"] = current_dir
                await edit(
                    "✏️ Введите новое имя или полный путь.\n\nМожно просто имя (только в этой папке), например `newname.txt`.\n"
                    "Если нужен перенос в другую папку — укажи абсолютный путь целиком.",
                    [[InlineKeyboardButton("❌ Отмена", callback_data="fs_pending_cancel")]],
                )
                return

            if d in ("fs_ls", "fs_ls_refresh"):
                path = current_dir
            elif d == "fs_up":
                path = fs_parent_dir(current_dir)
            elif d == "fs_back":
                path = context.user_data.get("fs_return_dir") or current_dir
            elif d.startswith("fs_cd_"):
                token = d[len("fs_cd_") :]
                path = fs_get_path(token)
                if not path:
                    await edit("❌ Неизвестная папка.")
                    return
                context.user_data["fs_current_dir"] = path
            elif d.startswith("fs_view_"):
                token = d[len("fs_view_") :]
                fpath = fs_get_path(token)
                if not fpath:
                    await edit("❌ Неизвестный файл.")
                    return
                if fs_is_blocked_path(fpath):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                context.user_data["fs_return_dir"] = current_dir
                context.user_data["fs_view_path"] = fpath
                pv = await asyncio.to_thread(host_preview_file, fpath, max_bytes=200000)
                if not pv.get("ok"):
                    await edit(f"❌ Ошибка чтения файла: {pv.get('error') or pv}")
                    return
                is_bin = bool(pv.get("is_binary"))
                size = pv.get("size", 0)
                name = os.path.basename(fpath.rstrip("/")) or fpath
                preview = sanitize_codeblock(pv.get("preview") or "")
                preview = truncate_long_output(preview, max_total=3500, head_chars=1600, tail_chars=1700)
                header = (
                    f"📄 *Файл:* `{name}`\n"
                    f"📌 *Путь:* {fs_format_path(fpath)}\n"
                    f"📦 *Размер:* {size} байт\n"
                    f"🧬 *Тип:* {'БИНАРНЫЙ (попытка декодирования)' if is_bin else 'ТЕКСТ'}\n"
                )
                await edit(
                    header
                    + "\n"
                    + ("```" + "\n" + preview + "\n```" if preview else "(_пусто_)"),
                    [
                        [
                            InlineKeyboardButton("📋 Копировать", callback_data=f"fs_copy_{token}"),
                            InlineKeyboardButton("✂️ Вырезать", callback_data=f"fs_cut_{token}"),
                        ],
                        [
                            InlineKeyboardButton("✏️ Переименовать/Переместить", callback_data=f"fs_rename_prompt_{token}"),
                            InlineKeyboardButton("🗑 Удалить", callback_data=f"fs_del_prompt_{token}"),
                        ],
                        [InlineKeyboardButton("◀️ Назад", callback_data="fs_back")],
                    ],
                )
                return
            elif d.startswith("fs_copy_"):
                token = d[len("fs_copy_") :]
                spath = fs_get_path(token)
                if not spath:
                    await edit("❌ Неизвестный источник.")
                    return
                if fs_is_blocked_path(spath):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                context.user_data["fs_clipboard_path"] = spath
                context.user_data["fs_clipboard_mode"] = "copy"
                await edit(
                    "✅ Скопировано в буфер.\n\n"
                    f"Источник: {fs_format_path(spath)}",
                    [[InlineKeyboardButton("📋 Вставить сюда", callback_data="fs_paste")]],
                )
                return
            elif d.startswith("fs_cut_"):
                token = d[len("fs_cut_") :]
                spath = fs_get_path(token)
                if not spath:
                    await edit("❌ Неизвестный источник.")
                    return
                if fs_is_blocked_path(spath):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                if spath == "/":
                    await edit("⛔ Нельзя вырезать '/'.")
                    return
                context.user_data["fs_clipboard_path"] = spath
                context.user_data["fs_clipboard_mode"] = "move"
                await edit(
                    "✂️ Вырезано в буфер (при вставке будет перемещено).\n\n"
                    f"Источник: {fs_format_path(spath)}",
                    [[InlineKeyboardButton("📋 Вставить сюда", callback_data="fs_paste")]],
                )
                return
            elif d.startswith("fs_del_prompt_"):
                token = d[len("fs_del_prompt_") :]
                tpath = fs_get_path(token)
                if not tpath:
                    await edit("❌ Неизвестная цель.")
                    return
                if tpath == "/" or not tpath:
                    await edit("⛔ Удаление '/' запрещено.")
                    return
                if fs_is_blocked_path(tpath):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                context.user_data["fs_delete_target"] = tpath
                await edit(
                    "⚠️ Подтверди удаление.\n\n"
                    f"Удалить: {fs_format_path(tpath)}",
                    [
                        [
                            InlineKeyboardButton("✅ Да, удалить", callback_data="fs_del_yes"),
                            InlineKeyboardButton("❌ Отмена", callback_data="fs_del_no"),
                        ]
                    ],
                )
                return
            elif d == "fs_del_no":
                context.user_data["fs_delete_target"] = None
                await edit("❌ Отменено.")
                return
            elif d == "fs_del_yes":
                context.user_data["risk_pending"] = {"action": "fs_del_yes"}
                await edit("⚠️ Для подтверждения удаления введите пароль в чат следующим сообщением.")
                return
            elif d == "fs_paste":
                src = context.user_data.get("fs_clipboard_path")
                if not src:
                    await edit("📋 Буфер пуст. Сначала нажми “Копировать” на файле/папке.")
                    return
                if src == "/":
                    await edit("⛔ Нельзя копировать '/'")
                    return
                if fs_is_blocked_path(src):
                    await edit("⛔ Этот путь заблокирован для безопасности.")
                    return
                mode = context.user_data.get("fs_clipboard_mode", "copy")
                base = os.path.basename(src.rstrip("/")) or "copy"
                dst_dir = current_dir.rstrip("/") if current_dir != "/" else "/"
                dst = (dst_dir + "/" + base) if dst_dir != "/" else ("/" + base)
                if fs_is_blocked_path(dst):
                    await edit("⛔ Путь назначения заблокирован для безопасности.")
                    return

                if mode == "move":
                    # mv -n не перезапишет существующий файл/каталог.
                    rc = await asyncio.to_thread(host_run, f"mv -n -- {shlex.quote(src)} {shlex.quote(dst)}", timeout=300)
                    if rc and (rc.startswith("❌") or rc.startswith("⏰")):
                        await edit(f"❌ Не смог переместить:\n\n```\n{truncate_long_output(sanitize_codeblock(rc), max_total=1500)}\n```")
                        return
                    context.user_data["fs_clipboard_path"] = None
                    context.user_data["fs_clipboard_mode"] = "copy"
                    done_text = "✅ Перемещено."
                else:
                    # cp -a копирует и метаданные; для директорий - рекурсивно.
                    rc = await asyncio.to_thread(host_run, f"cp -a -- {shlex.quote(src)} {shlex.quote(dst)}", timeout=300)
                    if rc and (rc.startswith("❌") or rc.startswith("⏰")):
                        await edit(f"❌ Не смог скопировать:\n\n```\n{truncate_long_output(sanitize_codeblock(rc), max_total=1500)}\n```")
                        return
                    done_text = "✅ Скопировано."

                data = await asyncio.to_thread(host_ls_dir, current_dir, FS_PAGE_LIMIT)
                if not data.get("ok"):
                    await edit(f"✅ Скопировано, но не могу прочитать папку: {data.get('error') or data}")
                    return
                entries = data.get("entries", [])
                total = data.get("total", len(entries))
                clipboard = context.user_data.get("fs_clipboard_path")
                text = f"📁 Каталог {fs_format_path(current_dir)}\n\nНайдено: `{total}` элементов."
                await edit(text, fs_build_dir_keyboard(current_dir, entries, clipboard))
                return
            else:
                # fs_* неизвестное
                await edit("❌ Неизвестная операция файлового менеджера.")
                return

            # Если дошли сюда — нужно показать каталог.
            if not path:
                path = "/"
            if fs_is_blocked_path(path):
                await edit("⛔ Этот путь заблокирован для безопасности.")
                return

            data = await asyncio.to_thread(host_ls_dir, path, FS_PAGE_LIMIT)
            if not data.get("ok"):
                await edit(f"❌ Ошибка чтения папки: {data.get('error') or data}")
                return
            entries = data.get("entries", [])
            total = data.get("total", len(entries))
            context.user_data["fs_current_dir"] = path
            clipboard = context.user_data.get("fs_clipboard_path")
            text = (
                f"📁 Каталог {fs_format_path(path)}\n\n"
                f"Найдено: `{total}` элементов."
            )
            await edit(text, fs_build_dir_keyboard(path, entries, clipboard))
        except Exception as e:
            await edit(f"❌ Ошибка файлового менеджера: `{e}`")
        return
        # end fs handler

    # Раздел "Приложения" (callback data начинается с app_)
    if d == "apps_back" or d.startswith("app_"):
        try:
            if d == "apps_back":
                await edit("\U0001F4F1 *\u041f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u044f*\n\n\u0412\u044b\u0431\u0435\u0440\u0438\u0442\u0435 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0435:", apps_kb())
            elif d == "app_tgvideo":
                await edit("\U0001F3AC *TG-VIDEO*\n\n\u0423\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u0435\u0440\u0432\u0438\u0441\u043e\u043c TG-VIDEO: \u0441\u0442\u0430\u0442\u0443\u0441, \u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a\u0438, \u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438, \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u044b\u0435 \u043a\u043e\u043f\u0438\u0438 \u0438 \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u043b\u0443\u0436\u0431\u043e\u0439.", tgv_menu_kb())
            elif d.startswith("appinfo_"):
                _aid = d[len("appinfo_"):]
                _app = apps_registry.APP_BY_ID.get(_aid)
                if not _app:
                    await edit("\u274c \u041f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0435 \u043d\u0435 \u043d\u0430\u0439\u0434\u0435\u043d\u043e.", apps_kb())
                else:
                    _statuses = await apps_live_status()
                    await edit(apps_registry.app_card_text(_app, _statuses.get(_aid)), apps_kb())
        except Exception as e:
            await edit("\u274c \u041e\u0448\u0438\u0431\u043a\u0430 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0439: `" + str(e) + "`")
        return


    # TG-VIDEO раздел
    if d.startswith("tgv_"):
        try:
            if d == "tgv_menu":
                await edit("🎬 *TG-VIDEO*\n\nВыберите действие:", tgv_menu_kb())
            elif d == "tgv_status":
                await edit(await asyncio.to_thread(tgv_status_text),
                           [[InlineKeyboardButton("🔄 Обновить", callback_data="tgv_status"),
                             InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")]])
            elif d == "tgv_queue":
                await edit(await asyncio.to_thread(tgv_queue_text), tgv_queue_kb())
            elif d == "tgv_queue_pause":
                ok = await asyncio.to_thread(tgv_queue_set_paused, True)
                await q.answer("⏸ Очередь поставлена на паузу" if ok
                               else "❌ Не удалось поставить паузу", show_alert=True)
                await edit(await asyncio.to_thread(tgv_queue_text), tgv_queue_kb())
            elif d == "tgv_queue_resume":
                ok = await asyncio.to_thread(tgv_queue_set_paused, False)
                await q.answer("▶️ Очередь продолжена" if ok
                               else "❌ Не удалось продолжить очередь", show_alert=True)
                await edit(await asyncio.to_thread(tgv_queue_text), tgv_queue_kb())
            elif d == "tgv_hist_all":
                await edit(await asyncio.to_thread(tgv_history_text, "all"), tgv_history_kb())
            elif d == "tgv_hist_err":
                await edit(await asyncio.to_thread(tgv_history_text, "err"), tgv_history_kb())
            elif d == "tgv_hist_ok":
                await edit(await asyncio.to_thread(tgv_history_text, "ok"), tgv_history_kb())
            elif d == "tgv_hist_sys":
                await edit(await asyncio.to_thread(tgv_history_text, "sys"), tgv_history_kb())
            elif d == "tgv_monitor":
                await edit(await asyncio.to_thread(tgv_monitor_text),
                           [[InlineKeyboardButton("🔄 Обновить", callback_data="tgv_monitor"),
                             InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")],
                            [InlineKeyboardButton("🔗 Mini App", url=TGV_PUBLIC_URL)]])
            elif d == "tgv_src":
                _TGV_VIEW[chat_id] = ("top",)
                text, top = await asyncio.to_thread(tgv_sources_data)
                await edit(text, tgv_sources_kb(top))
            elif d == "tgv_sfl" or d.startswith("tgv_sf_"):
                # P3 3.5.5: полный список источников (пагинация/сортировка/фильтр)
                sort, filt, page = "a", "all", 1
                if d.startswith("tgv_sf_"):
                    parts = d.split("_")
                    if len(parts) == 5 and parts[2] in ("a", "n") \
                            and parts[3] in ("all", "act", "pau"):
                        try:
                            sort, filt, page = parts[2], parts[3], max(1, int(parts[4]))
                        except ValueError:
                            pass
                items = await asyncio.to_thread(tgv_sources_all)
                p_items, total, pages, page = tgv_sources_page(items, sort, filt, page)
                _TGV_VIEW[chat_id] = ("full", sort, filt, page)
                await edit(tgv_sources_full_text(p_items, page, pages, sort, filt, total),
                           tgv_sources_full_kb(p_items, page, pages, sort, filt))
            elif d.startswith("tgv_srp_"):
                # «Пауза» для источника -> меню выбора срока (P2 3.5.5)
                try:
                    sid = int(d.rsplit("_", 1)[1])
                except ValueError:
                    await q.answer("❌ Некорректный идентификатор источника", show_alert=True)
                    return
                name = await asyncio.to_thread(tgv_source_name, sid)
                await edit(f"⏸ *Пауза: {name}*\n\nВыберите продолжительность:",
                           tgv_pause_duration_kb(sid))
            elif d.startswith("tgv_spd_"):
                # Пауза с сроком: tgv_spd_{id}_{code} (code: 1h/6h/12h/24h/inf)
                try:
                    _p, sid_s, code = d.rsplit("_", 2)
                    sid = int(sid_s)
                    secs = TGV_PAUSE_SECONDS[code]
                except (ValueError, KeyError):
                    await q.answer("❌ Некорректный запрос паузы", show_alert=True)
                    return
                until = None if secs is None else time.time() + secs
                name = await asyncio.to_thread(tgv_source_name, sid)
                ok = await asyncio.to_thread(tgv_source_set_paused, sid, True, until)
                if ok:
                    await q.answer("⏸ Пауза установлена")
                    await refresh_tgv_view(tgv_pause_confirm_text(name, until))
                else:
                    await q.answer("❌ Не удалось установить паузу", show_alert=True)
                    await edit(f"⏸ *Пауза: {name}*\n\nВыберите продолжительность:",
                               tgv_pause_duration_kb(sid))
            elif d.startswith("tgv_srr_"):
                # Возобновление источника (идемпотентно: повторный resume — no-op)
                try:
                    sid = int(d.rsplit("_", 1)[1])
                except ValueError:
                    await q.answer("❌ Некорректный идентификатор источника", show_alert=True)
                    return
                name = await asyncio.to_thread(tgv_source_name, sid)
                ok = await asyncio.to_thread(tgv_source_set_paused, sid, False)
                if ok:
                    await q.answer("▶️ Источник возобновлён")
                    await refresh_tgv_view(f"▶️ *{name}*\nИсточник возобновлён.")
                else:
                    await q.answer("❌ Не удалось возобновить источник", show_alert=True)
            elif d == "tgv_cats":
                await edit(await asyncio.to_thread(tgv_categories_text),
                           [[InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")]])
            elif d == "tgv_log":
                log = await asyncio.to_thread(tgv_log_text)
                await edit("📜 *Журнал:* `tg-video.service`\n\n```\n" + log + "\n```",
                           [[InlineKeyboardButton("🔄 Обновить", callback_data="tgv_log"),
                             InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")]])
            elif d == "tgv_backup":
                await edit(await asyncio.to_thread(tgv_backup),
                           [[InlineKeyboardButton("◀️ Назад", callback_data="tgv_menu")]])
            elif d == "tgv_mtproxy":
                await edit(await asyncio.to_thread(tgv_mtproxy_text), tgv_mtproxy_kb())
            elif d == "tgv_mt_restart":
                await q.answer("\U0001F501 \u041f\u0435\u0440\u0435\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0435...", show_alert=True)
                await edit(await asyncio.to_thread(tgv_mt_restart), tgv_mtproxy_kb())
            elif d == "tgv_backups":
                await edit(await asyncio.to_thread(tgv_backups_text), tgv_backups_kb())
            elif d == "tgv_backup_now":
                await q.answer("\U0001F4BE \u0421\u043e\u0437\u0434\u0430\u043d\u0438\u0435...", show_alert=True)
                await edit(await asyncio.to_thread(tgv_backup_now), tgv_backups_kb())

            elif d == "tgv_svc":
                await edit("🛠 *Управление службой* `tg-video.service`\n\nВыберите действие:",
                           tgv_svc_kb())
            elif d == "apps_back":
                await edit("\U0001F4F1 *\u041f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u044f*\n\n\u0412\u044b\u0431\u0435\u0440\u0438\u0442\u0435 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0435:", apps_kb())
            elif d == "app_tgvideo":
                await edit("\U0001F3AC *TG-VIDEO*\n\n\u0423\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u0435\u0440\u0432\u0438\u0441\u043e\u043c TG-VIDEO: \u0441\u0442\u0430\u0442\u0443\u0441, \u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a\u0438, \u043a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438, \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u044b\u0435 \u043a\u043e\u043f\u0438\u0438 \u0438 \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u0441\u043b\u0443\u0436\u0431\u043e\u0439.", tgv_menu_kb())
            
            elif d == "tgv_svc_start":
                await asyncio.to_thread(host_run, f"sudo -n systemctl start {TGV_SERVICE}")
                await q.answer("▶️ Запуск...", show_alert=True)
                await edit(await asyncio.to_thread(tgv_status_text), tgv_svc_kb())
            elif d == "tgv_svc_stop":
                await asyncio.to_thread(host_run, f"sudo -n systemctl stop {TGV_SERVICE}")
                await q.answer("⏹ Остановка...", show_alert=True)
                await edit(await asyncio.to_thread(tgv_status_text), tgv_svc_kb())
            elif d == "tgv_svc_restart":
                await asyncio.to_thread(host_run, f"sudo -n systemctl restart {TGV_SERVICE}")
                await q.answer("🔄 Перезапуск...", show_alert=True)
                await edit(await asyncio.to_thread(tgv_status_text), tgv_svc_kb())
        except Exception as e:
            await edit(f"❌ Ошибка TG-VIDEO: `{e}`")
        return

    if d == "backup_menu":
        await edit(get_backup_menu_text(), get_backup_menu_keyboard())
    elif d == "diag_menu":
        await edit(await asyncio.to_thread(diagnostics_text), [[InlineKeyboardButton("🔄 Обновить", callback_data="diag_menu")]])
    elif d == "audit_menu":
        rows = await asyncio.to_thread(read_audit_tail, 40)
        if not rows:
            txt = "🧾 *Аудит*\n\nЛог пуст."
        else:
            tail = [f"`{r.get('ts')}` uid={r.get('user_id')} {r.get('action')} [{r.get('status')}]" for r in rows[-20:]]
            txt = "🧾 *Аудит (последние записи)*\n\n" + "\n".join(tail)
        await edit(txt, [[InlineKeyboardButton("📤 Экспорт", callback_data="audit_export"), InlineKeyboardButton("🔄 Обновить", callback_data="audit_menu")]])
    elif d == "audit_export":
        txt = await asyncio.to_thread(export_audit_text, max_lines=500)
        ensure_data_dir()
        export_path = os.path.join(DATA_DIR, f"audit-export-{datetime.now().strftime('%Y%m%d-%H%M%S')}.log")
        with open(export_path, "w", encoding="utf-8") as f:
            f.write(txt)
        with open(export_path, "rb") as f:
            await q.message.reply_document(document=f, filename=os.path.basename(export_path))
        await edit("✅ Экспорт отправлен.", [[InlineKeyboardButton("◀️ Назад", callback_data="audit_menu")]])
    elif d == "deploy_prompt":
        await edit(
            "⚠️ *Подтверждение обновления*\n\n"
            "Проверить GitHub и установить последнюю версию из `main`?\n"
            "При ошибке будет восстановлена предыдущая версия.",
            [
                [InlineKeyboardButton("✅ Подтвердить обновление", callback_data="deploy_confirm")],
                [InlineKeyboardButton("📊 Статус", callback_data="deploy_status")],
                [InlineKeyboardButton("❌ Отмена", callback_data="deploy_cancel")],
            ],
        )

    elif d == "deploy_confirm":
        result = await asyncio.to_thread(host_run, "sudo -n systemctl start --no-block mybot-deploy.service", timeout=10)
        if result.startswith(("❌", "⏰")) or "Failed to start" in result:
            append_audit(q.from_user.id, "deploy_start", "fail", result[:300])
            await edit(
                "❌ Не удалось запустить обновление.\n"
                f"```{sanitize_codeblock(result)[:1200]}```"
            )
            return

        append_audit(q.from_user.id, "deploy_start", "ok", "systemd job requested")
        await edit(
            "⏳ *Обновление запущено.*\n\n"
            "Сборка и переключение выполняются на сервере. "
            "Результат можно проверить кнопкой ниже.",
            [[InlineKeyboardButton("📊 Проверить статус", callback_data="deploy_status")]],
        )

    elif d == "deploy_status":
        command = (
            "echo 'SERVICE'; "
            "systemctl show mybot-deploy.service "
            "-p ActiveState -p SubState -p Result; "
            "echo 'CONTAINER'; "
            "docker inspect mybot --format "
            "'Status={{.State.Status}} Image={{.Config.Image}} Restarts={{.RestartCount}}' "
            "2>&1; "
            "echo 'DEPLOYED_COMMIT'; "
            "cat /home/adelf/.local/share/mybot/deployed-commit 2>/dev/null "
            "|| echo unknown; "
            "echo 'RECENT_LOG'; "
            "journalctl -u mybot-deploy.service -n 18 --no-pager -o cat"
        )
        result = await asyncio.to_thread(host_run, command, timeout=15)
        result = truncate_long_output(
            sanitize_codeblock(result),
            max_total=2800,
            head_chars=1200,
            tail_chars=1500,
        )
        await edit(
            f"📊 *Статус обновления*\n\n```{result}```",
            [
                [InlineKeyboardButton("🔄 Обновить статус", callback_data="deploy_status")],
                [InlineKeyboardButton("❌ Закрыть", callback_data="deploy_cancel")],
            ],
        )

    elif d == "deploy_cancel":
        await edit("❌ Действие отменено.")

    elif d == "plugins_menu":
        await edit(plugin_menu_text(), plugin_menu_keyboard())
    elif d.startswith("plugin_run_"):
        pname = d[len("plugin_run_"):]
        ok, out = await asyncio.to_thread(run_plugin, pname)
        append_audit(q.from_user.id, f"plugin:{pname}", "ok" if ok else "fail", out[:300])
        await edit(
            f"🧩 *Плагин:* `{pname}`\n\n```\n{out}\n```",
            [[InlineKeyboardButton("◀️ Назад", callback_data="plugins_menu")]],
        )
    elif d == "backup_run_now":
        await edit("🗄 Делаю бэкап... это может занять время")
        r = await asyncio.to_thread(run_backup_now, paths=backup_config.get("paths"), label="manual")
        if r.get("ok"):
            append_audit(q.from_user.id, "backup_run_now", "ok", r.get("archive", ""))
            await edit(
                f"✅ Бэкап готов:\n`{r.get('archive')}`",
                get_backup_menu_keyboard(),
            )
        else:
            append_audit(q.from_user.id, "backup_run_now", "fail", str(r.get("error")))
            await edit(f"❌ Ошибка бэкапа:\n`{sanitize_codeblock(str(r.get('error'))[:1500])}`", get_backup_menu_keyboard())
    elif d == "backup_set_projects":
        backup_config["paths"] = ["/home/adelf/projects"]
        save_json_file(BACKUP_CONFIG_FILE, backup_config)
        await edit("✅ Пути бэкапа установлены: `/home/adelf/projects`", get_backup_menu_keyboard())
    elif d == "backup_verify_last":
        last = backup_config.get("last_file") or ""
        vr = await asyncio.to_thread(verify_backup_archive, last)
        if vr.get("ok"):
            await edit(f"✅ Проверка архива прошла успешно:\n`{last}`", get_backup_menu_keyboard())
        else:
            await edit(f"❌ Проверка не прошла:\n`{sanitize_codeblock(str(vr.get('error'))[:1500])}`", get_backup_menu_keyboard())
    elif d == "backup_inventory":
        # 3.9.0 §6: honest backup inventory - NOT_CONFIGURED / MISSING_ROOT /
        # UNKNOWN / EMPTY / real rows. No invented data, read-only commands.
        root = (backup_config.get("backup_root") or "").strip()
        root_exists = None
        rows = []
        probe = storage_ui.root_exists_cmd(root)
        if probe:
            out = await asyncio.to_thread(host_run, probe, 10)
            if out.strip().endswith("YES"):
                root_exists = True
            elif out.strip().endswith("NO"):
                root_exists = False
            if root_exists:
                inv_cmd = storage_ui.inventory_cmd(root)
                if inv_cmd:
                    inv_out = await asyncio.to_thread(host_run, inv_cmd, 30)
                    if not inv_out.startswith("❌") and not inv_out.startswith("⏰"):
                        rows = storage_ui.parse_inventory_output(inv_out)
        status = storage_ui.inventory_status(root, root_exists)
        text = storage_ui.render_backup_inventory(status, rows,
                                                  now_ts=int(time.time()))
        append_audit(q.from_user.id, "backup_inventory",
                     "ok" if status["status"] != "UNKNOWN" else "fail",
                     status["status"])
        await edit(text, [[InlineKeyboardButton("◀️ Бэкапы", callback_data="backup_menu")]])
    elif d == "backup_manager_status":
        # Stage E / E2: read-only статус backup-manager (platform).
        # Фиксированная команда (пользовательский ввод не конкатенируется),
        # повторная admin-проверка; экран только читает, мутаций нет.
        if not user_is_admin(q.from_user.id):
            append_audit(q.from_user.id, "backup_manager_status", "deny")
            await q.answer("Нет доступа.", show_alert=True)
            return
        await edit("⏳ Запрашиваю статус backup-manager...")
        out = await asyncio.to_thread(host_run, backup_status.status_command(),
                                      backup_status.BM_TIMEOUT_SEC)
        result = backup_status.parse_status_output(out)
        text = backup_status.render_status(result)
        append_audit(q.from_user.id, "backup_manager_status",
                     "ok" if result["state"] in ("OK", "WARNING") else "fail",
                     result["state"])
        await edit(text, [[InlineKeyboardButton("◀️ Бэкапы", callback_data="backup_menu")]])
    elif d == "backup_dirs":
        # 3.9.0 §6: directory sizes over the FIXED allowlist only - never an
        # unbounded FS scan. du is bounded by depth/filesystem and a timeout.
        cmd = storage_ui.dir_usage_cmd(list(storage_ui.DIR_USAGE_ALLOWLIST))
        if not cmd:
            await edit(storage_ui.render_dir_usage([], error="allowlist пуст"),
                       [[InlineKeyboardButton("◀️ Бэкапы", callback_data="backup_menu")]])
        else:
            await edit("📊 Считаю размеры каталогов...")
            out = await asyncio.to_thread(host_run, cmd, storage_ui.DU_MAX_SECONDS)
            if out.startswith("❌") or out.startswith("⏰"):
                text = storage_ui.render_dir_usage([], error=out.strip()[:80])
            else:
                text = storage_ui.render_dir_usage(storage_ui.parse_du_output(out))
            append_audit(q.from_user.id, "backup_dirs", "ok", "")
            await edit(text, [[InlineKeyboardButton("◀️ Бэкапы", callback_data="backup_menu")]])
    elif d == "backup_set_paths_prompt":
        context.user_data["backup_paths_pending"] = True
        await edit(
            "✏️ Введите пути через запятую.\nПример:\n`/home/adelf/projects,/etc/nginx`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="backup_menu")]],
        )
    elif d == "backup_set_retention_prompt":
        context.user_data["backup_retention_pending"] = True
        await edit(
            "♻️ Введите retention (дни), например `14`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="backup_menu")]],
        )

    elif d == "autoheal_menu":
        await edit(get_autoheal_text(), get_autoheal_keyboard())
    elif d == "autoheal_toggle_global":
        autoheal_config["enabled"] = not autoheal_config.get("enabled", True)
        save_json_file(AUTOHEAL_CONFIG_FILE, autoheal_config)
        await edit(get_autoheal_text(), get_autoheal_keyboard())
    elif d == "autoheal_run_check":
        alerts = await asyncio.to_thread(autoheal_tick)
        txt = "🧪 Проверка выполнена.\n" + ("\n".join(alerts) if alerts else "Проблем не найдено.")
        await edit(txt, get_autoheal_keyboard())
    elif d == "autoheal_limit_prompt":
        context.user_data["autoheal_limit_pending"] = True
        await edit(
            "🧮 Введите лимит рестартов на сервис в час (1..60):",
            [[InlineKeyboardButton("❌ Отмена", callback_data="autoheal_menu")]],
        )
    elif d.startswith("autoheal_tog_"):
        svc = d[len("autoheal_tog_"):]
        if svc in SERVICES:
            cur = bool(autoheal_config.get("services", {}).get(svc, True))
            autoheal_config["services"][svc] = not cur
            save_json_file(AUTOHEAL_CONFIG_FILE, autoheal_config)
        await edit(get_autoheal_text(), get_autoheal_keyboard())

    elif d == "sched_menu":
        await edit(scheduler_text(), scheduler_keyboard())
    elif d == "sched_new_shell":
        context.user_data["sched_pending"] = {"mode": "new_shell"}
        await edit(
            "Новая shell-задача.\nФормат:\n`name | interval_sec | command`\nПример:\n`log-clean | 900 | journalctl --vacuum-time=7d`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="sched_menu")]],
        )
    elif d == "sched_new_backup":
        context.user_data["sched_pending"] = {"mode": "new_backup"}
        await edit(
            "Новая backup-задача.\nФормат:\n`name | HH:MM | /path1,/path2`\nПример:\n`night-backup | 03:20 | /home/adelf/projects,/etc/nginx`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="sched_menu")]],
        )
    elif d == "sched_new_service":
        context.user_data["sched_pending"] = {"mode": "new_service"}
        await edit(
            "Новая service-задача.\nФормат:\n`name | interval_sec | service | action`\nПример:\n`restart-xray | 3600 | xray | restart`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="sched_menu")]],
        )
    elif d == "sched_new_apt":
        context.user_data["sched_pending"] = {"mode": "new_apt"}
        await edit(
            "Новая apt-задача.\nФормат:\n`name | HH:MM`\nПример:\n`apt-nightly | 04:30`",
            [[InlineKeyboardButton("❌ Отмена", callback_data="sched_menu")]],
        )
    elif d == "sched_manage_prompt":
        context.user_data["sched_pending"] = {"mode": "manage_by_id"}
        await edit(
            "Введите ID задачи для управления.",
            [[InlineKeyboardButton("❌ Отмена", callback_data="sched_menu")]],
        )
    elif d == "sched_run_due_now":
        events = await asyncio.to_thread(scheduler_tick)
        await edit("▶️ Выполнено due-задач: " + str(len(events)) + ("\n" + "\n".join(events) if events else ""), scheduler_keyboard())
    elif d.startswith("sched_toggle_"):
        tid = d[len("sched_toggle_"):]
        task = find_task(tid)
        if not task:
            await edit("❌ Task not found", scheduler_keyboard())
            return
        task["enabled"] = not task.get("enabled", True)
        if task["enabled"]:
            task["next_run_ts"] = compute_next_run(task)
        save_json_file(SCHEDULES_FILE, schedules)
        await edit(scheduler_task_detail_text(task), scheduler_task_detail_kb(tid))
    elif d.startswith("sched_run_"):
        tid = d[len("sched_run_"):]
        task = find_task(tid)
        if not task:
            await edit("❌ Task not found", scheduler_keyboard())
            return
        ok, msg = await asyncio.to_thread(execute_scheduler_task, task)
        task["last_run_ts"] = now_ts()
        task["last_status"] = ("OK: " if ok else "ERR: ") + str(msg)[:400]
        task["next_run_ts"] = compute_next_run(task)
        save_json_file(SCHEDULES_FILE, schedules)
        await edit(scheduler_task_detail_text(task), scheduler_task_detail_kb(tid))
    elif d.startswith("sched_del_"):
        tid = d[len("sched_del_"):]
        before = len(schedules)
        schedules[:] = [x for x in schedules if x.get("id") != tid]
        if len(schedules) != before:
            save_json_file(SCHEDULES_FILE, schedules)
        await edit("🗑 Удалено.", scheduler_keyboard())

    elif d == "status":
        stats = await asyncio.to_thread(get_system_stats)
        await edit(stats, [[
            InlineKeyboardButton("🔄 Обновить", callback_data="status"),
            InlineKeyboardButton("📋 Процессы", callback_data="processes")
        ]])

    elif d == "overview":
        data = await build_overview_data()
        text, _overall = overview_ui.render_overview(data)
        await edit(text, _ov_buttons(overview_ui.overview_kb_rows()))

    elif d == "ov_menu":
        await q.message.reply_text("🏠 Главное меню", reply_markup=main_kb())

    elif d == "incidents" or d.startswith("inci_ack_"):
        if d.startswith("inci_ack_"):
            # Ack is a marker, NOT a recovery: the incident stays ACTIVE
            # until the engine reports recovery (3.9.0 §7).
            try:
                iid = int(d.rsplit("_", 1)[1])
            except (ValueError, IndexError):
                iid = -1
            acked = False
            if iid > 0:
                try:
                    acked = await asyncio.to_thread(
                        get_infra_store().incident_ack, iid, int(time.time()))
                except Exception:
                    acked = False
            append_audit(q.from_user.id, "incident_ack",
                         "ok" if acked else "fail", f"id={iid}")
        try:
            _engine = get_alert_engine()
            _active = _engine.active_incidents()
            _history = _engine.incidents(limit=30)
        except Exception:
            _active, _history = [], []
        try:
            _store_rows = await asyncio.to_thread(
                get_infra_store().recent_incidents, 10)
        except Exception:
            _store_rows = []
        text = overview_ui.render_incidents(_active, _history, ALERT_RULE_LABELS,
                                            _store_rows)
        _rows = (overview_ui.incident_ack_kb_rows(
            [r["id"] for r in _store_rows if r.get("status") == "ACTIVE"])
            + overview_ui.incidents_kb_rows())
        await edit(text, _ov_buttons(_rows))

    elif d == "alerts":
        text, rows = _alerts_screen()
        await edit(text, _ov_buttons(rows))

    elif d == "alerts_maint":
        try:
            cfg = load_json_file(ALERT_CONFIG_FILE, {})
            if not isinstance(cfg, dict):
                cfg = {}
            cfg["maintenance"] = not bool(cfg.get("maintenance", False))
            _save_alert_config(cfg)
        except Exception:
            pass
        text, rows = _alerts_screen()
        await edit(text, _ov_buttons(rows))

    elif d.startswith("alerts_rule:"):
        _rid = d.split(":", 1)[1]
        try:
            engine = get_alert_engine()
            if _rid in engine.rules:
                _cur = bool(engine.rules[_rid].get("enabled", True))
                cfg = load_json_file(ALERT_CONFIG_FILE, {})
                if not isinstance(cfg, dict):
                    cfg = {}
                _rules = cfg.get("rules")
                if not isinstance(_rules, dict):
                    _rules = {}
                _ovr = _rules.get(_rid)
                if _ovr is False:
                    _ovr = {"enabled": True}
                elif _ovr is True or not isinstance(_ovr, dict):
                    _ovr = {}
                _ovr["enabled"] = not _cur
                _rules[_rid] = _ovr
                cfg["rules"] = _rules
                _save_alert_config(cfg)
        except Exception:
            pass
        text, rows = _alerts_screen()
        await edit(text, _ov_buttons(rows))

    elif d.startswith("netc:"):
        # Network Center (3.7.0): только чтение, тяжёлые пробы — по команде.
        action = d[5:] or "menu"
        kb = _netc_kb()
        cfg = await asyncio.to_thread(network_config.load_network_config, DATA_DIR)
        probe_cfg = cfg.get("probe") or {}
        if action == "check":
            snap = await asyncio.to_thread(_netc_snapshot)
            try:
                _rc, _links, servers = await asyncio.to_thread(_netc_dns_info)
            except Exception:
                servers = []
            probes = await asyncio.to_thread(
                network_diagnostics.run_probes_batch, probe_cfg, servers or None)
            dicts = [p.to_dict() for p in probes]
            if snap:
                min_ok = int((cfg.get("connectivity") or {}).get("min_https_ok", 1))
                verdict = network_diagnostics.evaluate_connectivity(
                    snap["interfaces"], snap["routes"], probes, min_https_ok=min_ok)
                text = network_ui.render_connectivity(
                    verdict.get("state"), verdict.get("detail"), dicts)
            else:
                text = network_ui.render_connectivity("UNKNOWN", None, dicts)
        elif action == "iface":
            snap = await asyncio.to_thread(_netc_snapshot)
            ui_cfg = cfg.get("ui") or {}
            text = network_ui.render_interfaces(
                snap["interfaces"] if snap else None,
                show_down_optional=bool(ui_cfg.get("show_down_optional", True)),
                max_rows=int(ui_cfg.get("max_route_rows", 30)))
        elif action == "routes":
            snap = await asyncio.to_thread(_netc_snapshot)
            text = network_ui.render_routing(
                snap["routes"] if snap else None,
                max_rows=int((cfg.get("ui") or {}).get("max_route_rows", 30)),
                rules=snap["rules"] if snap else None)
        elif action == "dns":
            try:
                _rc, _links, servers = await asyncio.to_thread(_netc_dns_info)
            except Exception:
                _rc, _links, servers = {}, [], []
            dns_only = {"dns_domains": probe_cfg.get("dns_domains", []),
                        "timeout_sec": probe_cfg.get("timeout_sec", 5.0)}
            probes = await asyncio.to_thread(
                network_diagnostics.run_probes_batch, dns_only, servers or None)
            text = network_ui.render_dns(
                nameservers=_rc.get("nameservers"), link_dns=_links,
                probes=[p.to_dict() for p in probes])
        elif action == "dnsdiag":
            # 3.9.0 DNS Diagnostics (spec §5): read-only, точные типы ошибок.
            try:
                _rc, _links, servers = await asyncio.to_thread(_netc_dns_info)
            except Exception:
                servers = []
            domains = probe_cfg.get("dns_domains") or []
            diag = await asyncio.to_thread(
                dns_probe.dns_diagnostics, domains, servers or None, 3.0)
            text = network_ui.render_dns_diag(diag)
        elif action == "ts":
            ts = await asyncio.to_thread(_netc_tailscale_safe)
            text = network_ui.render_tailscale(ts)
        elif action == "gw":
            gw_cfg = cfg.get("tailscale_gateway") or {}
            gw = await _netc_gateway_series(gw_cfg)
            await _netc_save_gateway_summary(gw, cfg)
            text = network_ui.render_gateway(gw, gw_cfg)
        elif action in ("hist1", "hist24", "hist7", "hist30"):
            # Network History (3.8.1 §6): pure reads from net_probe_series.
            _periods = {"hist1": ("1 час", 3600), "hist24": ("24 часа", 86400),
                        "hist7": ("7 дней", 7 * 86400),
                        "hist30": ("30 дней", 30 * 86400)}
            _label, _seconds = _periods[action]
            gw_cfg = cfg.get("tailscale_gateway") or {}
            peer = str(gw_cfg.get("peer") or "mysw-gw")[:64]
            store = get_net_store()
            now = int(time.time())
            ts_from = now - _seconds
            stats = await asyncio.to_thread(store.history_stats, peer, ts_from, now)
            loss_pts, rtt_pts = [], []
            if stats:
                loss_pts = await asyncio.to_thread(
                    store.downsampled, peer, ts_from, now, "loss_pct", 24)
                rtt_pts = await asyncio.to_thread(
                    store.downsampled, peer, ts_from, now, "avg_rtt_ms", 24)
            latest = await asyncio.to_thread(store.latest, peer)
            text = network_ui.render_history(stats, loss_pts, rtt_pts, _label,
                                             peer=peer, latest_row=latest, now_ts=now)
            # Show the 30d button only when older data actually exists.
            old = await asyncio.to_thread(store.history_stats, peer,
                                          now - 30 * 86400, now - 3600)
            if old is not None:
                kb = _netc_kb(show30=True)
        elif action == "diag":
            # Segment-by-segment diagnostics (3.8.1 §7). No new ping series
            # here (a series can take minutes); only the latest saved one.
            snap = await asyncio.to_thread(_netc_snapshot)
            ts = await asyncio.to_thread(_netc_tailscale_safe)
            try:
                _rc, _links, servers = await asyncio.to_thread(_netc_dns_info)
            except Exception:
                servers = []
            probes = await asyncio.to_thread(
                network_diagnostics.run_probes_batch, probe_cfg, servers or None)
            gw_cfg = cfg.get("tailscale_gateway") or {}
            peer = str(gw_cfg.get("peer") or "mysw-gw")[:64]
            gw_latest = await asyncio.to_thread(get_net_store().latest, peer)
            text = network_ui.render_diag(
                routes=snap["routes"] if snap else None,
                probes=[p.to_dict() for p in probes], ts=ts,
                gw_latest=gw_latest, gw_cfg=gw_cfg, now_ts=int(time.time()))
        elif action == "vpn":
            snap = await asyncio.to_thread(_netc_snapshot)
            ts = await asyncio.to_thread(_netc_tailscale_safe)
            text = network_ui.render_vpn(
                snap["interfaces"] if snap else None,
                ts.get("self") if ts else None)
        elif action == "cloud":
            ts = await asyncio.to_thread(_netc_tailscale_safe)
            text = network_ui.render_cloud(ts.get("peers") if ts else None)
        elif action == "net":
            snap = await asyncio.to_thread(_netc_snapshot)
            _now = time.time()
            _counters = snap.get("counters") if snap else None
            analysis = network_analytics.rates_from(
                _netc_rate_prev["counters"], _counters,
                _netc_rate_prev["ts"], _now,
                snap["interfaces"] if snap else None)
            if _counters:
                _netc_rate_prev["ts"] = _now
                _netc_rate_prev["counters"] = _counters
            text = network_analytics.render_rates(analysis)
        elif action == "topo":
            snap = await asyncio.to_thread(_netc_snapshot)
            ts = await asyncio.to_thread(_netc_tailscale_safe)
            topo = network_topology.build_topology(
                snap["interfaces"] if snap else None,
                snap["routes"] if snap else None,
                ts.get("self") if ts else None,
                ts.get("peers") if ts else None)
            text = network_topology.render_topology(topo)
        elif action == "dnet":
            nets = await asyncio.to_thread(_netc_docker_networks)
            text = network_ui.render_docker_networks(nets)
        else:
            snap = await asyncio.to_thread(_netc_snapshot)
            text = network_ui.render_menu(
                snap["interfaces"] if snap else None,
                snap["routes"] if snap else None)
        await edit(text, kb)

    elif d.startswith("hist:"):
        _parts = d.split(":")
        if len(_parts) == 3 and _parts[1] in overview_ui.METRIC_LABELS and _parts[2] in overview_ui.SPANS:
            _metric, _span = _parts[1], _parts[2]
            _ts_to = int(time.time())
            _ts_from = _ts_to - overview_ui.SPANS[_span]
            try:
                _store = get_metrics_store()
                _points = await asyncio.to_thread(_store.series, _metric, _ts_from, _ts_to)
                _stats = await asyncio.to_thread(_store.stats, _metric, _ts_from, _ts_to)
                _outages = await asyncio.to_thread(_store.outages, _ts_from, _ts_to)
            except Exception:
                _points, _stats, _outages = [], None, []
            text = overview_ui.render_history(_metric, _span, _points, _stats, _outages)
            await edit(text, _ov_buttons(overview_ui.history_kb_rows(_metric, _span)))
        else:
            await edit("Неизвестный экран истории.", _ov_buttons([("◀️ Обзор", "overview")]))

    elif d == "sysinfo":
        info = await asyncio.to_thread(host_collect_sysinfo)
        if not info.get("ok"):
            await edit(f"❌ Ошибка sysinfo: `{info.get('error') or info}`")
            return
        kernel = info.get("kernel") or "н/д"
        hostname = info.get("hostname") or "н/д"
        boot = info.get("boot") or "н/д"
        load1 = float(info.get("load1") or 0.0)
        load5 = float(info.get("load5") or 0.0)
        load15 = float(info.get("load15") or 0.0)
        cpu_phys = info.get("cpu_phys") or 0
        cpu_log = info.get("cpu_log") or 0
        ram_gb = info.get("ram_gb") or 0
        storage = await asyncio.to_thread(host_collect_system_metrics, interval_seconds=0.2)
        all_total = int(storage.get("all_disks_total_gb", 0)) if storage.get("ok") else 0
        all_used = int(storage.get("all_disks_used_gb", 0)) if storage.get("ok") else 0
        all_avail = int(storage.get("all_disks_avail_gb", 0)) if storage.get("ok") else 0
        all_pct = float(storage.get("all_disks_percent", 0.0)) if storage.get("ok") else 0.0
        wr_total = int(storage.get("writable_total_gb", 0)) if storage.get("ok") else 0
        wr_used = int(storage.get("writable_used_gb", 0)) if storage.get("ok") else 0
        wr_avail = int(storage.get("writable_avail_gb", 0)) if storage.get("ok") else 0
        wr_pct = float(storage.get("writable_percent", 0.0)) if storage.get("ok") else 0.0
        disk_devices = storage.get("disk_devices") if storage.get("ok") else []
        disks_line = ", ".join([f"{d.get('name')}:{d.get('size_gb')}ГБ" for d in (disk_devices or [])[:8]]) or "н/д"

        text = (
            f"ℹ️ *Информация о системе*\n\n"
            f"🏠 Хост: `{hostname}`\n"
            f"🐧 Ядро: `{kernel}`\n"
            f"📅 Загружен: `{boot}` (время последней загрузки ОС)\n"
            f"📊 Нагрузка (1/5/15 мин): `{load1:.2f} {load5:.2f} {load15:.2f}` (норма < {cpu_log or cpu_phys})\n"
            f"⚡️ CPU: `{cpu_phys} физ. / {cpu_log} лог.`\n"
            f"🧠 RAM: `{ram_gb} GB`\n\n"
            f"💽 Все диски (общее): `{all_used} / {all_total} ГБ` (свободно `{all_avail}`)\n"
            f"{progress_bar(all_pct)}\n"
            f"🗂 Смонтированные FS: `{wr_used} / {wr_total} ГБ` (свободно `{wr_avail}`)\n"
            f"{progress_bar(wr_pct)}\n"
            f"🧷 Диски: `{disks_line}`"
        )
        await edit(text, [[InlineKeyboardButton("🔄 Обновить", callback_data="sysinfo")]])

    elif d == "processes":
        await edit(await asyncio.to_thread(get_processes), [[
            InlineKeyboardButton("🔄 Обновить", callback_data="processes"),
            InlineKeyboardButton("◀️ Назад", callback_data="status")
        ]])

    elif d == "network":
        await edit(await asyncio.to_thread(get_network_info), [[
            InlineKeyboardButton("🔄 Обновить", callback_data="network")
        ]])

    elif d == "services":
        text, keyboard = await asyncio.to_thread(get_services)
        await edit(text, keyboard)

    elif d == "journal_menu":
        await edit(
            "🧾 Выберите сервис для логов:",
            make_journal_menu_keyboard(),
        )

    elif d.startswith("journal_"):
        svc = d[len("journal_"):]
        if svc not in SERVICES:
            await edit("❌ Неизвестный сервис.")
            return
        logs = await asyncio.to_thread(get_systemd_journal_text, svc)
        await edit(
            f"🧾 *Журнал:* `{svc}`\n\n```\n{logs}\n```",
            [
                [
                    InlineKeyboardButton("🔄 Обновить", callback_data=f"journal_{svc}"),
                    InlineKeyboardButton("◀️ Назад", callback_data="journal_menu"),
                ]
            ],
        )

    elif d == "ufw":
        text = await asyncio.to_thread(get_ufw_status_text)
        await edit(
            f"🧯 *UFW статус*\n\n```\n{text}\n```",
            [[InlineKeyboardButton("🔄 Обновить", callback_data="ufw")]],
        )

    elif d == "updates_check":
        text = await asyncio.to_thread(get_updates_check_text)
        await edit(
            "🧰 *Обновления (проверка)*\n\n" f"```\n{text}\n```",
            [
                [
                    InlineKeyboardButton("🔄 Обновить", callback_data="updates_check"),
                    InlineKeyboardButton("⬆️ Обновить пакеты", callback_data="updates_upgrade_prompt"),
                ]
            ],
        )

    elif d == "updates_upgrade_prompt":
        await edit(
            "⚠️ *Обновление пакетов* может занять время и повлиять на работу сервисов.\n\nЗапустить `apt-get full-upgrade`?",
            [
                [
                    InlineKeyboardButton("✅ Да, запустить", callback_data="updates_upgrade_yes"),
                    InlineKeyboardButton("❌ Нет", callback_data="updates_upgrade_no"),
                ]
            ],
        )

    elif d == "updates_upgrade_yes":
        context.user_data["risk_pending"] = {"action": "updates_upgrade_yes"}
        await edit("⚠️ Для подтверждения обновления введите пароль в чат следующим сообщением.")

    elif d == "updates_upgrade_no":
        await edit("❌ Обновление отменено.")
        return

    elif d.startswith("opsreq_"):
        # 3.9.0 §4/§13: request -> one-time confirm token -> explicit confirm.
        # Callback format: opsreq_<c|s>|<action>|<target>
        _refresh_ops_allowlist()
        # Callback format: opsreq_<c|s>|<action>|<target>  (kind glued to prefix)
        parts = d.split("|", 2)
        kind = parts[0][len("opsreq_"):] if len(parts) == 3 else ""
        act = parts[1] if len(parts) == 3 else ""
        target = parts[2] if len(parts) == 3 else ""
        if (kind not in ("c", "s") or act not in ("start", "stop", "restart")
                or (kind == "s" and act == "restart")):
            await q.answer("Некорректный запрос.", show_alert=True)
            return
        if kind == "s" and not UNIT_NAME_RE.fullmatch(target):
            await q.answer("Некорректная цель.", show_alert=True)
            return
        if not target:
            await q.answer("Некорректная цель.", show_alert=True)
            return
        full_action = f"container.{act}" if kind == "c" else f"service.{act}"
        try:
            token = _ACTION_REGISTRY.request(q.from_user.id, target, full_action)
        except action_registry.ActionDenied as e:
            reasons = {"not_allowed": "Действие не разрешено.",
                       "cooldown": f"Подождите {int(_ACTION_REGISTRY.remainingCooldown(target)) + 1} с.",
                       "busy": "Для этой цели уже есть ожидающее подтверждение."}
            await q.answer(reasons.get(e.reason, e.reason), show_alert=True)
            return
        await edit(
            f"⚠️ Подтвердите действие *{full_action}* для `{target}`?",
            [[
                InlineKeyboardButton("✅ Подтвердить", callback_data=f"opsconf_{token}"),
                InlineKeyboardButton("❌ Отмена", callback_data=f"opscancel|{kind}|{target}"),
            ]],
        )

    elif d.startswith("opscancel|"):
        parts = d.split("|", 2)
        if len(parts) == 3 and parts[1] in ("c", "s"):
            _ACTION_REGISTRY.release(parts[2], executed=False)
        await edit("❌ Действие отменено.")

    elif d.startswith("opsconf_"):
        token = d[8:]
        try:
            spec = _ACTION_REGISTRY.confirm(q.from_user.id, token)
        except action_registry.ActionDenied as e:
            await q.answer(f"Подтверждение отклонено: {e.reason}", show_alert=True)
            return
        target, act = spec["target"], spec["action"]
        ok, detail = False, "not_executed"
        try:
            if act.startswith("container."):
                c = await asyncio.to_thread(docker_client.containers.get, target)
                if act == "container.stop":
                    await asyncio.to_thread(c.stop)
                elif act == "container.start":
                    await asyncio.to_thread(c.start)
                elif act == "container.restart":
                    await asyncio.to_thread(c.restart)
                detail = await _ops_verify_container(target, act)
            else:
                if not UNIT_NAME_RE.fullmatch(target):
                    detail = "bad_unit_name"
                else:
                    verb = "start" if act == "service.start" else "stop"
                    await asyncio.to_thread(host_run, f"sudo -n systemctl {verb} {target}")
                    detail = await _ops_verify_service(target, act)
            ok = detail == "ok"
        except Exception as e:
            detail = f"exec_error:{type(e).__name__}"
        _ACTION_REGISTRY.release(target, executed=ok)
        append_audit(q.from_user.id, f"ops:{act}", "ok" if ok else "fail",
                     f"target={target} verified={detail}")
        emoji = "✅" if ok else "❌"
        tail = "результат проверен" if ok else f"НЕ проверено: {detail}"
        await edit(f"{emoji} `{act}` · `{target}` — {tail}")

    elif d in ("containers", "refresh_containers"):
        text, keyboard = await asyncio.to_thread(get_containers_text)
        if isinstance(keyboard, list):
            await edit(text, keyboard)

    elif d.startswith("cinfo_"):
        text, keyboard = await asyncio.to_thread(get_container_detail, d[6:])
        await edit(text, keyboard)

    # 3.9.0 §4: the old stop_/start_/restart_ ID-prefix handlers are gone;
    # all container control goes through opsreq_/opsconf_ (allowlist +
    # confirmation + verification + audit).

    elif d.startswith("logs_"):
        try:
            c = await asyncio.to_thread(docker_client.containers.get, d[5:])
            logs = (await asyncio.to_thread(c.logs, tail=60)).decode("utf-8", errors="replace")
            if not logs.strip():
                logs = "(логи пусты)"
            logs = redact_sensitive_data(logs)
            logs = truncate_long_output(logs, max_total=3500, head_chars=1600, tail_chars=1700)
            await edit(
                f"📋 *Логи: {c.name}*\n```\n{logs}\n```",
                [[
                    InlineKeyboardButton("🔄 Обновить", callback_data=f"logs_{d[5:]}"),
                    InlineKeyboardButton("◀️ Назад", callback_data=f"cinfo_{d[5:]}")
                ]]
            )
        except Exception as e:
            await q.answer(f"❌ {e}", show_alert=True)

    elif d.startswith("rep_") and d != "rep_last_shell":
        command = d[4:]
        context.user_data["last_shell_cmd"] = command
        try:
            emoji, output = await asyncio.to_thread(run_shell_command, command, timeout=30)
            await edit(
                f"{emoji} `$ {command}`\n```\n{output}\n```",
                [[InlineKeyboardButton("🔁 Повторить", callback_data="rep_last_shell")]],
            )
        except Exception as e:
            await edit(f"❌ `{e}`")

    elif d == "rep_last_shell":
        command = context.user_data.get("last_shell_cmd")
        if not command:
            await edit("Нет последней команды.")
            return
        try:
            emoji, output = await asyncio.to_thread(run_shell_command, command, timeout=30)
            await edit(
                f"{emoji} `$ {command}`\n```\n{output}\n```",
                [[InlineKeyboardButton("🔁 Повторить", callback_data="rep_last_shell")]],
            )
        except subprocess.TimeoutExpired:
            await edit("⏰ Таймаут (>30с)")
        except Exception as e:
            await edit(f"❌ `{e}`")

    elif d == "reboot":
        await edit(
            "⚠️ *Перезагрузить сервер?*\n\nВсе контейнеры будут остановлены!",
            [[
                InlineKeyboardButton("✅ Да!", callback_data="reboot_yes"),
                InlineKeyboardButton("❌ Нет", callback_data="reboot_no")
            ]]
        )

    elif d == "reboot_yes":
        context.user_data["risk_pending"] = {"action": "reboot_yes"}
        await edit("⚠️ Для подтверждения перезагрузки введите пароль в чат следующим сообщением.")

    elif d == "reboot_no":
        await edit("❌ Перезагрузка отменена.")

    elif d == "suspend_yes":
        context.user_data["risk_pending"] = {"action": "suspend_yes"}
        await edit("⚠️ Для подтверждения suspend введите пароль в чат следующим сообщением.")

    elif d == "suspend_no":
        await edit("❌ Suspend отменён.")

    else:
        # Stale or unknown button: never leave the user with a silent tap.
        await edit(
            "⚠️ *Кнопка устарела.*\n\n"
            "Это меню создано до перезапуска бота. Откройте раздел заново.",
            [
                [InlineKeyboardButton("📱 Приложения", callback_data="apps_back")],
                [InlineKeyboardButton("🏠 Главное меню", callback_data="fs_menu")],
            ],
        )

# ═══════════════════════════════════════════════════════════════
# МОНИТОРИНГ
# ═══════════════════════════════════════════════════════════════


def save_docker_event_state():
    with docker_event_lock:
        state = {
            "manual_stops": sorted(docker_manual_stops),
            "unexpected_exits": docker_unexpected_exits.copy(),
            "since": docker_event_since,
        }
    save_json_file(DOCKER_MONITOR_STATE_FILE, state)


def process_docker_event(event):
    """Учитывает намеренные остановки и самостоятельные завершения контейнеров."""
    global docker_event_since

    action = str(event.get("Action") or event.get("status") or "").lower()
    actor = event.get("Actor") or event.get("actor") or {}
    attrs = actor.get("Attributes") or {}

    container_id = actor.get("ID") or event.get("id") or event.get("ID")
    if not container_id:
        return

    name = str(attrs.get("name") or container_id[:12]).lstrip("/")
    event_time = event.get("time") or int(time.time())
    event_id = str(
        event.get("timeNano")
        or f"{event_time}:{action}:{container_id}"
    )

    with docker_event_lock:
        try:
            docker_event_since = max(
                docker_event_since, int(event_time)
            )
        except (TypeError, ValueError):
            pass

        if action in ("kill", "stop"):
            # docker stop / docker kill: намеренное действие оператора.
            docker_manual_stops.add(container_id)
            docker_unexpected_exits.pop(container_id, None)

        elif action == "die":
            # die без предшествующего kill означает самостоятельное завершение.
            if container_id not in docker_manual_stops:
                previous = docker_unexpected_exits.get(container_id)
                if not previous or previous.get("event_id") != event_id:
                    docker_unexpected_exits[container_id] = {
                        "name": name,
                        "exit_code": attrs.get("exitCode", "unknown"),
                        "oom_killed": str(attrs.get("oomKilled", "")).lower() == "true",
                        "event_id": event_id,
                        "time": int(event_time),
                        "notified": False,
                    }

        elif action in ("start", "restart", "unpause"):
            # После повторного запуска будущие аварии снова отслеживаются.
            docker_manual_stops.discard(container_id)

        elif action in ("destroy", "remove"):
            docker_manual_stops.discard(container_id)
            docker_unexpected_exits.pop(container_id, None)

    save_docker_event_state()


def docker_event_watch_loop():
    """Фоновое чтение событий Docker с автоматическим переподключением."""
    while True:
        try:
            with docker_event_lock:
                since = max(0, docker_event_since - 1)

            events = docker_client.events(
                decode=True,
                since=since,
                filters={"type": "container"},
            )

            for event in events:
                process_docker_event(event)

        except Exception as exc:
            print(f"Docker event monitor reconnect: {exc}", flush=True)
            time.sleep(3)


def start_docker_event_monitor():
    """Поднимает наблюдатель и запоминает уже остановленные контейнеры."""
    global docker_event_thread, docker_event_since

    if not docker_client:
        print("Docker event monitor unavailable: Docker client is missing.")
        return

    if docker_event_thread and docker_event_thread.is_alive():
        return

    saved = load_json_file(DOCKER_MONITOR_STATE_FILE, {})
    if not isinstance(saved, dict):
        saved = {}

    with docker_event_lock:
        docker_manual_stops.update(
            str(x) for x in saved.get("manual_stops", [])
        )
        stored_exits = saved.get("unexpected_exits", {})
        if isinstance(stored_exits, dict):
            docker_unexpected_exits.update(stored_exits)
        try:
            docker_event_since = int(saved.get("since", 0))
        except (TypeError, ValueError):
            docker_event_since = 0

        # При первой установке начинаем слушать события с текущего момента.
        if not docker_event_since:
            docker_event_since = max(0, int(time.time()) - 2)

    # Сначала запускаем поток событий, затем снимаем исходный снимок.
    docker_event_thread = threading.Thread(
        target=docker_event_watch_loop,
        name="mybot-docker-events",
        daemon=True,
    )
    docker_event_thread.start()

    try:
        containers = docker_client.containers.list(all=True)
        with docker_event_lock:
            for container in containers:
                # Старые остановленные контейнеры не считаются новыми авариями.
                if (
                    container.status != "running"
                    and container.id not in docker_unexpected_exits
                ):
                    docker_manual_stops.add(container.id)
        save_docker_event_state()
    except Exception as exc:
        print(f"Docker initial state error: {exc}", flush=True)


def docker_reconnect_loop():
    """Фоновое переподключение Docker-клиента, если он недоступен при старте."""
    global docker_client
    while docker_client is None:
        try:
            client = docker.from_env()
            client.ping()
        except Exception as exc:
            print(f"Docker reconnect failed: {exc}", flush=True)
            time.sleep(DOCKER_RECONNECT_INTERVAL)
            continue
        docker_client = client
        print("Docker client recovered.", flush=True)
        start_docker_event_monitor()


def start_docker_reconnect_monitor():
    """Запускает поток переподключения только при отсутствии Docker-клиента."""
    if docker_client is not None:
        return
    threading.Thread(
        target=docker_reconnect_loop,
        name="mybot-docker-reconnect",
        daemon=True,
    ).start()


def polling_is_healthy(application) -> bool:
    updater = getattr(application, "updater", None)
    if updater is None or not getattr(updater, "running", False):
        return False
    task = getattr(updater, "_Updater__polling_task", None)
    if task is not None and task.done():
        return False
    return True


def write_heartbeat(healthy: bool, note: str = "") -> None:
    try:
        ensure_data_dir()
        payload = {
            "ts": int(time.time()),
            "iso": datetime.now().isoformat(timespec="seconds"),
            "polling": bool(healthy),
            "note": str(note)[:200],
            "restarts": _poll_state.get("restarts", 0),
            "failures": _poll_state.get("failures", 0),
            "last_success": _poll_state.get("last_success"),
            "last_error": _poll_state.get("last_error"),
            "last_rtt_ms": _poll_state.get("last_rtt_ms"),
        }
        tmp_path = HEARTBEAT_FILE + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp_path, HEARTBEAT_FILE)
    except Exception:
        pass


async def restart_polling(app) -> bool:
    updater = getattr(app, "updater", None)
    if updater is None:
        return False
    print("watchdog: polling_watchdog_restart (polling task stopped; forcing restart)", flush=True)
    try:
        if getattr(updater, "running", False):
            await updater.stop()
    except Exception as exc:
        print("watchdog: stop failed: %s" % exc, flush=True)
    delay = 1.0
    for attempt in range(1, 6):
        await asyncio.sleep(delay)
        delay = min(30.0, delay * 2)
        try:
            await updater.start_polling(
                poll_interval=1.0,
                timeout=10,
                bootstrap_retries=-1,
                drop_pending_updates=False,
            )
        except Exception as exc:
            _poll_state["last_error"] = str(exc)[:200]
            print("watchdog: restart attempt %d/5 start failed: %s" % (attempt, exc), flush=True)
            continue
        # start_polling with bootstrap_retries=-1 returns immediately even when
        # the network/API is down, so a returned coroutine is NOT proof the bot
        # actually talks to Telegram. Verify with a real probe first; otherwise
        # a 20-minute outage would log a misleading "polling restored".
        try:
            await app.bot.get_me()
        except Exception as exc:
            _poll_state["last_error"] = str(exc)[:200]
            print("watchdog: restart attempt %d/5 started but API still unreachable: %s"
                  % (attempt, exc), flush=True)
            continue
        _poll_state["restarts"] += 1
        _poll_state["failures"] = 0
        _poll_state["last_success"] = int(time.time())
        _poll_state["unavailable_since"] = None
        _poll_state["last_retry_log"] = None
        print("watchdog: polling_recovered after restart", flush=True)
        write_heartbeat(True, "restarted")
        return True
    print("watchdog: polling NOT restored after 5 attempts, exiting for container restart", flush=True)
    write_heartbeat(False, "restart failed")
    os._exit(1)
async def poll_watchdog(context: ContextTypes.DEFAULT_TYPE) -> None:
    global _poll_restart_lock
    app = context.application
    if _poll_restart_lock is None:
        _poll_restart_lock = asyncio.Lock()
    if _poll_restart_lock.locked():
        return
    now = int(time.time())
    task_healthy = polling_is_healthy(app)

    # Reachability probe. The polling *task* can be "alive" (retrying inside
    # PTB) while the network or the API proxy is down, so a live task alone
    # does not mean the bot is receiving updates. get_me travels the same
    # proxy path as getUpdates and is the cheapest real probe.
    reachable = False
    if task_healthy:
        # Замер RTT того же пути, которым ходят все вызовы Bot API (проверка
        # через прокси). Попадает в heartbeat-файл; при деградации (>5 с) —
        # редкий лог, чтобы видно было, что задержки внешние, а не в боте.
        t0 = time.monotonic()
        try:
            await app.bot.get_me()
            rtt_ms = int((time.monotonic() - t0) * 1000)
            _poll_state["last_rtt_ms"] = rtt_ms
            reachable = True
            if rtt_ms > 5000:
                _rate_limited_log(
                    "tg_slow_rtt",
                    "[poll] Telegram API RTT деградирован: %d мс (путь через прокси)" % rtt_ms,
                    interval=300.0,
                )
        except Exception as exc:
            _poll_state["last_error"] = str(exc)[:200]
    healthy = task_healthy and reachable

    if healthy:
        _poll_state["failures"] = 0
        _poll_state["last_ok"] = now
        _poll_state["last_success"] = now
        since = _poll_state.get("unavailable_since")
        if since is not None:
            print("watchdog: polling_recovered after ~%d min" % max(0, (now - int(since)) // 60),
                  flush=True)
            _poll_state["unavailable_since"] = None
            _poll_state["last_retry_log"] = None
        write_heartbeat(True, "")
        return

    # --- Unhealthy: the task died, or the API is unreachable. ---
    _poll_state["failures"] += 1
    since = _poll_state.get("unavailable_since")
    if since is None:
        _poll_state["unavailable_since"] = now
        _poll_state["last_retry_log"] = now
        kind = "polling task stopped" if not task_healthy else "API unreachable"
        print("watchdog: polling_unavailable (%s): %s"
              % (kind, _poll_state.get("last_error") or "unknown"), flush=True)
    elif now - int(_poll_state.get("last_retry_log") or 0) >= POLL_RETRY_LOG_INTERVAL:
        print("watchdog: polling_retrying for ~%d min, %d consecutive failed probes"
              % (max(0, (now - int(since)) // 60), _poll_state["failures"]), flush=True)
        _poll_state["last_retry_log"] = now

    write_heartbeat(healthy, _poll_state.get("last_error") or "unavailable")

    if task_healthy:
        # Task is alive and keeps retrying getUpdates on its own
        # (bootstrap_retries=-1). Restarting it during a network outage does
        # not help and only churns the process, so we just observe and log.
        return
    async with _poll_restart_lock:
        if polling_is_healthy(app):
            return
        await restart_polling(app)


def start_heartbeat_watchdog() -> None:
    def loop() -> None:
        stale = 0
        while True:
            time.sleep(30)
            try:
                age = time.time() - os.path.getmtime(HEARTBEAT_FILE)
            except OSError:
                continue
            if age <= POLL_HEARTBEAT_MAX_AGE:
                stale = 0
                continue
            stale += 1
            print("watchdog: heartbeat stale for %ds" % int(age), flush=True)
            if stale >= 2:
                print("watchdog: event loop is stuck, exiting", flush=True)
                os._exit(2)

    thread = threading.Thread(target=loop, name="poll-heartbeat", daemon=True)
    thread.start()


# --- Сторож опроса Telegram -------------------------------------------------

HEARTBEAT_FILE = os.path.join(DATA_DIR, "polling_heartbeat.json")
POLL_WATCH_INTERVAL = 60
POLL_HEARTBEAT_STALE = 300
POLL_HEARTBEAT_MAX_AGE = 600
# Minimum gap between "polling_retrying" summary logs so a long outage is
# visible (every ~5 min) without spamming a line every watchdog cycle (60s).
POLL_RETRY_LOG_INTERVAL = 300
_poll_state = {"failures": 0, "restarts": 0, "last_ok": None, "last_error": None,
               "last_success": None, "unavailable_since": None, "last_retry_log": None}
_poll_restart_lock = None

async def metrics_collect_job(context):
    """Periodic metrics sampling into metrics.db (mysw_bot 3.6.0).

    Combines host metrics (single SSH call) with the running-container count.
    Missing sources are stored as NULL (skipped), never as fabricated zeros.
    """
    _JOB_REGISTRY.record_run("metrics_collect")
    try:
        m = await asyncio.to_thread(host_collect_system_metrics, 0.5)
    except Exception:
        m = None
    running = None
    try:
        if docker_client is not None:
            def _count():
                return len(docker_client.containers.list(filters={"status": "running"}))
            running = await asyncio.to_thread(_count)
    except Exception:
        running = None
    values = {}
    if isinstance(m, dict) and m.get("ok"):
        for src, dst in (
            ("cpu_percent", "cpu_percent"),
            ("ram_percent", "ram_percent"),
            ("swap_percent", "swap_percent"),
            ("temp_c", "temp_c"),
            ("disk_percent", "disk_percent"),
            ("rx_speed_bps", "net_rx_bps"),
            ("tx_speed_bps", "net_tx_bps"),
        ):
            v = m.get(src)
            if v is not None:
                try:
                    values[dst] = float(v)
                except (TypeError, ValueError):
                    pass
    if running is not None:
        values["containers_running"] = float(running)

    # --- 3.9.0: new EAV metrics into infra_samples (additive; `samples` untouched)
    ts = int(time.time())
    if isinstance(m, dict) and m.get("ok"):
        try:
            rows = _build_infra_rows(m)
            if rows:
                await asyncio.to_thread(get_infra_store().record_infra, ts, rows)
        except Exception:
            pass

    # --- 3.9.0: per-container stats into container_metrics (one cheap pass)
    if docker_client is not None:
        try:
            crows = await asyncio.to_thread(_collect_container_metric_rows)
            if crows:
                await asyncio.to_thread(get_infra_store().record_containers, ts, crows)
        except Exception:
            pass

    if not values:
        # Legacy `samples` has nothing, but new tables may still be filled.
        if not (isinstance(m, dict) and m.get("ok")) and running is None:
            return
    store = get_metrics_store()
    ok = await asyncio.to_thread(store.record, int(time.time()), values)
    _metrics_prune_counter["n"] += 1
    if _metrics_prune_counter["n"] >= 12:  # ~hourly at 300s interval
        _metrics_prune_counter["n"] = 0
        await asyncio.to_thread(store.prune)
        try:
            # Stage E / A9: retention days from ops. Settings Center
            # (default 7 = прежнее поведение; применяется при ближайшей очистке).
            _days = int(get_security_store().get_settings().get(
                "ops.infra_retention_days", 7))
            await asyncio.to_thread(get_infra_store().prune, None, _days * 86400)
        except Exception:
            pass


def _build_infra_rows(m: dict) -> list:
    """Map extended host_collect_system_metrics output to infra_samples rows.

    Row = (metric, value|None, unit, labels|None, error|None). Missing
    sources produce NO row (never a zero); failed reads carry an error.
    """
    rows = []
    for i, c in enumerate(m.get("cpu_per_core") or []):
        try:
            rows.append(("cpu_core", float(c), "%", f"core{i}", None))
        except (TypeError, ValueError):
            pass
    inode = m.get("inode_root_percent")
    if inode is not None:
        rows.append(("inode_used_percent", float(inode), "%", "/", None))
    for mnt in (m.get("mounts") or [])[:16]:
        name = str(mnt.get("mount") or "")[:64]
        if not name:
            continue
        if mnt.get("error"):
            rows.append(("disk_mount_percent", None, "%", name, str(mnt["error"])))
            continue
        pct = mnt.get("percent")
        if pct is not None:
            rows.append(("disk_mount_percent", float(pct), "%", name, None))
        ipct = mnt.get("inode_percent")
        if ipct is not None:
            rows.append(("inode_used_percent", float(ipct), "%", name, None))
    freq = m.get("cpu_freq_mhz")
    if freq is not None:
        rows.append(("cpu_freq_mhz", float(freq), "MHz", None, None))
    for z in (m.get("temps") or [])[:8]:
        t = z.get("temp_c")
        zone = str(z.get("type") or z.get("zone") or "zone")[:32]
        if t is not None:
            rows.append(("temp_zone_c", float(t), "C", zone, None))
    ram_avail = m.get("ram_available_mb")
    if ram_avail is not None:
        rows.append(("ram_available_mb", float(ram_avail), "MB", None, None))
    dur = m.get("duration_sec")
    if dur is not None:
        rows.append(("collect_duration_sec", float(dur), "s", None, None))
    # Boot-id marker: one row per boot, value NULL - presence restarts history.
    boot_id = m.get("boot_id")
    if boot_id:
        rows.append(("boot_id", None, "", str(boot_id)[:64], None))
    return rows


def _collect_container_metric_rows() -> list:
    """One stats pass over running containers -> (container, metric, value).

    Runs in a worker thread. Returns [] on any failure (honest UNKNOWN).
    """
    out = []
    try:
        containers = docker_client.containers.list(filters={"status": "running"})
    except Exception:
        return out
    for c in containers[:25]:
        name = (c.name or "?")[:64]
        try:
            st = c.stats(stream=False)
            # CPU percent from the one-shot stats block.
            cpu_pct = None
            cs = st.get("cpu_stats") or {}
            ps = st.get("precpu_stats") or {}
            ccpu = (cs.get("cpu_usage") or {}).get("total_usage") or 0
            pcpu = (ps.get("cpu_usage") or {}).get("total_usage") or 0
            csyst = (cs.get("system_cpu_usage") or 0)
            psyst = (ps.get("system_cpu_usage") or 0)
            ncpu = cs.get("online_cpus") or cs.get("cpu_usage", {}).get("percpu_usage") and \
                len(cs.get("cpu_usage", {}).get("percpu_usage") or []) or 1
            dc = ccpu - pcpu
            ds = csyst - psyst
            if dc >= 0 and ds > 0 and ncpu:
                cpu_pct = round(dc / ds * ncpu * 100.0, 1)
            if cpu_pct is not None:
                out.append((name, "cpu_percent", cpu_pct))
            mem = st.get("memory_stats") or {}
            usage = mem.get("usage")
            if usage is not None:
                out.append((name, "mem_usage_mb", round(usage / 1024 / 1024, 1)))
        except Exception:
            pass  # stats failure must not kill the batch; restart_count still counts
        try:
            attrs = c.attrs or {}
            rc = (attrs.get("RestartCount"))
            if rc is not None:
                out.append((name, "restart_count", float(rc)))
        except Exception:
            pass
    return out


async def monitor(context: ContextTypes.DEFAULT_TYPE):
    _JOB_REGISTRY.record_run("monitor")
    global alert_cooldown
    # Spec 3.8.0 §7: collection and alert-state persistence always run;
    # recipients come from authorized accounts (notify_recipients()), delivery
    # is skipped when that set is empty.
    now = datetime.now()

    def should_alert(key, minutes=30):
        last = alert_cooldown.get(key)
        if not last or (now - last).total_seconds() > minutes * 60:
            alert_cooldown[key] = now
            return True
        return False

    alerts = []
    engine = get_alert_engine()
    ts_now = int(time.time())
    engine_events = []

    metrics = await asyncio.to_thread(host_collect_system_metrics, interval_seconds=1.0)
    if metrics.get("ok"):
        # Threshold rules via alert engine: hysteresis + confirm samples +
        # cooldown. None values (no data) are skipped, never treated as 0.
        for rid, key in (("cpu", "cpu_percent"), ("ram", "ram_percent"),
                         ("temp", "temp_c"), ("disk", "disk_percent")):
            val = metrics.get(key)
            engine_events.extend(engine.evaluate(
                rid, float(val) if isinstance(val, (int, float)) else None, ts_now))

    # Docker API availability.
    engine_events.extend(engine.evaluate("docker_api", docker_client is not None, ts_now))
    # Telegram API availability from the poll watchdog probe (real get_me result).
    engine_events.extend(engine.evaluate(
        "telegram_api", _poll_state.get("unavailable_since") is None, ts_now))
    # Backup freshness (only when a backup has actually run at least once).
    _last_run = int(backup_config.get("last_run_ts") or 0)
    if _last_run > 0:
        engine_events.extend(engine.evaluate(
            "backup_staleness", ts_now - _last_run, ts_now))

    if docker_client:
        pending_docker_alerts = []
        state_changed = False
        exit_events = []

        with docker_event_lock:
            for container_id, item in docker_unexpected_exits.items():
                if item.get("notified"):
                    continue

                name = str(item.get("name") or container_id[:12])
                exit_code = item.get("exit_code", "unknown")
                details = f" (exit={exit_code})"
                if item.get("oom_killed"):
                    details += " OOM"

                msg = f"Самостоятельно завершился: {name}{details}"
                pending_docker_alerts.append(
                    f"💀 Самостоятельно завершился: `{name}`{details}"
                )
                engine.log_event("container_exit", 2, name, ts_now, "event", msg)
                # §7: per-container incident (own source, not merged with
                # other containers). Persisted outside the lock, below.
                exit_events.append({
                    "type": "alert", "rule": "container_exit", "level": 2,
                    "value": name, "ts": ts_now,
                    "source": f"container:{name[:20]}"})
                item["notified"] = True
                state_changed = True

        if state_changed:
            save_docker_event_state()
        if exit_events:
            await asyncio.to_thread(_record_incident_events, exit_events)

        alerts.extend(pending_docker_alerts)

    # Автопочинка сервисов (по конфигу).
    try:
        autoheal_events = await asyncio.to_thread(autoheal_tick)
        for ev in autoheal_events:
            if should_alert(f"ah_{ev}", 15):
                alerts.append(ev)
    except Exception as e:
        if should_alert("autoheal_err", 60):
            alerts.append(f"❌ autoheal error: `{e}`")

    # Планировщик фоновых задач.
    try:
        sch_events = await asyncio.to_thread(scheduler_tick)
        for ev in sch_events:
            if should_alert(f"sch_{ev}", 10):
                alerts.append(ev)
    except Exception as e:
        if should_alert("sched_err", 60):
            alerts.append(f"❌ scheduler error: `{e}`")

    for ev in engine_events:
        if engine.notify(ev):
            alerts.append(format_alert_event(ev))
    if engine_events:
        save_json_file(ALERT_STATE_FILE, engine.state)
        # §7: durable incident timeline (SQLite), survives restarts.
        await asyncio.to_thread(_record_incident_events, engine_events)

    if alerts:
        # Spec 3.7.1 §3: delivery targets are the explicit ADMIN_IDS
        # allowlist only; empty ADMIN_IDS => computed alerts are persisted
        # (engine state) and delivery is safely skipped.
        await send_alerts(context, alerts, callback_data="status")

# ---- Network alerts (3.7.0 Etap F, section 14) ---------------------------
# Feeds network evidence into the EXISTING Alert Engine (same evaluate/notify
# path and ALERT_STATE_FILE persistence). Read-only checks only; no config or
# network changes are ever performed here.
_netc_alert_counters_prev = None
# Re-entry guard (3.7.1 §6 item 2): if a tick outlives the 300s interval,
# the next one is skipped instead of piling up.
_netc_job_lock = asyncio.Lock()


def _netc_none_on_error(value):
    """gather(return_exceptions=True): an exception in one check degrades
    only that check to None (UNKNOWN), never kills the whole tick (§6 item 4)."""
    return None if isinstance(value, BaseException) else value


async def netc_alerts_job(context: ContextTypes.DEFAULT_TYPE):
    _JOB_REGISTRY.record_run("netc_alerts")
    global _netc_alert_counters_prev
    if _netc_job_lock.locked():
        print("[netc_alerts] previous tick still running, skipping", flush=True)
        return
    async with _netc_job_lock:
        await _netc_alerts_tick(context)


async def _netc_alerts_tick(context: ContextTypes.DEFAULT_TYPE):
    global _netc_alert_counters_prev
    # Never return early here: data collection and alert-state
    # persistence must continue even before recipients exist.
    # The notification block is a no-op with empty recipients.
    try:
        engine = get_alert_engine()
        cfg = await asyncio.to_thread(network_config.load_network_config, DATA_DIR)
        gw_cfg = cfg.get("tailscale_gateway") or {}
        # net_ts_loss thresholds follow network_config (3.8.1 §8): the
        # rule defaults are just fallbacks, the single source of truth for
        # loss thresholds is tailscale_gateway.loss_warn_pct/loss_crit_pct.
        _lrule = engine.rules.get("net_ts_loss")
        if isinstance(_lrule, dict):
            _lwarn = float(gw_cfg.get("loss_warn_pct", 20.0))
            _lcrit = float(gw_cfg.get("loss_crit_pct", 50.0))
            _lrule["warn"] = _lwarn
            _lrule["crit"] = _lcrit
            _lrule["recover"] = round(_lwarn / 2, 1)
        snap, tailscale, gw_summary = await asyncio.gather(
            asyncio.to_thread(_netc_snapshot),
            asyncio.to_thread(_netc_tailscale_safe),
            _netc_gateway_series(gw_cfg),
            return_exceptions=True,
        )
        snap = _netc_none_on_error(snap)
        tailscale = _netc_none_on_error(tailscale)
        gw_summary = _netc_none_on_error(gw_summary)
        await _netc_save_gateway_summary(gw_summary, cfg)
        try:
            _rc, _links, servers = await asyncio.to_thread(_netc_dns_info)
        except Exception:
            servers = []
        probes = await asyncio.to_thread(
            network_diagnostics.run_probes_batch,
            cfg.get("probe") or {}, servers or None)
        verdict = None
        if snap:
            min_ok = int((cfg.get("connectivity") or {}).get("min_https_ok", 1))
            verdict = network_diagnostics.evaluate_connectivity(
                snap["interfaces"], snap["routes"], probes, min_https_ok=min_ok)
        counters = (snap or {}).get("counters") or None
        obs = network_alerts.observations(
            verdict=verdict,
            probes=[pr.to_dict() for pr in probes],
            interfaces=(snap or {}).get("interfaces"),
            routes=(snap or {}).get("routes"),
            tailscale=tailscale,
            critical_cfg=cfg.get("critical") or {},
            counters_prev=_netc_alert_counters_prev,
            counters_curr=counters,
            gw_summary=gw_summary, gw_cfg=gw_cfg)
        if counters:
            _netc_alert_counters_prev = counters
        ts_now = int(time.time())
        events = []
        for rid, val in obs.items():
            events.extend(engine.evaluate(rid, val, ts_now))
        # Persist state on every tick (even with zero events) so the
        # job liveness is observable via the file mtime. Cheap.
        save_json_file(ALERT_STATE_FILE, engine.state)
        # §7: network incidents go through the SAME durable incident store.
        await asyncio.to_thread(_record_incident_events, events)
        alerts = [format_alert_event(ev) for ev in events if engine.notify(ev)]
        if not alerts:
            return
        # Spec 3.7.1 §3: ADMIN_IDS allowlist only, per-recipient isolation.
        await send_alerts(context, alerts, callback_data="netc:menu")
    except Exception as e:
        # Never let alerting crash the app; next tick retries (every 300s).
        print(f"[netc_alerts] error: {e}", flush=True)


async def acc_events_job(context):
    """Этап 5.3 §19-20: забор событий мониторинга VPS в durable outbox.

    PULL-модель: бот забирает events --since <cursor> раз в 120 с.
    Идемпотентность — детерминированный ключ на id события (повторный
    забор не дублирует доставку). Cursor двигается по каждому обработанному
    событию; нет получателей — события сохраняются (cursor стоит).
    RECOVERED выводится из last_level состояния. Никогда не роняет бота.
    """
    ops = _acc_ops()
    if ops is None:
        return
    _JOB_REGISTRY.record_run("acc_events")
    try:
        state = await asyncio.to_thread(access_center.load_state,
                                        ACC_STATE_FILE)
        res = await asyncio.to_thread(ops.events, state.get("cursor", 0))
        if not res.get("ok"):
            return
        events = res.get("events") or []
        if not events:
            return
        recipients = sorted(alert_recipients())
        if not recipients:
            return  # получателей нет — cursor не двигаем, события сохранятся
        store = get_security_store()
        for ev in events:
            if not isinstance(ev, dict):
                continue
            text = access_center.event_text(ev, state)
            if text:
                key = security_store.make_idempotency_key(
                    "acc", "ev:%s" % ev.get("id"))
                await asyncio.to_thread(store.outbox_enqueue,
                                        incident="acc_event",
                                        payload={"text": text},
                                        idempotency_key=key,
                                        recipients=recipients)
            lvl = str(ev.get("level") or "").upper()
            if lvl in ("OK", "WARN", "CRIT"):
                state["last_level"] = lvl
            try:
                state["cursor"] = max(int(state.get("cursor") or 0),
                                      int(ev.get("id") or 0))
            except (TypeError, ValueError):
                pass
        await asyncio.to_thread(access_center.save_state, ACC_STATE_FILE, state)
        await outbox_dispatch_once(context)
    except Exception as e:
        _JOB_REGISTRY.record_run("acc_events", error=type(e).__name__)
        print(f"[acc_events] error: {type(e).__name__}", flush=True)


async def post_init(application):
    await application.bot.set_my_commands([
        ("start", "Запустить бота"),
        ("status", "Статус сервера"),
        ("docker", "Docker контейнеры"),
        ("processes", "Топ процессов"),
        ("network", "Сеть"),
        ("netcenter", "Network Center"),
        ("services", "Сервисы"),
        ("journal", "Логи systemd сервисов"),
        ("ufw", "Статус UFW"),
        ("updates", "Пакетные обновления"),
        ("backup", "Бэкапы"),
        ("autoheal", "Автопочинка сервисов"),
        ("schedule", "Планировщик задач"),
        ("diag", "Самодиагностика"),
        ("audit", "Аудит лог"),
        ("plugins", "Плагины"),
        ("deploy", "Обновить бота"),
        ("logout", "Выйти из аккаунта"),
        ("terminal", "Режим терминала"),
        ("help", "Помощь"),
    ])
    start_docker_event_monitor()
    start_docker_reconnect_monitor()

# ═══════════════════════════════════════════════════════════════
# ЗАПУСК
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    load_plugins()
    worker_base_url = (
        "https://tg-bot-api-proxy.andrey05812andrey05812.workers.dev"
    )

    worker_api_key = os.environ.get("WORKER_API_KEY", "").strip()

    if (
        len(worker_api_key) != 64
        or any(ch not in "0123456789abcdefABCDEF" for ch in worker_api_key)
    ):
        raise RuntimeError(
            "WORKER_API_KEY is missing or has an invalid format"
        )

    worker_headers = {
        "X-Worker-Api-Key": worker_api_key
    }
    worker_headers["User-Agent"] = "mysw-telegram-bot/1.0"

    # Обычные запросы Bot API и работа с файлами.
    telegram_request = HTTPXRequest(
        connection_pool_size=32,
        connect_timeout=15.0,
        read_timeout=40.0,
        write_timeout=60.0,
        pool_timeout=10.0,
        media_write_timeout=120.0,
        httpx_kwargs={"headers": worker_headers},
    )

    # Отдельный HTTP-клиент для long polling.
    updates_request = HTTPXRequest(
        connection_pool_size=4,
        connect_timeout=15.0,
        read_timeout=45.0,
        write_timeout=30.0,
        pool_timeout=10.0,
        httpx_kwargs={"headers": worker_headers},
    )

    builder = (
        ApplicationBuilder()
        .token(TOKEN)
        .post_init(post_init)
        .base_url(f"{worker_base_url}/bot")
        .base_file_url(f"{worker_base_url}/file/bot")
        .request(telegram_request)
        .get_updates_request(updates_request)
    )

    app = builder.build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("status", status_handler))
    app.add_handler(CommandHandler("docker", docker_handler))
    app.add_handler(CommandHandler("processes", processes_handler))
    app.add_handler(CommandHandler("network", network_handler))
    app.add_handler(CommandHandler("netcenter", netcenter_handler))
    app.add_handler(CommandHandler("services", services_handler))
    app.add_handler(CommandHandler("journal", systemd_logs_menu_handler))
    app.add_handler(CommandHandler("ufw", ufw_handler))
    app.add_handler(CommandHandler("updates", updates_handler))
    app.add_handler(CommandHandler("backup", backup_handler))
    app.add_handler(CommandHandler("autoheal", autoheal_handler))
    app.add_handler(CommandHandler("schedule", scheduler_handler))
    app.add_handler(CommandHandler("diag", diagnostics_handler))
    app.add_handler(CommandHandler("audit", audit_handler))
    app.add_handler(CommandHandler("plugins", plugins_handler))
    app.add_handler(CommandHandler("deploy", deploy_handler))
    app.add_handler(CommandHandler("logout", logout_handler))
    app.add_handler(CommandHandler("terminal", terminal_handler))
    app.add_handler(CommandHandler("help", help_handler))
    app.add_handler(CommandHandler("tgvideo", tgvideo_handler))
    app.add_handler(CallbackQueryHandler(callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))

    app.job_queue.run_repeating(monitor, interval=120, first=30)
    # Stage E / A9: базовый цикл мониторинга из ops. Settings Center
    # (защита min 120 c через bounds); применяется при старте. netc: 300 c.
    try:
        _base_interval = int(get_security_store().get_settings().get(
            "ops.base_interval_sec", 300))
    except Exception:
        _base_interval = 300
    app.job_queue.run_repeating(metrics_collect_job, interval=_base_interval, first=60)
    app.job_queue.run_repeating(netc_alerts_job, interval=300, first=150)
    app.job_queue.run_repeating(outbox_dispatch_job, interval=30, first=20)
    # Этап 5.3: забор событий мониторинга VPS (PULL, idempotent по id события).
    app.job_queue.run_repeating(acc_events_job, interval=120, first=90)
    app.job_queue.run_repeating(
        poll_watchdog, interval=POLL_WATCH_INTERVAL, first=45
    )
    app.job_queue.run_repeating(bot_health_job, interval=30, first=25)

    # Глобальный обработчик ошибок (этап 5): вместо traceback-шквала от PTB —
    # структурированный лог с троттлингом (см. global_error_handler).
    # API PTB 22.x: Application.add_error_handler (не app.errors).
    app.add_error_handler(global_error_handler)
    write_heartbeat(True, "startup")
    start_heartbeat_watchdog()

    print("🚀 Бот запущен!")
    # Telegram может иногда недоступен при старте (NAT/сеть/таймаут).
    # При bootstrap_retries>0 PTB повторит и не завершит процесс.
    app.run_polling(drop_pending_updates=True, bootstrap_retries=-1)
