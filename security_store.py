"""Security storage for mysw_bot 3.8.0 (SQLite, same file as metrics).

Design notes (spec 3.8.0 §5):
  * NO second database file: security tables live in the SAME metrics.db
    file as the metrics samples table, per the "не создавай вторую БД" rule.
    Consequence (documented limitation): quarantine of a corrupt file resets
    BOTH metrics history and security state. The BOT_ACCESS_PASSWORD env var
    acts as break-glass recovery: when password_credentials is empty after a
    reset, bootstrap_env_password() re-seeds the credential from env.
  * Password storage: hashlib.scrypt (stdlib, memory-hard). NOT plain sha256.
    Per-password random 16-byte salt, versioned parameters stored as JSON,
    constant-time comparison via hmac.compare_digest. The plaintext password
    is never stored anywhere, not even transiently in this module.
  * Brute-force state (fail streaks, block_until) is persistent: it survives
    restarts. In-memory-only blocking was the 3.7.x behaviour and is removed.
  * Notification outbox is durable: enqueue (save) happens BEFORE any send
    attempt. States: PENDING/SENDING/SENT/RETRY/FAILED/DEAD_LETTER with
    per-recipient deliveries, exponential backoff + injectable jitter.
  * Corruption recovery mirrors metrics_store: sqlite3.DatabaseError
    quarantines the file (metrics.db.corrupt-<ts>) and re-initializes.
  * All functions are synchronous and cheap; bot.py must call them via
    asyncio.to_thread so the event loop is never blocked.
  * Timestamps are wall-clock (time.time()) because block/session state must
    survive restarts; monotonic clocks do not survive restarts.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager

# ---------------------------------------------------------------------------
# Settings: defaults and safe bounds (spec §4 — UI-configurable with bounds)
# ---------------------------------------------------------------------------
# key -> (default, min, max)
SETTING_BOUNDS = {
    "max_attempts": (5, 3, 20),                    # wrong-password tries per user before block
    "block_seconds": (900, 60, 86400),             # base temporary block duration
    "block_factor": (2.0, 1.0, 5.0),               # progressive multiplier per extra failure
    "password_prompt_timeout": (120, 30, 600),     # TTL of a pending login challenge
    "session_idle_timeout": (28800, 300, 604800),  # session dies after this idle period
    "session_max_age": (604800, 3600, 2592000),    # hard session lifetime cap
    "history_retention_days": (90, 7, 365),        # attempts/audit retention
    "global_max_attempts": (30, 5, 200),           # sliding-window global limit
    "global_window_seconds": (60, 10, 3600),       # sliding-window size
    "outbox_max_attempts": (8, 1, 50),             # per-delivery retry budget
}

# Settings Center (3.9.0 Stage E / A9): operational settings under the `ops.`
# prefix. Same store and bounds pattern as SETTING_BOUNDS - no second store.
# key -> (default, min, max). ops.base_interval_sec is critical: floor 120s.
OPS_SETTING_BOUNDS = {
    "ops.base_interval_sec": (300, 120, 900),      # base monitoring cycle
    "ops.infra_retention_days": (7, 1, 90),        # metrics retention days
}

# Unified registry for get/set/reset. Backward compatible: every former
# SETTING_BOUNDS key keeps its exact behaviour.
ALL_SETTING_BOUNDS = {**SETTING_BOUNDS, **OPS_SETTING_BOUNDS}

# Hard cap for one progressive block regardless of streak length.
BLOCK_CAP_SECONDS = 86400

# ---------------------------------------------------------------------------
# Password hashing parameters (versioned; stored per credential)
# ---------------------------------------------------------------------------
SCRYPT_PARAMS = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32, "salt_len": 16}
SCRYPT_MAXMEM = 256 * 1024 * 1024

PASSWORD_MIN_LEN = 12
PASSWORD_MAX_LEN = 256

# Outbox retry schedule.
BACKOFF_BASE_SECONDS = 30.0
BACKOFF_CAP_SECONDS = 3600.0
# A delivery stuck in SENDING longer than this is reclaimed (crash recovery).
SENDING_STALE_SECONDS = 300.0

# §3.3 (ФТЗ) «Всегда оставаться в системе»: скользящая граница срока жизни
# сессии пользователя с включённой политикой. Любая активность продлевает
# сессию; 30 дней полного простоя — принудительный повторный ввод пароля.
# Это НЕ бессрочная сессия: отзыв сессий, смена пароля и блокировка аккаунта
# остаются финальными и для политики (отозванная сессия не оживляется).
PERSISTENT_SESSION_MAX_AGE = 30 * 86400

# Error categories for outbox deliveries.
CAT_RATE_LIMIT = "rate_limit"
CAT_NETWORK = "network"
CAT_CHAT = "chat"          # permanent: chat not found / user blocked the bot
CAT_UNKNOWN = "unknown"
CAT_AUTH = "auth"          # permanent: recipient logged out / session revoked (ФТЗ §3.2)

# Outbox states.
OUTBOX_PENDING = "PENDING"
OUTBOX_SENDING = "SENDING"
OUTBOX_SENT = "SENT"
OUTBOX_RETRY = "RETRY"
OUTBOX_DEAD = "DEAD_LETTER"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS security_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS password_credentials (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    algorithm TEXT NOT NULL,
    params TEXT NOT NULL,
    salt BLOB NOT NULL,
    hash BLOB NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS auth_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT,
    display_name TEXT,
    success INTEGER NOT NULL,
    reason TEXT NOT NULL,
    attempt_no INTEGER
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_user ON auth_attempts(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_ts ON auth_attempts(ts);
CREATE TABLE IF NOT EXISTS auth_guards (
    user_id INTEGER PRIMARY KEY,
    fail_streak INTEGER NOT NULL DEFAULT 0,
    blocked_until REAL NOT NULL DEFAULT 0,
    last_attempt REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    expires_at REAL NOT NULL,
    idle_timeout REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at REAL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE TABLE IF NOT EXISTS auth_policies (
    user_id INTEGER PRIMARY KEY,
    persistent INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS authorized_accounts (
    user_id INTEGER PRIMARY KEY,
    username TEXT,
    display_name TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    logins INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS notification_preferences (
    user_id INTEGER PRIMARY KEY,
    notify_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS security_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    user_id INTEGER,
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_sec_audit_ts ON security_audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_sec_audit_user ON security_audit_log(user_id, ts);
CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT NOT NULL UNIQUE,
    incident TEXT NOT NULL,
    payload TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt REAL NOT NULL DEFAULT 0,
    last_error TEXT,
    error_category TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_state ON notification_outbox(state, next_attempt);
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    outbox_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    error_category TEXT,
    next_attempt REAL NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL,
    UNIQUE(outbox_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_deliveries_state ON notification_deliveries(state, updated_at);
"""


def make_idempotency_key(incident: str, transition: str) -> str:
    """Stable key for an (incident, transition) pair so retries never duplicate."""
    return hashlib.sha256(f"{incident}|{transition}".encode("utf-8")).hexdigest()[:32]


def validate_password(password: str) -> tuple[bool, str]:
    """Policy check for passwords set through the UI. Returns (ok, reason)."""
    if not isinstance(password, str):
        return False, "некорректный ввод"
    if len(password) < PASSWORD_MIN_LEN:
        return False, f"минимальная длина — {PASSWORD_MIN_LEN} символов"
    if len(password) > PASSWORD_MAX_LEN:
        return False, f"максимальная длина — {PASSWORD_MAX_LEN} символов"
    if password.strip() != password:
        return False, "пробелы в начале или конце запрещены"
    if password.isspace():
        return False, "пароль не может состоять только из пробелов"
    return True, ""


def _derive(password: str, salt: bytes, params: dict) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=int(params["n"]),
        r=int(params["r"]),
        p=int(params["p"]),
        dklen=int(params["dklen"]),
        maxmem=SCRYPT_MAXMEM,
    )


class SecurityStore:
    def __init__(self, path: str, jitter=None):
        """jitter: callable -> float in [0, 1); None uses random. Injectable for tests."""
        self.path = path
        self._jitter = jitter
        self._corrupt_warned = set()
        self._ensure_schema()

    def close(self) -> None:
        """Connections are per-transaction, so there is nothing to release;
        the method exists for symmetry and for tests that mimic lifecycle."""
        return None

    # ---- internals -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except Exception:
            conn.close()
            raise
        return conn

    @contextmanager
    def _txn(self):
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        try:
            with self._txn() as conn:
                conn.executescript(_SCHEMA)
        except sqlite3.DatabaseError:
            self._quarantine_and_init()

    def _quarantine_and_init(self) -> None:
        # Shared file with metrics: quarantine takes the whole file with it.
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.exists(self.path + suffix):
                    os.replace(self.path + suffix,
                               f"{self.path}.corrupt-{int(time.time())}{suffix}")
            except OSError:
                pass
        try:
            with self._txn() as conn:
                conn.executescript(_SCHEMA)
        except sqlite3.DatabaseError:
            # Nothing else we can do; surface the original failure.
            raise

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        return {k: row[k] for k in row.keys()}

    # ---- settings ----------------------------------------------------------
    def get_settings(self) -> dict:
        try:
            with self._txn() as conn:
                rows = conn.execute("SELECT key, value FROM security_settings").fetchall()
        except sqlite3.DatabaseError:
            rows = []
        out = {k: v[0] for k, v in
               ((k, (d, None)) for k, (d, _, _) in ALL_SETTING_BOUNDS.items())}
        for r in rows:
            key = r[0]
            if key not in ALL_SETTING_BOUNDS:
                continue
            default, lo, hi = ALL_SETTING_BOUNDS[key]
            try:
                val = type(default)(float(r[1])) if isinstance(default, float) else int(r[1])
            except (TypeError, ValueError):
                val = default
                self._warn_corrupt_setting(key)
            out[key] = max(lo, min(hi, val))
        return out

    def set_setting(self, key: str, value, actor_id: int | None = None) -> bool:
        if key not in ALL_SETTING_BOUNDS:
            return False
        default, lo, hi = ALL_SETTING_BOUNDS[key]
        try:
            val = float(value) if isinstance(default, float) else int(value)
        except (TypeError, ValueError):
            return False
        val = max(lo, min(hi, val))
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO security_settings (key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                    (key, str(val), time.time()))
            self.audit("settings_update", "ok", user_id=actor_id,
                       detail=f"{key}={val}")
            return True
        except sqlite3.DatabaseError:
            return False

    def reset_setting(self, key: str, actor_id: int | None = None) -> bool:
        """Restore ONE setting to its default; unrelated settings untouched."""
        if key not in ALL_SETTING_BOUNDS:
            return False
        default, lo, hi = ALL_SETTING_BOUNDS[key]
        val = max(lo, min(hi, default))
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO security_settings (key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                    (key, str(val), time.time()))
            self.audit("settings_reset", "ok", user_id=actor_id, detail=key)
            return True
        except sqlite3.DatabaseError:
            return False

    def _warn_corrupt_setting(self, key: str) -> None:
        """Audit-warn once per process when a stored setting is unusable."""
        if key in self._corrupt_warned:
            return
        self._corrupt_warned.add(key)
        try:
            self.audit("settings_corrupt", "warn", detail=key)
        except Exception:
            pass

    # ---- password credential ----------------------------------------------
    def has_password(self) -> bool:
        try:
            with self._txn() as conn:
                return conn.execute(
                    "SELECT 1 FROM password_credentials WHERE id=1").fetchone() is not None
        except sqlite3.DatabaseError:
            return False

    def set_password(self, password: str, actor_id: int | None = None,
                     enforce_policy: bool = True) -> tuple[bool, str]:
        """Hash and store the password. Plaintext never leaves this call frame.

        Password rotation revokes EVERY active session (all Telegram
        accounts, including the initiator's) inside the SAME transaction as
        the credential upsert (3.8.0 security fix): there is no window where
        the new password is valid while old sessions survive, and a failed
        transaction leaves no partially-rotated state. Every client — the
        initiator included — must re-authenticate with the new password.
        """
        if enforce_policy:
            ok, reason = validate_password(password)
            if not ok:
                return False, reason
        if not password:
            return False, "пустой пароль"
        params = dict(SCRYPT_PARAMS)
        salt = os.urandom(int(params["salt_len"]))
        digest = _derive(password, salt, params)
        now = time.time()
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO password_credentials "
                    "(id, algorithm, params, salt, hash, created_at, updated_at, updated_by) "
                    "VALUES (1, 'scrypt', ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET algorithm=excluded.algorithm, "
                    "params=excluded.params, salt=excluded.salt, hash=excluded.hash, "
                    "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                    (json.dumps(params), salt, sqlite3.Binary(digest), now, now, actor_id))
                cur = conn.execute(
                    "UPDATE auth_sessions SET revoked=1, revoked_at=? "
                    "WHERE revoked=0",
                    (now,))
                revoked = max(cur.rowcount, 0)
            self.audit("password_change", "ok", user_id=actor_id,
                       detail=f"sessions_revoked={revoked}")
            return True, ""
        except sqlite3.DatabaseError:
            return False, "хранилище недоступно"

    def bootstrap_env_password(self, env_password: str) -> bool:
        """Break-glass / migration: seed credential from BOT_ACCESS_PASSWORD
        ONLY when no credential exists yet. Never overwrites an existing one.
        The env value is the owner's existing password, so no UI policy here."""
        if not env_password:
            return False
        if self.has_password():
            return False
        ok, _ = self.set_password(env_password, actor_id=None, enforce_policy=False)
        return ok

    def verify_password(self, password: str) -> bool:
        """Constant-time verification. False when no credential or bad input."""
        if not isinstance(password, str) or not password:
            return False
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT params, salt, hash FROM password_credentials WHERE id=1").fetchone()
        except sqlite3.DatabaseError:
            return False
        if row is None:
            return False
        try:
            params = json.loads(row[0])
            expected = _derive(password, bytes(row[1]), params)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return False
        return hmac.compare_digest(expected, bytes(row[2]))

    def password_meta(self) -> dict | None:
        """Diagnostics-only metadata. NEVER includes salt or hash bytes."""
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT algorithm, params, created_at, updated_at, updated_by "
                    "FROM password_credentials WHERE id=1").fetchone()
        except sqlite3.DatabaseError:
            return None
        if row is None:
            return None
        return {"algorithm": row[0], "created_at": row[2], "updated_at": row[3],
                "updated_by": row[4]}

    # ---- brute-force guards (persistent) -----------------------------------
    def check_block(self, user_id: int, now: float | None = None) -> tuple[bool, float]:
        """Returns (blocked, retry_after_seconds)."""
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT blocked_until FROM auth_guards WHERE user_id=?",
                    (user_id,)).fetchone()
        except sqlite3.DatabaseError:
            return False, 0.0
        if row and row[0] > now:
            return True, row[0] - now
        return False, 0.0

    def global_rate_ok(self, now: float | None = None) -> bool:
        """Sliding-window limit across ALL users (anti-flood, §6.4).

        Exceeding it delays checks; it never permanently locks the owner out —
        per-user blocks are separate and bounded (spec §6 DoS rule).
        """
        now = now if now is not None else time.time()
        s = self.get_settings()
        cutoff = now - s["global_window_seconds"]
        try:
            with self._txn() as conn:
                n = conn.execute(
                    "SELECT COUNT(*) FROM auth_attempts WHERE ts >= ?",
                    (cutoff,)).fetchone()[0]
        except sqlite3.DatabaseError:
            return True  # fail-open on storage errors: availability over secrecy
        return n < s["global_max_attempts"]

    def register_failure(self, user_id: int, now: float | None = None) -> dict:
        """Record a failed password check; apply progressive block when due.

        Returns {"streak": int, "blocked": bool, "block_seconds": float}.
        """
        now = now if now is not None else time.time()
        s = self.get_settings()
        with self._txn() as conn:
            row = conn.execute(
                "SELECT fail_streak, blocked_until FROM auth_guards WHERE user_id=?",
                (user_id,)).fetchone()
            streak, blocked_until = (row[0], row[1]) if row else (0, 0.0)
            streak += 1
            block_seconds = 0.0
            if streak >= s["max_attempts"]:
                excess = streak - s["max_attempts"]
                block_seconds = min(BLOCK_CAP_SECONDS,
                                    s["block_seconds"] * (s["block_factor"] ** excess))
                blocked_until = now + block_seconds
            conn.execute(
                "INSERT INTO auth_guards (user_id, fail_streak, blocked_until, last_attempt) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                "fail_streak=excluded.fail_streak, blocked_until=excluded.blocked_until, "
                "last_attempt=excluded.last_attempt",
                (user_id, streak, blocked_until, now))
        return {"streak": streak, "blocked": block_seconds > 0,
                "block_seconds": block_seconds}

    def clear_failures(self, user_id: int) -> None:
        try:
            with self._txn() as conn:
                conn.execute("DELETE FROM auth_guards WHERE user_id=?", (user_id,))
        except sqlite3.DatabaseError:
            pass

    # ---- attempts history ----------------------------------------------------
    def log_attempt(self, user_id: int, success: bool, reason: str,
                    username: str | None = None, display_name: str | None = None,
                    attempt_no: int | None = None, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO auth_attempts "
                    "(ts, user_id, username, display_name, success, reason, attempt_no) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (now, user_id, username, display_name, int(success), reason, attempt_no))
                conn.execute(
                    "INSERT OR IGNORE INTO authorized_accounts "
                    "(user_id, username, display_name, first_seen, last_seen, logins) "
                    "VALUES (?, ?, ?, ?, ?, 0)",
                    (user_id, username, display_name, now, now))
                if success:
                    conn.execute(
                        "UPDATE authorized_accounts SET username=COALESCE(?, username), "
                        "display_name=COALESCE(?, display_name), last_seen=?, logins=logins+1 "
                        "WHERE user_id=?", (username, display_name, now, user_id))
                else:
                    conn.execute(
                        "UPDATE authorized_accounts SET username=COALESCE(?, username), "
                        "display_name=COALESCE(?, display_name), last_seen=? WHERE user_id=?",
                        (username, display_name, now, user_id))
        except sqlite3.DatabaseError:
            pass  # history is best-effort; guards are the security-critical part

    def attempts_history(self, user_id: int | None = None, success: bool | None = None,
                         limit: int = 10, offset: int = 0) -> tuple[list[dict], int]:
        """Paginated attempt history. Filters: user_id, success. Never contains
        the password itself (§4)."""
        where, params = [], []
        if user_id is not None:
            where.append("user_id=?"); params.append(user_id)
        if success is not None:
            where.append("success=?"); params.append(int(success))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        try:
            with self._txn() as conn:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM auth_attempts {clause}", params).fetchone()[0]
                rows = conn.execute(
                    f"SELECT ts, user_id, username, display_name, success, reason, attempt_no "
                    f"FROM auth_attempts {clause} ORDER BY ts DESC LIMIT ? OFFSET ?",
                    params + [max(1, min(50, limit)), max(0, offset)]).fetchall()
        except sqlite3.DatabaseError:
            return [], 0
        return [self._row_to_dict(r) for r in rows], total

    # ---- sessions -------------------------------------------------------------
    def create_session(self, user_id: int, now: float | None = None) -> str:
        now = now if now is not None else time.time()
        s = self.get_settings()
        sid = secrets.token_hex(16)
        with self._txn() as conn:
            # §3.3 (ФТЗ) «Всегда оставаться в системе»: при включённой политике
            # новая сессия получает скользящий срок жизни
            # (PERSISTENT_SESSION_MAX_AGE) вместо стандартных idle/макс-границ.
            # Политика НЕ оживляет отозванные сессии — она действует только на
            # НОВЫЕ сессии, созданные после явного ввода пароля.
            persistent = bool(conn.execute(
                "SELECT 1 FROM auth_policies WHERE user_id=? AND persistent=1",
                (user_id,)).fetchone())
            max_age = PERSISTENT_SESSION_MAX_AGE if persistent else s["session_max_age"]
            idle = PERSISTENT_SESSION_MAX_AGE if persistent else s["session_idle_timeout"]
            conn.execute(
                "INSERT INTO auth_sessions "
                "(id, user_id, created_at, last_seen, expires_at, idle_timeout, revoked) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)",
                (sid, user_id, now, now, now + max_age, idle))
            # A live session implies an authorized account (§7: notify
            # recipients come from authorized_accounts). Idempotent: the
            # successful login path (log_attempt) may have registered it too.
            conn.execute(
                "INSERT OR IGNORE INTO authorized_accounts "
                "(user_id, first_seen, last_seen, logins) VALUES (?, ?, ?, 0)",
                (user_id, now, now))
            conn.execute(
                "UPDATE authorized_accounts SET last_seen=? WHERE user_id=?",
                (now, user_id))
        return sid

    def get_active_session(self, user_id: int, now: float | None = None) -> dict | None:
        """Newest non-revoked, non-expired session for user; refreshes last_seen."""
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT id, created_at, last_seen, expires_at, idle_timeout "
                    "FROM auth_sessions WHERE user_id=? AND revoked=0 "
                    "ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
                if row is None:
                    return None
                sess = self._row_to_dict(row)
                if now > sess["expires_at"]:
                    return None  # жёсткий срок финален, даже с политикой (§3.3)
                persistent = bool(conn.execute(
                    "SELECT 1 FROM auth_policies WHERE user_id=? AND persistent=1",
                    (user_id,)).fetchone())
                if persistent:
                    # §3.3 (ФТЗ): постоянная авторизация — любая активность
                    # продлевает сессию, idle-истечение не применяется.
                    # revoked=1 и жёсткий срок политикой НЕ обходятся.
                    sess["expires_at"] = now + PERSISTENT_SESSION_MAX_AGE
                    sess["idle_timeout"] = PERSISTENT_SESSION_MAX_AGE
                    conn.execute(
                        "UPDATE auth_sessions SET last_seen=?, expires_at=? WHERE id=?",
                        (now, sess["expires_at"], sess["id"]))
                    return sess
                if now - sess["last_seen"] > sess["idle_timeout"]:
                    return None
                conn.execute(
                    "UPDATE auth_sessions SET last_seen=? WHERE id=?", (now, sess["id"]))
                return sess
        except sqlite3.DatabaseError:
            return None

    def list_sessions(self, user_id: int | None = None, active_only: bool = False,
                      now: float | None = None) -> list[dict]:
        now = now if now is not None else time.time()
        where, params = [], []
        if user_id is not None:
            where.append("user_id=?"); params.append(user_id)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    f"SELECT id, user_id, created_at, last_seen, expires_at, idle_timeout, "
                    f"revoked, revoked_at FROM auth_sessions {clause} "
                    f"ORDER BY created_at DESC LIMIT 50", params).fetchall()
        except sqlite3.DatabaseError:
            return []
        out = []
        for r in rows:
            d = self._row_to_dict(r)
            d["active"] = (not d["revoked"] and now <= d["expires_at"]
                           and now - d["last_seen"] <= d["idle_timeout"])
            if active_only and not d["active"]:
                continue
            out.append(d)
        return out

    def revoke_session(self, session_id: str, actor_id: int | None = None) -> bool:
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "UPDATE auth_sessions SET revoked=1, revoked_at=? WHERE id=? AND revoked=0",
                    (time.time(), session_id))
            self.audit("session_revoke", "ok" if cur.rowcount else "not_found",
                       user_id=actor_id, detail=session_id[:8])
            return bool(cur.rowcount)
        except sqlite3.DatabaseError:
            return False

    def revoke_all_sessions(self, user_id: int | None = None,
                            actor_id: int | None = None) -> int:
        now = time.time()
        try:
            with self._txn() as conn:
                if user_id is not None:
                    cur = conn.execute(
                        "UPDATE auth_sessions SET revoked=1, revoked_at=? "
                        "WHERE user_id=? AND revoked=0", (now, user_id))
                else:
                    cur = conn.execute(
                        "UPDATE auth_sessions SET revoked=1, revoked_at=? WHERE revoked=0",
                        (now,))
            self.audit("sessions_revoke_all", "ok", user_id=actor_id,
                       detail=f"target={user_id if user_id is not None else 'all'}")
            return max(cur.rowcount, 0)
        except sqlite3.DatabaseError:
            return 0

    def user_is_authenticated(self, user_id: int, now: float | None = None) -> bool:
        """Single backend authority for admin access (§3): a live session only.
        No allowlist gating, no first-user-becomes-admin, no env fallback."""
        if user_id is None:
            return False
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT blocked FROM authorized_accounts WHERE user_id=?",
                    (user_id,)).fetchone()
            if row and row[0]:
                return False  # account-level block (owner action), separate from sessions
        except sqlite3.DatabaseError:
            return False
        return self.get_active_session(user_id, now) is not None

    # ---- accounts ---------------------------------------------------------------
    def accounts(self) -> list[dict]:
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT a.user_id, a.username, a.display_name, a.first_seen, a.last_seen, "
                    "a.logins, a.blocked, "
                    "COALESCE(p.notify_enabled, 1) AS notify_enabled "
                    "FROM authorized_accounts a "
                    "LEFT JOIN notification_preferences p ON p.user_id=a.user_id "
                    "ORDER BY a.last_seen DESC").fetchall()
        except sqlite3.DatabaseError:
            return []
        return [self._row_to_dict(r) for r in rows]

    def set_notify_enabled(self, user_id: int, enabled: bool,
                           actor_id: int | None = None) -> bool:
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO notification_preferences (user_id, notify_enabled, updated_at) "
                    "VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                    "notify_enabled=excluded.notify_enabled, updated_at=excluded.updated_at",
                    (user_id, int(bool(enabled)), time.time()))
            self.audit("notify_pref", "ok", user_id=actor_id,
                       detail=f"target={user_id} enabled={int(bool(enabled))}")
            return True
        except sqlite3.DatabaseError:
            return False

    def get_auth_policy(self, user_id: int) -> bool:
        """§3.3 (ФТЗ): включена ли политика «Всегда оставаться в системе»."""
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT persistent FROM auth_policies WHERE user_id=?",
                    (user_id,)).fetchone()
            return bool(row and row[0])
        except sqlite3.DatabaseError:
            return False

    def set_auth_policy(self, user_id: int, persistent: bool,
                        actor_id: int | None = None) -> bool:
        """§3.3 (ФТЗ): личный переключатель «Всегда оставаться в системе».
        Хранится в том же SQLite-файле — переживает рестарты и деплои
        (постоянный том данных). Аудируется. Политика действует только на срок
        НОВЫХ сессий: не даёт доступа без живой сессии, не оживляет отозванные
        сессии, не заменяет пароль, блокировку и отзыв сессий."""
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO auth_policies (user_id, persistent, updated_at) "
                    "VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                    "persistent=excluded.persistent, updated_at=excluded.updated_at",
                    (user_id, int(bool(persistent)), time.time()))
            self.audit("auth_policy", "ok", user_id=actor_id,
                       detail=f"target={user_id} persistent={int(bool(persistent))}")
            return True
        except sqlite3.DatabaseError:
            return False

    def set_account_blocked(self, user_id: int, blocked: bool,
                            actor_id: int | None = None) -> bool:
        """Account-level block by an authenticated admin. Distinct from
        brute-force temporary blocks: this one is persistent and revocable (§4:
        отзыв сессии не равен вечной блокировке аккаунта)."""
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "UPDATE authorized_accounts SET blocked=? WHERE user_id=?",
                    (int(bool(blocked)), user_id))
                if blocked:
                    conn.execute(
                        "UPDATE auth_sessions SET revoked=1, revoked_at=? "
                        "WHERE user_id=? AND revoked=0", (time.time(), user_id))
            self.audit("account_block", "ok" if cur.rowcount else "not_found",
                       user_id=actor_id, detail=f"target={user_id} blocked={int(bool(blocked))}")
            return bool(cur.rowcount)
        except sqlite3.DatabaseError:
            return False

    def notify_recipients(self, now: float | None = None) -> list[int]:
        """Незаблокированные аккаунты с включёнными уведомлениями (по умолчанию
        ВКЛ после первой авторизации), имеющие действующую авторизацию.

        §3.2 (ФТЗ): выборка получателей — по действующей авторизации, а не по
        истории входов. Аккаунт, который вышел из системы (сессии отозваны),
        с жёстко истёкшим или истёкшим по простою сессии, не получает ни новых
        уведомлений, ни поставленных в очередь — диспетчер перепроверяет этот
        список на каждом проходе. Повторный вход восстанавливает уведомления
        согласно настройкам пользователя. Постоянная политика (§3.3) НЕ
        оживляет вышедший аккаунт: она лишь продлевает срок НОВЫХ сессий,
        созданных после явного ввода пароля. §7: never ADMIN_IDS fallback,
        never unauthorized IDs."""
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT a.user_id FROM authorized_accounts a "
                    "LEFT JOIN notification_preferences p ON p.user_id=a.user_id "
                    "WHERE a.blocked=0 AND COALESCE(p.notify_enabled, 1)=1 "
                    "AND EXISTS (SELECT 1 FROM auth_sessions s "
                    "            WHERE s.user_id=a.user_id AND s.revoked=0 "
                    "              AND s.expires_at > ? "
                    "              AND s.last_seen + s.idle_timeout > ?)",
                    (now, now)).fetchall()
        except sqlite3.DatabaseError:
            return []
        return [r[0] for r in rows]

    # ---- audit -------------------------------------------------------------------
    def audit(self, action: str, result: str, user_id: int | None = None,
              detail: str = "", now: float | None = None) -> None:
        """Security audit log. NEVER record password material in detail (§4)."""
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                conn.execute(
                    "INSERT INTO security_audit_log (ts, user_id, action, result, detail) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (now, user_id, action, result, (detail or "")[:500]))
        except sqlite3.DatabaseError:
            pass

    def audit_history(self, limit: int = 20, offset: int = 0,
                      user_id: int | None = None, action: str | None = None,
                      result: str | None = None) -> tuple[list[dict], int]:
        where, params = [], []
        if user_id is not None:
            where.append("user_id=?"); params.append(user_id)
        if action:
            where.append("action=?"); params.append(action)
        if result:
            where.append("result=?"); params.append(result)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        try:
            with self._txn() as conn:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM security_audit_log {clause}", params).fetchone()[0]
                rows = conn.execute(
                    f"SELECT ts, user_id, action, result, detail FROM security_audit_log "
                    f"{clause} ORDER BY ts DESC LIMIT ? OFFSET ?",
                    params + [max(1, min(50, limit)), max(0, offset)]).fetchall()
        except sqlite3.DatabaseError:
            return [], 0
        return [self._row_to_dict(r) for r in rows], total

    # ---- outbox --------------------------------------------------------------------
    def outbox_enqueue(self, incident: str, payload: dict, idempotency_key: str,
                       recipients: list[int], now: float | None = None) -> int | None:
        """Durable save BEFORE any send attempt (§7). Returns outbox id, or
        None when the idempotency key already exists (duplicate suppressed)."""
        now = now if now is not None else time.time()
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO notification_outbox "
                    "(idempotency_key, incident, payload, state, attempts, next_attempt, "
                    "created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?)",
                    (idempotency_key, incident, json.dumps(payload, ensure_ascii=False),
                     OUTBOX_PENDING, now, now, now))
                if cur.rowcount == 0:
                    return None  # duplicate
                outbox_id = cur.lastrowid
                for uid in dict.fromkeys(recipients):  # dedupe, keep order
                    conn.execute(
                        "INSERT OR IGNORE INTO notification_deliveries "
                        "(outbox_id, user_id, state, attempts, updated_at) "
                        "VALUES (?, ?, ?, 0, ?)", (outbox_id, uid, OUTBOX_PENDING, now))
                return outbox_id
        except sqlite3.DatabaseError:
            return None

    def outbox_claim(self, now: float | None = None, limit: int = 5) -> list[dict]:
        """Take due events (PENDING/RETRY, next_attempt<=now) plus stale
        SENDING ones (crash recovery) and mark them SENDING."""
        now = now if now is not None else time.time()
        stale_before = now - SENDING_STALE_SECONDS
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT id, incident, payload, attempts, next_attempt FROM notification_outbox "
                    "WHERE (state IN ('PENDING','RETRY') AND next_attempt <= ?) "
                    "   OR (state='SENDING' AND updated_at < ?) "
                    "ORDER BY next_attempt ASC LIMIT ?", (now, stale_before, limit)).fetchall()
                ids = [r[0] for r in rows]
                if ids:
                    conn.execute(
                        f"UPDATE notification_outbox SET state='SENDING', updated_at=? "
                        f"WHERE id IN ({','.join('?' * len(ids))})", [now] + ids)
        except sqlite3.DatabaseError:
            return []
        return [{"id": r[0], "incident": r[1], "payload": json.loads(r[2]),
                 "attempts": r[3]} for r in rows]

    def outbox_deliveries(self, outbox_id: int) -> list[dict]:
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT id, user_id, state, attempts, last_error, error_category "
                    "FROM notification_deliveries WHERE outbox_id=? ORDER BY id",
                    (outbox_id,)).fetchall()
        except sqlite3.DatabaseError:
            return []
        return [self._row_to_dict(r) for r in rows]

    def outbox_record_delivery(self, outbox_id: int, delivery_id: int, ok: bool,
                               error: str = "", category: str = CAT_UNKNOWN,
                               retry_after: float | None = None,
                               now: float | None = None) -> str:
        """Record one delivery attempt; finalize the event when no work is left.

        Returns the resulting outbox state.
        """
        now = now if now is not None else time.time()
        s = self.get_settings()
        max_attempts = int(s["outbox_max_attempts"])
        with self._txn() as conn:
            drow = conn.execute(
                "SELECT attempts FROM notification_deliveries WHERE id=?",
                (delivery_id,)).fetchone()
            attempts = (drow[0] if drow else 0) + 1
            if ok:
                conn.execute(
                    "UPDATE notification_deliveries SET state='SENT', attempts=?, last_error=NULL, "
                    "error_category=NULL, updated_at=? WHERE id=?",
                    (attempts, now, delivery_id))
            else:
                # CAT_CHAT (chat not found / bot blocked by user) and CAT_AUTH
                # (recipient logged out / session revoked — ФТЗ §3.2) are
                # permanent: straight to dead letter, no retry budget spent (§7).
                dead = attempts >= max_attempts or category in (CAT_CHAT, CAT_AUTH)
                dstate = OUTBOX_DEAD if dead else OUTBOX_RETRY
                if category == CAT_RATE_LIMIT and retry_after:
                    delay = float(retry_after)
                else:
                    base = min(BACKOFF_CAP_SECONDS,
                               BACKOFF_BASE_SECONDS * (2 ** (attempts - 1)))
                    jitter = self._jitter(base) if self._jitter else 0.0
                    delay = base + jitter
                next_attempt = now + (0.0 if dead else delay)
                conn.execute(
                    "UPDATE notification_deliveries SET state=?, attempts=?, last_error=?, "
                    "error_category=?, next_attempt=?, updated_at=? WHERE id=?",
                    (dstate, attempts, (error or "")[:300], category,
                     next_attempt, now, delivery_id))
            # Recompute event state from its deliveries.
            counts = conn.execute(
                "SELECT state, COUNT(*) FROM notification_deliveries WHERE outbox_id=? "
                "GROUP BY state", (outbox_id,)).fetchall()
            c = {st: n for st, n in counts}
            total = sum(c.values())
            pending_like = c.get(OUTBOX_PENDING, 0) + c.get(OUTBOX_RETRY, 0)
            if total and pending_like == 0 and c.get(OUTBOX_SENT, 0) == total:
                new_state = OUTBOX_SENT
            elif c.get(OUTBOX_DEAD, 0):
                new_state = OUTBOX_DEAD if c.get(OUTBOX_SENT, 0) == 0 else OUTBOX_RETRY
            else:
                new_state = OUTBOX_RETRY
            next_attempt = now
            if new_state == OUTBOX_RETRY:
                due = conn.execute(
                    "SELECT MIN(next_attempt) FROM notification_deliveries "
                    "WHERE outbox_id=? AND state='RETRY'", (outbox_id,)).fetchone()[0]
                next_attempt = due or now
            conn.execute(
                "UPDATE notification_outbox SET state=?, attempts=?, next_attempt=?, "
                "last_error=?, error_category=?, updated_at=? WHERE id=?",
                (new_state, attempts, next_attempt, (error or "")[:300], category,
                 now, outbox_id))
        return new_state

    def outbox_list(self, state: str | None = None, limit: int = 20) -> list[dict]:
        clause = "WHERE state=?" if state else ""
        params = [state] if state else []
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    f"SELECT id, incident, state, attempts, next_attempt, last_error, "
                    f"error_category, created_at, updated_at FROM notification_outbox {clause} "
                    f"ORDER BY updated_at DESC LIMIT ?", params + [max(1, min(50, limit))]).fetchall()
        except sqlite3.DatabaseError:
            return []
        return [self._row_to_dict(r) for r in rows]

    def outbox_counts(self) -> dict:
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT state, COUNT(*) FROM notification_outbox GROUP BY state").fetchall()
        except sqlite3.DatabaseError:
            return {}
        return {st: n for st, n in rows}

    def outbox_retry_dead(self, outbox_id: int, actor_id: int | None = None) -> int:
        """Manual DLQ re-queue (spec §7: повторная отправка из очереди)."""
        now = time.time()
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "UPDATE notification_deliveries SET state='PENDING', attempts=0, "
                    "last_error=NULL, error_category=NULL, updated_at=? "
                    "WHERE outbox_id=? AND state='DEAD_LETTER'", (now, outbox_id))
                n = max(cur.rowcount, 0)
                if n:
                    conn.execute(
                        "UPDATE notification_outbox SET state='RETRY', next_attempt=?, "
                        "updated_at=? WHERE id=?", (now, now, outbox_id))
            if n:
                self.audit("outbox_retry", "ok", user_id=actor_id, detail=f"outbox={outbox_id}")
            return n
        except sqlite3.DatabaseError:
            return 0

    # ---- retention ------------------------------------------------------------------
    def prune(self, now: float | None = None) -> dict:
        """Time-based retention + growth caps. Returns deleted counts."""
        now = now if now is not None else time.time()
        s = self.get_settings()
        cutoff = now - s["history_retention_days"] * 86400
        deleted = {"attempts": 0, "audit": 0, "sessions": 0, "outbox": 0}
        try:
            with self._txn() as conn:
                cur = conn.execute("DELETE FROM auth_attempts WHERE ts < ?", (cutoff,))
                deleted["attempts"] = max(cur.rowcount, 0)
                cur = conn.execute("DELETE FROM security_audit_log WHERE ts < ?", (cutoff,))
                deleted["audit"] = max(cur.rowcount, 0)
                # Expired/revoked sessions older than a grace period.
                cur = conn.execute(
                    "DELETE FROM auth_sessions WHERE (revoked=1 AND revoked_at < ?) "
                    "OR expires_at < ?", (now - 86400, now - 86400))
                deleted["sessions"] = max(cur.rowcount, 0)
                # Delivered/dead outbox rows past retention.
                cur = conn.execute(
                    "DELETE FROM notification_deliveries WHERE outbox_id IN "
                    "(SELECT id FROM notification_outbox WHERE state IN ('SENT','DEAD_LETTER') "
                    "AND updated_at < ?)", (cutoff,))
                cur = conn.execute(
                    "DELETE FROM notification_outbox WHERE state IN ('SENT','DEAD_LETTER') "
                    "AND updated_at < ?", (cutoff,))
                deleted["outbox"] = max(cur.rowcount, 0)
            try:
                with self._txn() as conn:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            return deleted
        except sqlite3.DatabaseError:
            return deleted