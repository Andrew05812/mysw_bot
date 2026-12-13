"""Additive storage layer for 3.9.0 (mysw_bot).

Extends the EXISTING metrics.db with three new tables - the legacy
`samples` wide table and all pre-3.9.0 data stay untouched:

  * infra_samples(ts, metric, value, unit, labels, error)
        EAV for new server measurements: per-core CPU, inode, per-mount
        disk, frequency, temperature sources, load, boot id marker.
        value=NULL with error set means "measured but failed"; a missing
        row means "never measured". Neither is a zero.
  * container_metrics(ts, container, metric, value)
        Per-container CPU/RAM/uptime/restarts/health flags.
  * incidents(id, rule, source, category, severity, first_ts, last_ts,
        status, resolved_ts, ack_ts, detail_json)
        Persistent incident timeline (spec §7). ack != recovery.

All methods are synchronous; bot.py must call them via asyncio.to_thread.
Corruption policy matches MetricsStore: quarantine and re-init - these are
derived/rebuildable tables, availability beats history.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Optional

INFRA_RETENTION_SEC = 7 * 24 * 3600      # per-core etc.: keep like samples
CONTAINER_RETENTION_SEC = 7 * 24 * 3600
INCIDENT_RETENTION_SEC = 90 * 24 * 3600  # audit-adjacent, keep longer
_INFRA_MAX_ROWS = 500_000
_CONTAINER_MAX_ROWS = 200_000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS infra_samples (
    ts INTEGER NOT NULL,
    metric TEXT NOT NULL,
    value REAL,
    unit TEXT,
    labels TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_infra_metric_ts ON infra_samples(metric, labels, ts);
CREATE INDEX IF NOT EXISTS idx_infra_ts ON infra_samples(ts);
CREATE TABLE IF NOT EXISTS container_metrics (
    ts INTEGER NOT NULL,
    container TEXT NOT NULL,
    metric TEXT NOT NULL,
    value REAL
);
CREATE INDEX IF NOT EXISTS idx_cmetrics_container_ts ON container_metrics(container, metric, ts);
CREATE INDEX IF NOT EXISTS idx_cmetrics_ts ON container_metrics(ts);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'alert_engine',
    category TEXT NOT NULL DEFAULT 'system',
    severity TEXT NOT NULL DEFAULT 'WARNING',
    first_ts INTEGER NOT NULL,
    last_ts INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    resolved_ts INTEGER,
    ack_ts INTEGER,
    detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, last_ts);
CREATE INDEX IF NOT EXISTS idx_incidents_rule ON incidents(rule, status);
"""


class InfraStore:
    def __init__(self, path: str):
        self.path = path
        self._ensure_schema()

    # ---- internals -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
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
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.exists(self.path + suffix):
                    os.replace(self.path + suffix,
                               f"{self.path}.corrupt-{int(time.time())}{suffix}")
            except OSError:
                pass
        with self._txn() as conn:
            conn.executescript(_SCHEMA)

    # ---- infra_samples ---------------------------------------------------
    def record_infra(self, ts: int, rows: list) -> bool:
        """rows: list of (metric, value|None, unit, labels|None, error|None)."""
        if not rows:
            return False
        sql = ("INSERT INTO infra_samples (ts, metric, value, unit, labels, error) "
               "VALUES (?, ?, ?, ?, ?, ?)")
        try:
            with self._txn() as conn:
                conn.executemany(sql, [(ts, *r) for r in rows])
            return True
        except sqlite3.DatabaseError:
            return False

    def latest_infra(self, metric: str, labels: str | None = None) -> Optional[dict]:
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT ts, value, unit, error FROM infra_samples "
                    "WHERE metric=? AND (labels IS ? OR labels=?) "
                    "ORDER BY ts DESC LIMIT 1",
                    (metric, labels, labels)).fetchone()
        except sqlite3.DatabaseError:
            return None
        if not row:
            return None
        return {"ts": row[0], "value": row[1], "unit": row[2], "error": row[3]}

    def infra_series(self, metric: str, labels: str | None, ts_from: int,
                     ts_to: int, max_points: int = 200) -> list:
        """[(ts, value)] newest-first capped, gaps honest (no fill)."""
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT ts, value FROM infra_samples "
                    "WHERE metric=? AND ((? IS NULL AND labels IS NULL) OR labels=?) "
                    "AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT ?",
                    (metric, labels, labels, ts_from, ts_to, max_points)).fetchall()
        except sqlite3.DatabaseError:
            return []
        return [(r[0], r[1]) for r in rows]

    def infra_metric_names(self) -> list:
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    "SELECT DISTINCT metric FROM infra_samples ORDER BY metric").fetchall()
        except sqlite3.DatabaseError:
            return []
        return [r[0] for r in rows]

    # ---- container_metrics -------------------------------------------------
    def record_containers(self, ts: int, rows: list) -> bool:
        """rows: list of (container, metric, value)."""
        if not rows:
            return False
        sql = "INSERT INTO container_metrics (ts, container, metric, value) VALUES (?, ?, ?, ?)"
        try:
            with self._txn() as conn:
                conn.executemany(sql, [(ts, *r) for r in rows])
            return True
        except sqlite3.DatabaseError:
            return False

    def latest_container(self, container: str, metric: str) -> Optional[dict]:
        try:
            with self._txn() as conn:
                row = conn.execute(
                    "SELECT ts, value FROM container_metrics "
                    "WHERE container=? AND metric=? ORDER BY ts DESC LIMIT 1",
                    (container, metric)).fetchone()
        except sqlite3.DatabaseError:
            return None
        return {"ts": row[0], "value": row[1]} if row else None

    # ---- incidents ---------------------------------------------------------
    @staticmethod
    def incident_event_from_engine(ev: dict) -> dict:
        """Map one alert_engine event to an incident-store event (3.9.0 §7).

        Pure function: engine levels 1/2 -> WARNING/CRITICAL, net_* rules ->
        the "network" category. Keeps the SQLite incident store fed from the
        EXISTING engine without a parallel alerting system.
        """
        rule = str(ev.get("rule") or "")
        try:
            level = "CRITICAL" if int(ev.get("level") or 1) >= 2 else "WARNING"
        except (TypeError, ValueError):
            level = "WARNING"
        return {"type": ev.get("type"), "level": level, "value": ev.get("value"),
                "ts": ev.get("ts"),
                "category": "network" if rule.startswith("net_") else "system",
                "source": str(ev.get("source") or "alert_engine")[:32]}

    def incident_upsert(self, rule: str, event: dict) -> int:
        """Persist one alert_engine event. Returns incident id.

        event keys: type(alert|recovery), level, value, ts, category,
        source, detail(dict). Alert on an existing ACTIVE incident updates
        last_ts/severity (escalation) and appends to the detail log;
        recovery flips the SAME incident to RESOLVED - it never creates a
        parallel incident and never rewrites first_ts.
        """
        now = int(event.get("ts") or time.time())
        etype = event.get("type")
        level = str(event.get("level") or "WARNING").upper()
        category = str(event.get("category") or "system")[:32]
        source = str(event.get("source") or "alert_engine")[:32]
        detail = event.get("detail") or {}
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "SELECT id, first_ts, last_ts, status, detail_json FROM incidents "
                    "WHERE rule=? AND source=? AND status='ACTIVE' "
                    "ORDER BY id DESC LIMIT 1", (rule, source))
                row = cur.fetchone()
                if etype == "recovery":
                    if row:
                        iid, _, _, _, dj = row
                        log = self._append_log(dj, event)
                        conn.execute(
                            "UPDATE incidents SET status='RESOLVED', resolved_ts=?, "
                            "last_ts=?, detail_json=? WHERE id=?",
                            (now, now, log, iid))
                        return iid
                    return -1
                # alert event
                if row:
                    iid, first_ts, last_ts, status, dj = row
                    log = self._append_log(dj, event)
                    sev = level if _sev(level) >= _sev("WARNING") else "WARNING"
                    conn.execute(
                        "UPDATE incidents SET last_ts=?, severity=?, detail_json=? WHERE id=?",
                        (now, sev, log, iid))
                    return iid
                log = self._append_log(None, event)
                cur = conn.execute(
                    "INSERT INTO incidents (rule, source, category, severity, "
                    "first_ts, last_ts, status, detail_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?)",
                    (rule, source, category, level, now, now, log))
                return int(cur.lastrowid)
        except sqlite3.DatabaseError:
            return -1

    @staticmethod
    def _append_log(detail_json: Optional[str], event: dict) -> str:
        try:
            doc = json.loads(detail_json) if detail_json else {}
        except (ValueError, TypeError):
            doc = {}
        log = doc.get("log") or []
        if len(log) >= 50:  # bounded timeline
            log = log[-49:]
        log.append({"ts": int(event.get("ts") or time.time()),
                    "type": event.get("type"),
                    "level": event.get("level"),
                    "value": event.get("value")})
        doc["log"] = log
        for k in ("value", "level", "rule_value"):
            if k in event:
                doc[k] = event[k]
        return json.dumps(doc, ensure_ascii=False)[:4000]

    def incident_ack(self, incident_id: int, now: Optional[int] = None) -> bool:
        """ack is a marker, NOT a recovery: the incident stays ACTIVE."""
        try:
            with self._txn() as conn:
                cur = conn.execute(
                    "UPDATE incidents SET ack_ts=? WHERE id=? AND status='ACTIVE'",
                    (int(now or time.time()), incident_id))
                return cur.rowcount > 0
        except sqlite3.DatabaseError:
            return False

    def active_incidents(self, limit: int = 50) -> list:
        return self._incidents_where("status='ACTIVE'", limit)

    def recent_incidents(self, limit: int = 50) -> list:
        return self._incidents_where("1", limit)

    def _incidents_where(self, where: str, limit: int) -> list:
        try:
            with self._txn() as conn:
                rows = conn.execute(
                    f"SELECT id, rule, source, category, severity, first_ts, "
                    f"last_ts, status, resolved_ts, ack_ts, detail_json "
                    f"FROM incidents WHERE {where} ORDER BY last_ts DESC LIMIT ?",
                    (limit,)).fetchall()
        except sqlite3.DatabaseError:
            return []
        out = []
        for r in rows:
            try:
                detail = json.loads(r[10]) if r[10] else {}
            except (ValueError, TypeError):
                detail = {}
            out.append({
                "id": r[0], "rule": r[1], "source": r[2], "category": r[3],
                "severity": r[4], "first_ts": r[5], "last_ts": r[6],
                "status": r[7], "resolved_ts": r[8], "ack_ts": r[9],
                "log": detail.get("log") or [],
            })
        return out

    # ---- maintenance -------------------------------------------------------
    def prune(self, now: Optional[int] = None,
              retention_sec: Optional[int] = None) -> dict:
        """Batched deletes for the three new tables; incidents keep 90 days.

        retention_sec overrides the 7-day default for infra_samples and
        container_metrics (ops.infra_retention_days, Settings Center A9).
        Incidents and security audit data are NOT affected.
        """
        now = now if now is not None else int(time.time())
        cut = now - (retention_sec if retention_sec else INFRA_RETENTION_SEC)
        deleted = {"infra": 0, "containers": 0, "incidents": 0}
        try:
            with self._txn() as conn:
                cur = conn.execute("DELETE FROM infra_samples WHERE ts < ?",
                                   (cut,))
                deleted["infra"] = max(cur.rowcount, 0)
                cur = conn.execute("DELETE FROM container_metrics WHERE ts < ?",
                                   (cut,))
                deleted["containers"] = max(cur.rowcount, 0)
                cur = conn.execute("DELETE FROM incidents WHERE last_ts < ?",
                                   (now - INCIDENT_RETENTION_SEC,))
                deleted["incidents"] = max(cur.rowcount, 0)
                total = conn.execute("SELECT COUNT(*) FROM infra_samples").fetchone()[0]
                if total > _INFRA_MAX_ROWS:
                    excess = total - _INFRA_MAX_ROWS
                    cur = conn.execute(
                        "DELETE FROM infra_samples WHERE ts IN "
                        "(SELECT ts FROM infra_samples ORDER BY ts ASC LIMIT ?)",
                        (excess,))
                    deleted["infra"] += max(cur.rowcount, 0)
                total = conn.execute("SELECT COUNT(*) FROM container_metrics").fetchone()[0]
                if total > _CONTAINER_MAX_ROWS:
                    excess = total - _CONTAINER_MAX_ROWS
                    cur = conn.execute(
                        "DELETE FROM container_metrics WHERE ts IN "
                        "(SELECT ts FROM container_metrics ORDER BY ts ASC LIMIT ?)",
                        (excess,))
                    deleted["containers"] += max(cur.rowcount, 0)
        except sqlite3.DatabaseError:
            pass
        return deleted

    def counts(self) -> dict:
        try:
            with self._txn() as conn:
                return {
                    "infra": conn.execute("SELECT COUNT(*) FROM infra_samples").fetchone()[0],
                    "containers": conn.execute("SELECT COUNT(*) FROM container_metrics").fetchone()[0],
                    "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
                }
        except sqlite3.DatabaseError:
            return {"infra": -1, "containers": -1, "incidents": -1}


def _sev(level: str) -> int:
    return {"WARNING": 1, "CRITICAL": 2}.get(str(level).upper(), 0)