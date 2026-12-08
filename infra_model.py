"""Unified measurement model for 3.9.0 (mysw_bot).

One status vocabulary and one measurement shape shared by every center
(Server, Docker, Network, Storage, Incidents, Security, Bot Health).

Rules (spec §2):
  * NORMAL / WARNING / CRITICAL / UNKNOWN / MAINTENANCE.
  * UNKNOWN means "no data" - never NORMAL, never CRITICAL, never 0.
  * Every measurement carries the timestamp of its last SUCCESSFUL
    sample; stale data must be displayed as stale, not as fresh.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

NORMAL = "NORMAL"
WARNING = "WARNING"
CRITICAL = "CRITICAL"
UNKNOWN = "UNKNOWN"
MAINTENANCE = "MAINTENANCE"

ALL_STATUSES = (NORMAL, WARNING, CRITICAL, UNKNOWN, MAINTENANCE)

_SEVERITY = {NORMAL: 0, UNKNOWN: 1, WARNING: 2, CRITICAL: 3, MAINTENANCE: 4}

# Icons used across UIs; UNKNOWN is visually distinct from NORMAL.
ICONS = {
    NORMAL: "🟢",
    WARNING: "🟡",
    CRITICAL: "🔴",
    UNKNOWN: "⚪",
    MAINTENANCE: "🔧",
}


def classify(value: Optional[float], rule: dict | None) -> str:
    """Three-valued threshold classification for one numeric measurement.

    rule keys (alert_engine compatible): warn, crit, recover (only recover
    matters for hysteresis, single-shot classification uses warn/crit).
    None value -> UNKNOWN. Missing rule -> UNKNOWN (honest, not NORMAL).
    """
    if value is None:
        return UNKNOWN
    if not rule:
        return UNKNOWN
    warn = rule.get("warn")
    crit = rule.get("crit")
    try:
        v = float(value)
    except (TypeError, ValueError):
        return UNKNOWN
    if crit is not None and v >= float(crit):
        return CRITICAL
    if warn is not None and v >= float(warn):
        return WARNING
    return NORMAL


def worst_status(statuses) -> str:
    """Worst status wins. UNKNOWN ranks above NORMAL but below WARNING."""
    worst = NORMAL
    for s in statuses:
        if s not in _SEVERITY:
            s = UNKNOWN
        if _SEVERITY[s] > _SEVERITY[worst]:
            worst = s
    return worst


def status_icon(status: str) -> str:
    return ICONS.get(status, UNKNOWN)


@dataclass(frozen=True)
class MetricPoint:
    """One measurement in the unified format (spec §2.3)."""
    source: str            # e.g. "host", "docker", "tailscale", "bot"
    metric: str            # e.g. "cpu_percent", "inode_used_percent"
    value: Optional[float]  # None => UNKNOWN, never fabricated
    unit: str = ""
    ts: Optional[int] = None  # last successful measurement (epoch sec)
    status: str = UNKNOWN
    error: Optional[str] = None  # honest reason when value is None

    @property
    def known(self) -> bool:
        return self.value is not None and self.error is None

    def to_row(self) -> tuple:
        return (self.metric, self.value, self.unit, None, self.error)


def fmt_age(seconds: Optional[float]) -> str:
    """Human age of the last measurement; honest wording for stale data."""
    if seconds is None:
        return "нет данных"
    seconds = int(seconds)
    if seconds < 90:
        return "только что"
    if seconds < 3600:
        return f"{seconds // 60} мин назад"
    if seconds < 86400:
        return f"{seconds // 3600} ч {seconds % 3600 // 60} мин назад"
    return f"{seconds // 86400} дн назад"


def age_status(ts: Optional[int], now: Optional[float] = None,
               stale_after: float = 900.0) -> str:
    """Status of the DATA FRESHNESS itself: fresh vs stale vs unknown.

    stale_after default 15 min - two missed 300 s ticks means the collector
    is not working; UI must not present such data as current.
    """
    if ts is None:
        return UNKNOWN
    now = now if now is not None else time.time()
    age = now - ts
    if age < 0:
        age = 0
    if age > stale_after:
        return WARNING
    return NORMAL