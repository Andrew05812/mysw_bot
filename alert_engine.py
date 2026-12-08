"""Pure alerting logic for mysw_bot 3.6.0 Alert Center.

No telegram/docker imports here: bot.py feeds observations in and gets events
out. This keeps hysteresis / confirm-samples / cooldown / maintenance logic
unit-testable without any I/O.

Semantics per rule type:
  * threshold rules (cpu/ram/temp/disk): value = percent (0-100) or None.
    None means "no data" -> evaluation is skipped, state is preserved
    (UNKNOWN never flips an incident).
  * boolean rules (internet, telegram_api, docker_api, service_down):
    value = False means problem, True means healthy, None skips.
  * backup_staleness: value = age of last backup in seconds, or None.

Levels: 0 = ok, 1 = warn, 2 = crit.
  * value >= crit  -> level 2
  * value >= warn  -> level 1
  * value < recover-> level 0 (hysteresis: between recover and warn the
    previous level is kept, so flapping near a threshold cannot spam)
An incident fires only after `confirm` consecutive evaluations at the same
level >= 1. Re-alerts inside cooldown_sec are suppressed (dedup), while the
incident stays open. Recovery fires when level drops back to 0 while an
incident is open.

Maintenance mode: notifications are suppressed, but state tracking and
incident history keep working, so post-maintenance reports are accurate.
"""
from __future__ import annotations

DEFAULT_ALERT_CONFIG = {
    "maintenance": False,
    "rules": {
        "cpu":         {"enabled": True,  "warn": 85.0, "crit": 95.0, "recover": 75.0, "confirm": 2, "cooldown_sec": 1800},
        "ram":         {"enabled": True,  "warn": 85.0, "crit": 95.0, "recover": 80.0, "confirm": 2, "cooldown_sec": 1800},
        "temp":        {"enabled": True,  "warn": 75.0, "crit": 85.0, "recover": 68.0, "confirm": 2, "cooldown_sec": 1800},
        "disk":        {"enabled": True,  "warn": 85.0, "crit": 95.0, "recover": 80.0, "confirm": 2, "cooldown_sec": 3600},
        "internet":    {"enabled": True,  "confirm": 2, "cooldown_sec": 1800},
        "telegram_api": {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        "docker_api":  {"enabled": True,  "confirm": 1, "cooldown_sec": 1800},
        "backup_staleness": {"enabled": True, "max_age_sec": 90000, "cooldown_sec": 86400},
        "service_down": {"enabled": True, "confirm": 1, "cooldown_sec": 1800},
        "container_exit": {"enabled": True, "cooldown_sec": 900},
        # Network rules (3.7.0 section 14). Boolean: True = healthy.
        "net_internet":  {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        "net_dns":       {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        "net_gateway":   {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        "net_default_route": {"enabled": True, "confirm": 2, "cooldown_sec": 3600},
        "net_phys_down": {"enabled": True, "confirm": 2, "cooldown_sec": 3600},
        "net_tailscale": {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        "net_cloud_peer": {"enabled": True, "confirm": 2, "cooldown_sec": 3600},
        # 3.7.1: tailscale ping to the gateway peer. True = replies within
        # configured latency/loss thresholds; UNKNOWN observation is skipped.
        "net_ts_gateway": {"enabled": True, "confirm": 2, "cooldown_sec": 1800},
        # Numeric: value = observation, warn/crit thresholds with hysteresis.
        # 3.8.1 §8: packet-loss percent of a COMPLETE gateway ping series.
        # bot.py overrides warn/crit/recover from network_config
        # (loss_warn_pct / loss_crit_pct) at every alerts tick; confirm=2
        # means one bad series (e.g. 1 timeout out of 10) never opens an
        # incident by itself.
        "net_ts_loss": {"enabled": True, "warn": 20.0, "crit": 50.0,
                        "recover": 5.0, "confirm": 2, "cooldown_sec": 1800},
        "net_probe_failures": {"enabled": True, "warn": 1, "crit": 2,
                               "recover": 0, "confirm": 2, "cooldown_sec": 1800},
        "net_iface_errors": {"enabled": True, "warn": 50, "crit": 500,
                             "recover": 0, "confirm": 2, "cooldown_sec": 3600},
    },
}

# Rules whose observation is a health boolean (True = healthy, None = UNKNOWN).
BOOL_HEALTH_RULES = (
    "internet", "telegram_api", "docker_api", "service_down",
    "net_internet", "net_dns", "net_gateway", "net_default_route",
    "net_phys_down", "net_tailscale", "net_cloud_peer", "net_ts_gateway",
)

MAX_INCIDENTS = 200


class AlertEngine:
    def __init__(self, config: dict | None = None, state: dict | None = None):
        self.config = config if isinstance(config, dict) else {}
        self.config.setdefault("maintenance", False)
        base = {k: dict(v) for k, v in DEFAULT_ALERT_CONFIG["rules"].items()}
        for rid, overrides in (self.config.get("rules") or {}).items():
            if isinstance(overrides, dict):
                base.setdefault(rid, {}).update(overrides)
            elif overrides is False:
                base.setdefault(rid, {})["enabled"] = False
        self.rules = base
        self.state = state if isinstance(state, dict) else {}
        self.state.setdefault("rules", {})
        self.state.setdefault("incidents", [])

    # ---- internals -------------------------------------------------------
    def _rstate(self, rid: str) -> dict:
        return self.state["rules"].setdefault(
            rid, {"level": 0, "pending_level": 0, "pending_count": 0,
                  "last_alert_ts": 0, "incident_open_ts": 0})

    def _level_for(self, rule: dict, value) -> int:
        """Map a numeric observation to a level with hysteresis."""
        if value >= rule.get("crit", 101):
            return 2
        if value >= rule.get("warn", 101):
            return 1
        # <= so that rules with recover=0 (e.g. net_probe_failures, which
        # cannot go below 0) can still recover from zero observations.
        if value <= rule.get("recover", -1):
            return 0
        return None  # hysteresis band: keep current level

    # ---- public API -------------------------------------------------------
    def evaluate(self, rid: str, value, now: int) -> list[dict]:
        """Feed one observation. Returns events: [{"type": "alert"|"recovery", ...}]."""
        rule = self.rules.get(rid)
        if not rule or not rule.get("enabled", True):
            return []
        st = self._rstate(rid)

        # --- normalize observation to a target level ---
        target = None
        if rid == "backup_staleness":
            if value is None:
                return []
            max_age = rule.get("max_age_sec", 90000)
            target = 2 if value > max_age else 0
        elif rid in BOOL_HEALTH_RULES or rid == "container_exit":
            if value is None:
                return []
            if rid == "container_exit":
                # value True means "an unexpected exit happened" -> problem
                target = 2 if value else 0
            else:
                # health rules: value True means healthy
                target = 0 if value is True else 2
        elif isinstance(value, (int, float)):
            lvl = self._level_for(rule, float(value))
            target = st["level"] if lvl is None else lvl
        else:
            return []  # UNKNOWN observation: never fabricate state

        events: list[dict] = []

        # --- escalation with confirm samples ---
        if target >= 1:
            if st["pending_level"] == target:
                st["pending_count"] += 1
            else:
                st["pending_level"] = target
                st["pending_count"] = 1
            confirm = max(1, int(rule.get("confirm", 1)))
            last = st.get("last_alert_ts", 0)
            cooldown_ok = last == 0 or now - last >= int(rule.get("cooldown_sec", 0))
            if (st["pending_count"] >= confirm and st["level"] < target and cooldown_ok):
                st["level"] = target
                st["last_alert_ts"] = now
                st["incident_open_ts"] = now
                events.append({"type": "alert", "rule": rid, "level": target,
                               "value": value, "ts": now})
                self._record_incident(rid, target, value, now, "opened")
        else:
            st["pending_level"] = 0
            st["pending_count"] = 0
            if st["level"] >= 1:
                prev = st["level"]
                st["level"] = 0
                events.append({"type": "recovery", "rule": rid, "level": prev,
                               "value": value, "ts": now})
                self._record_incident(rid, prev, value, now, "recovered")
        return events

    def _record_incident(self, rid: str, level: int, value, now: int, phase: str) -> None:
        self.log_event(rid, level, value, now, phase)

    def log_event(self, rid: str, level: int, value, now: int, phase: str,
                  message: str = "") -> None:
        """Append an incident-history entry (also used for event-style rules)."""
        inc = self.state["incidents"]
        entry = {"rule": rid, "level": level, "value": value, "ts": now, "phase": phase}
        if message:
            entry["message"] = message[:300]
        inc.append(entry)
        if len(inc) > MAX_INCIDENTS:
            del inc[: len(inc) - MAX_INCIDENTS]

    # ---- queries ----------------------------------------------------------
    def active_incidents(self) -> list[dict]:
        return [rid for rid, st in self.state["rules"].items() if st.get("level", 0) >= 1]

    def notify(self, event: dict) -> bool:
        """Whether an event should actually be sent (maintenance suppression)."""
        if self.config.get("maintenance"):
            # During maintenance: suppress alerts, still allow recovery notices.
            return event.get("type") == "recovery"
        return True

    def incidents(self, limit: int = 20) -> list[dict]:
        return self.state["incidents"][-limit:][::-1]

    def rule_state(self, rid: str) -> dict:
        return dict(self._rstate(rid))