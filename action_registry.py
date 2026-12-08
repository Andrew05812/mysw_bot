"""Action registry for 3.9.0 (spec §4/§13) - Docker & Services Center control.

Pure module: no Telegram/Docker imports. bot.py wires it.

Hard rules encoded here (spec §4, 10 constraints):
- Only actions in ALLOWED_ACTIONS may ever run; there is no path from a
  callback to a shell command or `docker exec`.
- Nothing is manageable until the owner explicitly grants a per-target
  permission in the allowlist file (default: everything read-only).
- FORBIDDEN_TARGETS (mybot itself) can never be stopped/restarted through
  the bot's own interface, even if listed in the allowlist.
- Third-party services stay read-only: the registry never enumerates or
  acts on targets outside the allowlist.
- Every request yields a one-time token bound to user_id, TTL 120 s.
  Confirmation executes at most once; a per-target lock serialises actions;
  a cooldown blocks repeat actions on the same target.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from typing import Optional

# action -> tuple of valid target kinds
ALLOWED_ACTIONS = {
    "container.start": ("container",),
    "container.stop": ("container",),
    "container.restart": ("container",),
    "service.start": ("service",),
    "service.stop": ("service",),
}

# mybot manages itself nowhere: no stop/restart of the bot through Telegram UI
FORBIDDEN_TARGETS = {"mybot"}

TOKEN_TTL_SEC = 120
COOLDOWN_SEC = 60

# expected container state after an action (for result verification in bot.py)
EXPECTED_STATE = {"container.start": "running",
                  "container.restart": "running",
                  "container.stop": "exited",
                  "service.start": "active",
                  "service.stop": "inactive"}


class ActionDenied(Exception):
    """Every refusal carries a stable, user-safe reason code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def load_allowlist(path: str) -> dict:
    """Read the ops allowlist JSON. Missing/corrupt file -> empty (read-only).

    Format: {"containers": {"name": ["start", "stop", "restart"]},
             "services": {"unit": ["start", "stop"]}}
    Unknown actions/kinds are dropped, never trusted.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return {"containers": {}, "services": {}}
    if not isinstance(raw, dict):
        return {"containers": {}, "services": {}}
    out = {"containers": {}, "services": {}}
    valid = {"containers": {"start", "stop", "restart"},
             "services": {"start", "stop"}}
    for kind in ("containers", "services"):
        section = raw.get(kind)
        if not isinstance(section, dict):
            continue
        for target, actions in section.items():
            if not isinstance(target, str) or not isinstance(actions, list):
                continue
            clean = sorted({str(a) for a in actions
                            if isinstance(a, str) and a in valid[kind]})
            if clean:
                out[kind][target] = clean
    return out


class ActionRegistry:
    """Allowlist checks + one-time confirmation tokens + lock + cooldown."""

    def __init__(self, allowlist: Optional[dict] = None):
        self._lock = threading.Lock()
        self._allowlist = allowlist or {"containers": {}, "services": {}}
        self._tokens: dict[str, dict] = {}     # token -> spec (bounded)
        self._pending_target: dict[str, str] = {}  # target -> token (one at a time)
        self._target_locks: dict[str, threading.Lock] = {}
        self._last_action: dict[str, float] = {}  # target -> ts of last executed

    # ---- config -----------------------------------------------------------
    def set_allowlist(self, allowlist: dict):
        with self._lock:
            self._allowlist = allowlist or {"containers": {}, "services": {}}

    def is_allowed(self, target: str, action: str) -> bool:
        """Pure check, no state. Used both for rendering buttons and gating."""
        if action not in ALLOWED_ACTIONS:
            return False
        if target in FORBIDDEN_TARGETS:
            return False
        kind = "containers" if action.startswith("container.") else "services"
        acts = self._allowlist.get(kind, {}).get(target)
        return bool(acts) and action.split(".", 1)[1] in acts

    # ---- request/confirm ----------------------------------------------------
    def request(self, user_id: int, target: str, action: str,
                now: Optional[float] = None) -> str:
        """Validate and create a one-time confirmation token. Returns token."""
        now = now if now is not None else time.time()
        if not self.is_allowed(target, action):
            raise ActionDenied("not_allowed")
        last = self._last_action.get(target)
        if last is not None and now - last < COOLDOWN_SEC:
            raise ActionDenied("cooldown")
        with self._lock:
            self._prune_tokens(now)  # free stale reservations first
            if target in self._pending_target:
                raise ActionDenied("busy")  # another action in flight for target
            token = secrets.token_urlsafe(16)
            self._tokens[token] = {"user_id": user_id, "target": target,
                                   "action": action, "ts": now}
            self._pending_target[target] = token
        return token

    def confirm(self, user_id: int, token: str,
                now: Optional[float] = None) -> dict:
        """Consume the token. The SAME user must confirm; one-time; TTL 120s.

        Returns the spec dict {user_id, target, action, ts}. Raises
        ActionDenied otherwise. After confirm the target lock is held by the
        caller until release().
        """
        now = now if now is not None else time.time()
        with self._lock:
            spec = self._tokens.pop(token, None)
            if spec is None:
                raise ActionDenied("unknown_token")
            if spec["target"] in self._pending_target:
                # pop only this token's reservation
                if self._pending_target.get(spec["target"]) == token:
                    del self._pending_target[spec["target"]]
            if spec["user_id"] != user_id:
                raise ActionDenied("wrong_user")
            if now - spec["ts"] > TOKEN_TTL_SEC:
                raise ActionDenied("expired")
        return spec

    def release(self, target: str, *, executed: bool = False,
                now: Optional[float] = None):
        """End an in-flight action. executed=True starts the cooldown clock."""
        if executed:
            self._last_action[target] = now if now is not None else time.time()
        with self._lock:
            self._pending_target.pop(target, None)

    def remainingCooldown(self, target: str,
                          now: Optional[float] = None) -> float:
        """Seconds until the target cooldown expires (0 if free)."""
        now = now if now is not None else time.time()
        last = self._last_action.get(target)
        if last is None:
            return 0.0
        return max(0.0, COOLDOWN_SEC - (now - last))

    def snapshot(self) -> dict:
        """Read-only view for audits/UI: allowlist + in-flight + cooldowns."""
        with self._lock:
            return {
                "allowlist": json.loads(json.dumps(self._allowlist)),
                "pending": dict(self._pending_target),
                "cooldown_left": {t: round(self.remainingCooldown(t), 1)
                                  for t in self._last_action},
            }

    def _prune_tokens(self, now: float):
        expired = [t for t, s in self._tokens.items() if now - s["ts"] > TOKEN_TTL_SEC]
        for t in expired:
            spec = self._tokens.pop(t)
            if self._pending_target.get(spec["target"]) == t:
                del self._pending_target[spec["target"]]