"""network_alerts.py — map network evidence onto existing Alert Engine rules.

Spec 3.7.0 section 14: extend the *existing* alert engine; no second
notification mechanism. This module is pure computation: no Telegram, no
Docker, no host access. It takes already-collected evidence (connectivity
verdict, probe dicts, interfaces, routes, tailscale status, counters) and
produces per-rule observations for ``alert_engine.AlertEngine.evaluate``.

False-positive defenses (sections 3, 5, 12, 13, 14):
- ambiguous or missing evidence -> None (UNKNOWN), never True/False;
- a DNS-failure alert fires only while IP/TCP connectivity works (distinct
  fault); a full outage is reported by net_internet alone;
- the interface-down alert fires only when ALL physical interfaces are
  known down; one unplugged cable among healthy ones is not a host failure;
- multiple default routes are normal (section 5), never an error;
- a critical peer absent from the status list -> None, not False (no
  fabricated connections, section 12);
- interface error deltas need a previous sample; counter resets -> None,
  never a fabricated spike (section 13).

Boolean rules follow alert_engine semantics: True = healthy, False = problem,
None = UNKNOWN (state preserved). Numeric rules: value is the observation.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import network_collector as nc
import network_diagnostics as nd
from network_analytics import TRACKED_KINDS

# Rule ids produced by this module (must exist in alert_engine rules).
NET_ALERT_RULES = (
    "net_internet",
    "net_dns",
    "net_gateway",
    "net_default_route",
    "net_phys_down",
    "net_tailscale",
    "net_cloud_peer",
    "net_ts_gateway",
    "net_ts_loss",
    "net_probe_failures",
    "net_iface_errors",
)

# Physical (non-virtual, non-tunnel) interface kinds tracked for cable state.
PHYSICAL_KINDS = ("ethernet", "wifi")

# Verdict states that indicate a *local* fault: probe outcomes are then
# expected to fail and must not double-report as remote probe failures.
_LOCAL_FAULT_STATES = {
    nd.ST_INTERFACE_DOWN,
    nd.ST_NO_DEFAULT_ROUTE,
    nd.ST_GATEWAY_UNREACHABLE,
    nd.ST_UNKNOWN,
}


def _verdict_state(verdict: Any) -> Optional[str]:
    if isinstance(verdict, dict):
        state = verdict.get("state")
        if isinstance(state, str):
            return state
    return None


def _probe_dicts(probes: Any) -> List[dict]:
    return [p for p in (probes or []) if isinstance(p, dict)]


def net_internet_obs(verdict: Any) -> Optional[bool]:
    """Full-internet health. Only conclusive verdicts produce True/False."""
    state = _verdict_state(verdict)
    if state is None:
        return None
    if state == nd.ST_INTERNET_OK:
        return True
    if state in (nd.ST_INTERNET_UNAVAILABLE, nd.ST_GATEWAY_UNREACHABLE):
        return False
    # PARTIAL / DNS_FAILURE / INTERFACE_DOWN / NO_DEFAULT_ROUTE / UNKNOWN:
    # not conclusive about full internet health; specialized rules cover
    # those, and one working address never means "healthy" (section 3).
    return None


def net_dns_obs(probes: Any) -> Optional[bool]:
    """DNS health, isolated from full outages."""
    probes = _probe_dicts(probes)
    dns = [p for p in probes if p.get("kind") == "dns" and p.get("ok") is not None]
    if not dns:
        return None
    if any(p.get("ok") for p in dns):
        return True
    # All DNS probes failed. Declare DNS failure only while raw IP
    # connectivity works; otherwise it is a full outage already covered by
    # net_internet (avoid duplicate, ambiguous alerts).
    others = [p for p in probes
              if p.get("kind") in ("tcp", "https") and p.get("ok") is not None]
    if others and any(p.get("ok") for p in others):
        return False
    return None


def net_gateway_obs(verdict: Any) -> Optional[bool]:
    state = _verdict_state(verdict)
    if state == nd.ST_GATEWAY_UNREACHABLE:
        return False
    if state == nd.ST_INTERNET_OK:
        return True
    return None


def net_default_route_obs(routes: Any) -> Optional[bool]:
    """True when at least one default route exists.

    Multiple default routes are NOT an error (section 5).
    """
    if routes is None:
        return None
    return True if nc.default_routes(routes) else False


def net_phys_down_obs(interfaces: Any) -> Optional[bool]:
    """Physical-link health.

    True: at least one physical interface is up. False: every physical
    interface is *known* down. Any unknown sample -> None (never guess).
    """
    phys = [i for i in (interfaces or [])
            if isinstance(i, dict) and i.get("kind") in PHYSICAL_KINDS]
    if not phys:
        return None
    if any(i.get("up") is True for i in phys):
        return True
    ups = [i.get("up") for i in phys]
    if all(u is False for u in ups):
        return False
    return None


def net_tailscale_obs(tailscale: Any) -> Optional[bool]:
    """Whether the local tailscaled backend state is Running."""
    if not isinstance(tailscale, dict):
        return None
    self_d = tailscale.get("self")
    if not isinstance(self_d, dict):
        return None
    backend = self_d.get("backend")
    if not isinstance(backend, str) or not backend:
        return None
    return backend == "Running"


def net_cloud_peer_obs(tailscale: Any, critical_cfg: Any) -> Optional[bool]:
    """Health of critical tailscale peers (e.g. the Cloud.ru gateway).

    Peer absent from the status output -> None: absence is not evidence of
    failure (truncated peer list, renamed host); no fabricated connections.
    """
    expected = [str(x).lower() for x in (critical_cfg or {}).get("tailscale_peers") or [] if x]
    if not expected:
        return None
    if not isinstance(tailscale, dict):
        return None
    peers = [p for p in (tailscale.get("peers") or []) if isinstance(p, dict)]
    for want in expected:
        found = None
        for p in peers:
            name = str(p.get("name") or "").lower()
            if name == want or name.split(".")[0] == want:
                found = p
                break
        if found is None:
            return None
        online = found.get("online")
        if online is None:
            return None
        if not online:
            return False
    return True


def net_ts_gateway_obs(gw_summary: Any, gw_cfg: Any) -> Optional[bool]:
    """Health of the tailscale gateway peer (3.7.1 section 4).

    UNKNOWN-safe by construction: a missing summary, ok=None (CLI missing,
    no replies without evidence) or absent metrics -> None. The engine then
    preserves state instead of opening or recovering an incident.

    True  : replies received and latency/loss below warn thresholds
            (warn-level degradation is informational in the UI, not an alert);
    False : no reply (positive evidence) or latency/loss at/above the crit
            thresholds. confirm=2 in the engine suppresses flapping.
    """
    if not isinstance(gw_cfg, dict) or gw_cfg.get("enabled") is False:
        return None
    if not isinstance(gw_summary, dict):
        return None
    ok = gw_summary.get("ok")
    if ok is None:
        return None  # UNKNOWN never triggers fault or recovery
    if ok is False:
        return False
    latency = gw_summary.get("latency_ms")
    loss = gw_summary.get("loss_pct")
    if not isinstance(latency, (int, float)) or not isinstance(loss, (int, float)):
        return None
    crit_lat = gw_cfg.get("latency_crit_ms", 500.0)
    crit_loss = gw_cfg.get("loss_crit_pct", 50.0)
    if latency >= float(crit_lat) or loss >= float(crit_loss):
        return False
    return True


def net_ts_loss_obs(gw_summary: Any) -> Optional[float]:
    """Packet-loss percent of a COMPLETE gateway series (3.8.1 §8).

    Numeric observation for the engine's net_ts_loss rule (warn/crit from
    network_config loss_warn_pct / loss_crit_pct, applied by bot.py).

    UNKNOWN (None) when: summary missing; the series is INCOMPLETE (stopped
    early or partial — loss over a truncated sample would be misleading);
    or loss_pct is not a number (e.g. an all-UNKNOWN series, where loss is
    genuinely unknown — never fabricated 0%). One timeout out of 10 yields
    10.0, below the default warn=20: the engine's confirm=2 then requires
    two consecutive bad series before any incident opens.
    """
    if not isinstance(gw_summary, dict):
        return None
    if gw_summary.get("complete") is not True:
        return None
    loss = gw_summary.get("loss_pct")
    if not isinstance(loss, (int, float)):
        return None
    return float(loss)


def net_probe_failures_obs(verdict: Any, probes: Any) -> Optional[int]:
    """Count of distinct targets whose probes all failed.

    Suppressed during local faults (interface/route/gateway/unknown): those
    are covered by their own rules and probe failures there are expected.
    """
    if _verdict_state(verdict) in _LOCAL_FAULT_STATES:
        return None
    executed = [p for p in _probe_dicts(probes) if p.get("ok") is not None]
    if not executed:
        return None
    by_target: Dict[str, List[bool]] = {}
    for p in executed:
        by_target.setdefault(str(p.get("target")), []).append(bool(p.get("ok")))
    return sum(1 for oks in by_target.values() if not any(oks))


def _err_total(entry: Any) -> Optional[int]:
    if not isinstance(entry, dict):
        return None
    total = 0
    for key in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
        v = entry.get(key)
        if not isinstance(v, (int, float)) or v < 0:
            return None
        total += int(v)
    return total


def net_iface_errors_obs(ifaces: Any, counters_prev: Any,
                         counters_curr: Any) -> Optional[int]:
    """Sum of new errors+drops on tracked interfaces since the previous sample.

    Requires a previous sample; counter reset or missing counters -> None
    (never a fabricated spike, section 13).
    """
    if not isinstance(counters_prev, dict) or not isinstance(counters_curr, dict):
        return None
    if not counters_prev or not counters_curr:
        return None
    tracked = {i.get("name") for i in (ifaces or [])
               if isinstance(i, dict) and i.get("kind") in TRACKED_KINDS}
    names = tracked & set(counters_curr) & set(counters_prev)
    if not names:
        return None
    total = 0
    for name in names:
        prev = _err_total(counters_prev[name])
        curr = _err_total(counters_curr[name])
        if prev is None or curr is None:
            return None
        if curr < prev:
            return None  # counter reset: discard, not a spike
        total += curr - prev
    return total


def observations(verdict: Any = None, probes: Any = None,
                 interfaces: Any = None, routes: Any = None,
                 tailscale: Any = None, critical_cfg: Any = None,
                 counters_prev: Any = None,
                 counters_curr: Any = None,
                 gw_summary: Any = None, gw_cfg: Any = None) -> Dict[str, Optional[Any]]:
    """Build one observation per network rule. None = UNKNOWN everywhere."""
    return {
        "net_internet": net_internet_obs(verdict),
        "net_dns": net_dns_obs(probes),
        "net_gateway": net_gateway_obs(verdict),
        "net_default_route": net_default_route_obs(routes),
        "net_phys_down": net_phys_down_obs(interfaces),
        "net_tailscale": net_tailscale_obs(tailscale),
        "net_cloud_peer": net_cloud_peer_obs(tailscale, critical_cfg),
        "net_ts_gateway": net_ts_gateway_obs(gw_summary, gw_cfg),
        "net_ts_loss": net_ts_loss_obs(gw_summary),
        "net_probe_failures": net_probe_failures_obs(verdict, probes),
        "net_iface_errors": net_iface_errors_obs(interfaces, counters_prev, counters_curr),
    }