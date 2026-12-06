"""Network topology model for mysw_bot 3.7.0 (spec section 12).

Pure, import-safe module: no Telegram, no Docker, no host access.

Honesty contract:
- Every link carries a status: confirmed / assumed / unavailable / unknown.
- Links are derived only from real evidence (interfaces, routes, probes,
  tailscale status). Nothing is invented: no data => unknown, never assumed-OK.
- Presence of a configured Exit Node is NOT proof it is in use (spec 8).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

CONFIRMED = "confirmed"
ASSUMED = "assumed"
UNAVAILABLE = "unavailable"
UNKNOWN = "unknown"

STATUS_MARKS = {
    CONFIRMED: "🟢",
    ASSUMED: "🟡",
    UNAVAILABLE: "🔴",
    UNKNOWN: "🔍",
}

STATUS_LABELS = {
    CONFIRMED: "подтверждено",
    ASSUMED: "предположительно",
    UNAVAILABLE: "недоступно",
    UNKNOWN: "неизвестно",
}


def _probe_ok(results: List[Dict[str, Any]], kind: str) -> Optional[bool]:
    """True/False if a probe of `kind` succeeded/failed, None if no probe."""
    for r in results or []:
        if isinstance(r, dict) and r.get("kind") == kind and r.get("ok") is not None:
            return bool(r.get("ok"))
    return None


def build_topology(
    interfaces: Optional[List[Dict[str, Any]]] = None,
    routes: Optional[List[Dict[str, Any]]] = None,
    ts_self: Optional[Dict[str, Any]] = None,
    ts_peers: Optional[List[Dict[str, Any]]] = None,
    probe_results: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build the node/link graph from real evidence only.

    Nodes: {"id", "label", "kind", "state"}; links: {"from", "to", "kind",
    "status", "evidence"}. Statuses follow the honesty contract above.
    """
    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    seen = set()

    def add_node(nid: str, label: str, kind: str, state: str) -> None:
        if nid in seen:
            return
        seen.add(nid)
        nodes.append({"id": nid, "label": label, "kind": kind, "state": state})

    def add_link(src: str, dst: str, kind: str, status: str, evidence: str) -> None:
        links.append({"from": src, "to": dst, "kind": kind,
                      "status": status, "evidence": evidence})

    interfaces = [i for i in (interfaces or []) if isinstance(i, dict)]
    routes = [r for r in (routes or []) if isinstance(r, dict)]
    probe_results = probe_results or []

    add_node("mysw", "mysw (GMKtec K12)", "host", CONFIRMED)

    default_metric: Dict[str, int] = {}
    for r in routes:
        if r.get("dst") == "default" and r.get("iface"):
            m = r.get("metric")
            if isinstance(m, int):
                if r["iface"] not in default_metric or m < default_metric[r["iface"]]:
                    default_metric[r["iface"]] = m

    for iface in interfaces:
        name = str(iface.get("name") or "?")
        if iface.get("is_virtual") or name == "lo":
            continue
        nid = f"iface:{name}"
        if not iface.get("up"):
            add_node(nid, name, "interface", UNAVAILABLE)
            add_link("mysw", nid, "interface", UNAVAILABLE, "interface administratively down")
            continue
        add_node(nid, name, "interface", CONFIRMED)
        add_link("mysw", nid, "interface", CONFIRMED, "kernel reports interface up")
        if name in default_metric:
            gw = next((r.get("gateway") for r in routes
                       if r.get("dst") == "default" and r.get("iface") == name
                       and r.get("gateway")), None)
            if gw:
                gnid = f"gw:{name}"
                add_node(gnid, f"gateway {gw}", "gateway", ASSUMED)
                add_link(nid, gnid, "default-route", ASSUMED,
                         f"default route via {gw} present, traffic not probed")

    # Internet reachability: only probes can confirm it.
    tcp_ok = _probe_ok(probe_results, "tcp")
    if tcp_ok is True:
        add_node("internet", "Internet", "external", CONFIRMED)
        add_link("mysw", "internet", "internet", CONFIRMED,
                 "TCP probe(s) succeeded")
    elif tcp_ok is False:
        add_node("internet", "Internet", "external", UNAVAILABLE)
        add_link("mysw", "internet", "internet", UNAVAILABLE,
                 "TCP probe(s) failed")
    else:
        add_node("internet", "Internet", "external", UNKNOWN)
        add_link("mysw", "internet", "internet", UNKNOWN, "no probe executed")

    # Tailscale: status report = evidence of presence; exit-node usage is
    # NOT inferred from configuration (spec section 8).
    if ts_self:
        backend = ts_self.get("backend")
        if backend == "Running":
            add_node("tailscale", "Tailscale", "vpn", CONFIRMED)
            add_link("mysw", "tailscale", "vpn", CONFIRMED,
                     "tailscale backend Running")
            for peer in ts_peers or []:
                if not isinstance(peer, dict):
                    continue
                pname = str(peer.get("name") or "?")
                pid = f"peer:{pname}"
                if pid in seen:
                    continue  # many peers can share a HostName (e.g. funnel)
                online = bool(peer.get("online"))
                add_node(pid, pname, "peer",
                         CONFIRMED if online else UNAVAILABLE)
                add_link("tailscale", pid, "tailscale",
                         CONFIRMED if online else UNAVAILABLE,
                         "peer online per tailscale status" if online
                         else "peer offline per tailscale status")
        elif backend:
            add_node("tailscale", "Tailscale", "vpn", UNAVAILABLE)
            add_link("mysw", "tailscale", "vpn", UNAVAILABLE,
                     f"backend={backend}")
        else:
            add_node("tailscale", "Tailscale", "vpn", UNKNOWN)
            add_link("mysw", "tailscale", "vpn", UNKNOWN,
                     "backend state missing in status output")
    else:
        add_node("tailscale", "Tailscale", "vpn", UNKNOWN)
        add_link("mysw", "tailscale", "vpn", UNKNOWN, "no status data")

    return {"nodes": nodes, "links": links}


def to_mermaid(topo: Dict[str, Any]) -> str:
    """Render topology as a Mermaid graph (documentation only)."""
    style = {CONFIRMED: ":stroke:#2e7d32,stroke-width:2px",
             ASSUMED: ":stroke:#f9a825,stroke-width:2px,stroke-dasharray:4",
             UNAVAILABLE: ":stroke:#c62828,stroke-width:2px",
             UNKNOWN: ":stroke:#757575,stroke-width:1px,stroke-dasharray:2"}
    lines = ["graph LR"]
    for n in topo.get("nodes", []):
        nid = str(n.get("id", "")).replace(":", "_")
        label = str(n.get("label", nid)).replace('"', "'")
        lines.append(f'    {nid}["{label}"]')
    for lk in topo.get("links", []):
        src = str(lk.get("from", "")).replace(":", "_")
        dst = str(lk.get("to", "")).replace(":", "_")
        kind = lk.get("kind", "")
        st = lk.get("status", UNKNOWN)
        lines.append(f"    {src} -->|{kind}| {dst}{style.get(st, '')}")
    return "\n".join(lines)


def render_topology(topo: Optional[Dict[str, Any]] = None) -> str:
    """Compact Telegram rendering: one line per link with honest status."""
    topo = topo or {}
    lines = ["*Топология сети*", ""]
    links = topo.get("links") or []
    if not links:
        lines.append("🔍 Данных для построения карты нет.")
        return "\n".join(lines)
    for lk in links:
        mark = STATUS_MARKS.get(lk.get("status"), STATUS_MARKS[UNKNOWN])
        label = STATUS_LABELS.get(lk.get("status"), "неизвестно")
        lines.append(f"{mark} {lk.get('from')} → {lk.get('to')}"
                     f" _({lk.get('kind')}: {label})_")
    return "\n".join(lines)