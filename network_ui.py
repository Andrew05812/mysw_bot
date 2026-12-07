"""network_ui.py — pure rendering functions for Network Center (mysw_bot 3.7.0).

Independent from Telegram, Docker and the host: inputs are parsed data
(dicts/lists produced by network_collector / network_diagnostics / safe
pre-filtered tailscale structures), output is Markdown text <= 4096 chars.

Honesty rule (spec 3.7.0 section 3): missing data renders UNKNOWN,
never NORMAL/OK. One working probe never implies the whole network is fine.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

MAX_TG_LEN = 4096

STATE_LABELS: Dict[str, str] = {
    "UNKNOWN": "🔍 UNKNOWN — проверка не выполнялась",
    "INTERFACE_DOWN": "🔴 Интерфейс DOWN",
    "NO_DEFAULT_ROUTE": "🔴 Нет маршрута по умолчанию",
    "DNS_FAILURE": "🟠 Ошибка DNS",
    "GATEWAY_UNREACHABLE": "🟠 Шлюз недоступен",
    "INTERNET_OK": "🟢 Интернет доступен",
    "PARTIAL": "🟡 Частичная доступность",
    "INTERNET_UNAVAILABLE": "🔴 Интернет недоступен",
    "VPN_DISCONNECTED": "🟠 VPN отключён",
    "REMOTE_NODE_UNREACHABLE": "🟠 Удалённый узел недоступен",
}

KIND_LABELS = {
    "wifi": "Wi-Fi",
    "ethernet": "Ethernet",
    "vpn_tunnel": "VPN/туннель",
    "docker_bridge": "Docker bridge",
    "veth": "veth",
    "loopback": "loopback",
    "other": "другое",
}

_MARKDOWN_ESCAPES = ("\\", "*", "_", "`", "[")


def _esc(value: Any) -> str:
    s = "" if value is None else str(value)
    for ch in _MARKDOWN_ESCAPES:
        s = s.replace(ch, "\\" + ch)
    return s


def _clamp(text: str, limit: int = MAX_TG_LEN) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _fmt_bytes(n: Any) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "?"
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
    return "?"


def _iface_state(iface: Dict[str, Any]) -> str:
    up = iface.get("up")
    lower = iface.get("lower_up")
    if up is False:
        return "🔴 DOWN"
    if up is True and lower is False:
        return "🟠 NO-CARRIER"
    if up is True and lower is True:
        return "🟢 UP"
    return "🔍 UNKNOWN"


def _probe_mark(p: Dict[str, Any]) -> str:
    ok = p.get("ok")
    if ok is None:
        return "🔍"
    return "✅" if ok else "❌"


def _fmt_probe(p: Dict[str, Any]) -> str:
    if not isinstance(p, dict):
        return ""
    mark = _probe_mark(p)
    kind = str(p.get("kind") or "?")
    target = _esc(p.get("target") or "?")
    tail = ""
    if p.get("ok") is None:
        tail = " (не выполнялся)"
    elif p.get("ok") and p.get("latency_ms") is not None:
        tail = f" {p['latency_ms']:.0f} мс"
    elif p.get("error"):
        tail = f": {_esc(str(p.get('error'))[:60])}"
    line = f"{mark} {kind} {target}{tail}"
    return line + _fmt_phases(p)


# Phase breakdown for https probes (3.7.1 §5): shows where the latency goes.
# A phase that was not reached is rendered "?", never 0.
_PHASE_ORDER = (("dns_ms", "dns"), ("tcp_ms", "tcp"),
                ("tls_ms", "tls"), ("http_ms", "http"))


def _fmt_phases(p: Dict[str, Any]) -> str:
    phases = p.get("phases")
    if str(p.get("kind")) != "https" or not isinstance(phases, dict):
        return ""
    if not any(v is not None for v in phases.values()):
        return ""
    bits = []
    for key, short in _PHASE_ORDER:
        v = phases.get(key)
        bits.append(f"{short}:{v:.0f}" if isinstance(v, (int, float))
                    else f"{short}:?")
    return " [" + " ".join(bits) + "]"


def render_connectivity(state: Optional[str] = None, detail: Optional[str] = None,
                        probes: Optional[List[Dict[str, Any]]] = None) -> str:
    """State -> label. Unknown/missing state is rendered as UNKNOWN, never OK."""
    lines = ["*Проверка сети*", ""]
    label = STATE_LABELS.get(state or "", STATE_LABELS["UNKNOWN"])
    if state not in STATE_LABELS:
        state = "UNKNOWN"
    lines.append(f"*Состояние:* {label}")
    if detail:
        lines.append(f"_{_esc(detail)}_")
    if probes:
        lines.append("")
        lines.append("*Пробы:*")
        for p in probes[:12]:
            line = _fmt_probe(p)
            if line:
                lines.append(line)
        if len(probes) > 12:
            lines.append(f"_…и ещё {len(probes) - 12}_")
    else:
        lines.append("")
        lines.append("_Пробы не выполнялись. Нажмите «Проверить сеть»._")
    return _clamp("\n".join(lines))


def render_interfaces(interfaces: Optional[List[Dict[str, Any]]] = None,
                      show_down_optional: bool = True,
                      max_rows: int = 30,
                      rates: Optional[Dict[str, Any]] = None) -> str:
    lines = ["*Интерфейсы*", ""]
    if not interfaces:
        lines.append("🔍 Нет данных об интерфейсах.")
        return _clamp("\n".join(lines))
    rows = 0
    skipped = 0
    for iface in interfaces:
        if not isinstance(iface, dict):
            continue
        kind = iface.get("kind") or "other"
        up = iface.get("up")
        if kind in ("veth", "docker_bridge") and up is not True and not show_down_optional:
            continue
        name = iface.get("name") or "?"
        state = _iface_state(iface)
        ips = ", ".join(_esc(a.get("ip")) for a in iface.get("ipv4") or []
                        if isinstance(a, dict) and a.get("ip"))
        rate = ""
        if rates and isinstance(rates.get(name), (list, tuple)) and len(rates[name]) == 2:
            rx, tx = rates[name]
            if rx is not None and tx is not None:
                rate = f"  ▼{_fmt_bytes(rx)}/с ▲{_fmt_bytes(tx)}/с"
        lines.append(f"`{_esc(name)}` {state} — {KIND_LABELS.get(kind, _esc(kind))}"
                     + (f" — {ips}" if ips else "") + rate)
        rows += 1
        if rows >= max_rows:
            break
    total = len([i for i in interfaces if isinstance(i, dict)])
    if total > rows:
        lines.append(f"_…ещё {total - rows} интерфейсов_")
    return _clamp("\n".join(lines))


def render_routing(routes: Optional[List[Dict[str, Any]]] = None,
                   max_rows: int = 30,
                   rules: Optional[List[Dict[str, Any]]] = None) -> str:
    lines = ["*Маршрутизация*", ""]
    routes = [r for r in (routes or []) if isinstance(r, dict)]
    defaults = [r for r in routes if r.get("dst") == "default"]
    defaults.sort(key=lambda r: (r.get("metric") is None, r.get("metric") or 0))
    if not defaults:
        lines.append("🔴 Маршрут по умолчанию отсутствует.")
    else:
        for i, r in enumerate(defaults):
            prefix = "→" if i == 0 else "├"
            lines.append(
                f"{prefix} default via {_esc(r.get('gateway')) or '?'} "
                f"dev {_esc(r.get('iface')) or '?'} metric {_esc(r.get('metric'))}")
        if len(defaults) > 1:
            lines.append("")
            lines.append("_Несколько default-маршрутов — это не ошибка: "
                         "активен маршрут с наименьшей метрикой._")
    others = [r for r in routes if r.get("dst") != "default"]
    if others:
        lines.append("")
        lines.append("*Локальные/подсетевые маршруты:*")
        for r in others[:max_rows]:
            lines.append(f"  {_esc(r.get('dst'))} dev {_esc(r.get('iface'))}"
                         + (f" via {_esc(r.get('gateway'))}" if r.get("gateway") else ""))
        if len(others) > max_rows:
            lines.append(f"  _…ещё {len(others) - max_rows}_")
    if rules:
        lines.append("")
        lines.append(f"_Политических правил: {len(rules)}_")
    return _clamp("\n".join(lines))


def render_dns(nameservers: Optional[List[str]] = None,
               link_dns: Optional[List[Dict[str, Any]]] = None,
               probes: Optional[List[Dict[str, Any]]] = None) -> str:
    lines = ["*DNS*", ""]
    if nameservers:
        lines.append("*resolv.conf:* " + ", ".join(_esc(s) for s in nameservers[:6]))
    else:
        lines.append("🔍 resolv.conf: нет данных")
    for entry in (link_dns or [])[:8]:
        if not isinstance(entry, dict):
            continue
        servers = ", ".join(_esc(s) for s in entry.get("dns_servers") or [])
        if servers:
            lines.append(f"link {_esc(entry.get('link'))}: {servers}")
    dns_probes = [p for p in (probes or []) if isinstance(p, dict) and p.get("kind") == "dns"]
    if dns_probes:
        lines.append("")
        lines.append("*DNS-пробы:*")
        for p in dns_probes[:12]:
            lines.append(_fmt_probe(p))
    else:
        lines.append("")
        lines.append("_DNS-пробы не выполнялись._")
    return _clamp("\n".join(lines))


def _safe_tailscale(ts: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Defensive whitelist: only display-safe fields, never keys/UUIDs."""
    out: Dict[str, Any] = {"self": None, "peers": []}
    if not isinstance(ts, dict):
        return out
    s = ts.get("self")
    if isinstance(s, dict):
        out["self"] = {
            "hostname": s.get("hostname"),
            "os": s.get("os"),
            "backend": s.get("backend"),
            "ips": [str(x) for x in (s.get("ips") or [])][:2],
        }
    for p in (ts.get("peers") or [])[:20]:
        if not isinstance(p, dict):
            continue
        out["peers"].append({
            "name": p.get("name"),
            "os": p.get("os"),
            "online": p.get("online"),
            "relay": p.get("relay"),
            "exit_node": bool(p.get("exit_node")),
        })
    return out


def render_tailscale(ts: Optional[Dict[str, Any]] = None,
                     exit_node_in_use: Optional[bool] = None) -> str:
    ts = _safe_tailscale(ts)
    lines = ["*Tailscale*", ""]
    s = ts["self"]
    if s:
        backend = s.get("backend")
        if backend == "Running":
            mark = "🟢"
        elif backend in ("Stopped", "NeedsLogin"):
            mark = "🔴"
        else:
            mark = "🔍"
        ips = ", ".join(s.get("ips") or [])
        lines.append(f"{mark} self: {_esc(s.get('hostname') or '?')}"
                     f" ({_esc(s.get('os') or '?')})" + (f" — {ips}" if ips else ""))
        if backend:
            lines.append(f"backend: {_esc(backend)}")
    else:
        lines.append("🔍 Нет данных: tailscale status недоступен или не запущен.")
    peers = ts["peers"]
    if peers:
        lines.append("")
        lines.append("*Peers:*")
        for p in peers:
            online = p.get("online")
            if online is True:
                mark = "🟢"
            elif online is False:
                mark = "⚪"
            else:
                mark = "🔍"
            how = ""
            if online is True:
                how = f" ({'relay' if p.get('relay') else 'direct'})"
            exit_mark = " 🚪exit" if p.get("exit_node") else ""
            lines.append(f"{mark} {_esc(p.get('name') or '?')}"
                         f" [{_esc(p.get('os') or '?')}]{how}{exit_mark}")
    lines.append("")
    if exit_node_in_use is True:
        lines.append("Exit node: используется по факту трафика.")
    elif exit_node_in_use is False:
        lines.append("Exit node: не используется по факту трафика.")
    else:
        lines.append("_Факт использования exit node не определялся "
                     "(присутствие в конфигурации ничего не доказывает)._")
    return _clamp("\n".join(lines))


def render_vpn(interfaces: Optional[List[Dict[str, Any]]] = None,
               ts_self: Optional[Dict[str, Any]] = None) -> str:
    lines = ["*VPN / туннели*", ""]
    tunnels = [i for i in (interfaces or [])
               if isinstance(i, dict) and i.get("kind") == "vpn_tunnel"]
    if tunnels:
        for t in tunnels[:10]:
            ips = ", ".join(_esc(a.get("ip")) for a in t.get("ipv4") or []
                            if isinstance(a, dict) and a.get("ip"))
            lines.append(f"`{_esc(t.get('name'))}` {_iface_state(t)}"
                         + (f" — {ips}" if ips else ""))
    else:
        lines.append("🔍 VPN-туннели не обнаружены (или нет данных).")
    if isinstance(ts_self, dict):
        backend = ts_self.get("backend")
        if backend == "Running":
            lines.append("")
            lines.append("🟢 Tailscale: connected")
        elif backend in ("Stopped", "NeedsLogin"):
            lines.append("")
            lines.append(f"🟠 Tailscale disconnected ({_esc(backend)})")
        else:
            lines.append("")
            lines.append("🔍 Tailscale: состояние неизвестно")
    return _clamp("\n".join(lines))


def render_cloud(peers: Optional[List[Dict[str, Any]]] = None) -> str:
    """Remote (Cloud.ru) nodes visibility via tailscale peers.

    Unreachable remote node is reported separately from overall internet
    state (spec section 3/8): it never implies the local network is broken.
    """
    lines = ["*Удалённые узлы (Cloud.ru)*", ""]
    nodes = [p for p in (peers or []) if isinstance(p, dict) and p.get("exit_node")]
    if not nodes:
        nodes = [p for p in (peers or []) if isinstance(p, dict)]
    if not nodes:
        lines.append("🔍 Нет данных об удалённых узлах.")
        return _clamp("\n".join(lines))
    unreachable = 0
    for p in nodes:
        online = p.get("online")
        if online is True:
            how = "relay" if p.get("relay") else "direct"
            lines.append(f"🟢 {_esc(p.get('name') or '?')} — {how}")
        elif online is False:
            unreachable += 1
            lines.append(f"🟠 {_esc(p.get('name') or '?')} — REMOTE NODE UNREACHABLE")
        else:
            lines.append(f"🔍 {_esc(p.get('name') or '?')} — UNKNOWN")
    if unreachable:
        lines.append("")
        lines.append("_Недоступность удалённого узла не означает отказ локальной сети._")
    return _clamp("\n".join(lines))


def render_docker_networks(nets: Optional[List[Dict[str, Any]]] = None) -> str:
    lines = ["*Docker сети*", ""]
    if not nets:
        lines.append("🔍 Нет данных о docker-сетях (или docker недоступен).")
        return _clamp("\n".join(lines))
    for n in nets[:25]:
        if not isinstance(n, dict):
            continue
        subnet = f" — {_esc(n.get('subnet'))}" if n.get("subnet") else ""
        lines.append(f"`{_esc(n.get('name') or '?')}` [{_esc(n.get('driver') or '?')}]{subnet}")
    if len(nets) > 25:
        lines.append(f"_…ещё {len(nets) - 25}_")
    lines.append("")
    lines.append("_Только чтение: создание/изменение сетей здесь не выполняется._")
    return _clamp("\n".join(lines))


def render_menu(interfaces: Optional[List[Dict[str, Any]]] = None,
                routes: Optional[List[Dict[str, Any]]] = None) -> str:
    lines = ["*📡 Network Center*", ""]
    if not interfaces:
        lines.append("🔍 Снимок сети недоступен (host-команда не выполнена).")
        lines.append("")
        lines.append("Разделы работают по требованию; данные не кэшируются как «healthy».")
        return _clamp("\n".join(lines))
    physical = [i for i in interfaces if isinstance(i, dict)
                and not i.get("is_virtual") and i.get("kind") != "loopback"]
    up_count = len([i for i in physical if i.get("up") is True and i.get("lower_up") is True])
    lines.append(f"Физических интерфейсов: {len(physical)}, UP: {up_count}")
    defaults = [r for r in (routes or []) if isinstance(r, dict) and r.get("dst") == "default"]
    if defaults:
        d = sorted(defaults, key=lambda r: (r.get("metric") is None, r.get("metric") or 0))[0]
        lines.append(f"Default: via {_esc(d.get('gateway')) or '?'} dev {_esc(d.get('iface')) or '?'}")
    else:
        lines.append("🔴 Default-маршрут отсутствует")
    lines.append("")
    lines.append("_Состояние интернета ещё не проверялось (UNKNOWN). "
                 "Нажмите «🔍 Проверить сеть»._")
    return _clamp("\n".join(lines))


def render_gateway(gw: Optional[Dict[str, Any]] = None,
                   gw_cfg: Optional[Dict[str, Any]] = None) -> str:
    """Gateway peer diagnostics (3.7.1 section 4). UNKNOWN-safe: missing
    summary or ok=None renders as "нет данных", never as 0 ms / 0% loss."""
    gw_cfg = gw_cfg if isinstance(gw_cfg, dict) else {}
    lines = ["*Gateway (tailscale ping)*", ""]
    peer = _esc((gw or {}).get("peer") if isinstance(gw, dict) else None) \
        or _esc(gw_cfg.get("peer") or "mysw-gw")
    lines.append(f"Peer: {peer}")
    if gw_cfg.get("enabled") is False:
        lines.append("")
        lines.append("Диагностика отключена в конфигурации.")
        return _clamp("\n".join(lines))
    if not isinstance(gw, dict) or gw.get("ok") is None:
        lines.append("")
        lines.append("🔍 Нет данных (UNKNOWN): CLI недоступен, нет ответов "
                     "или команда не выполнена. Не считается ни здоровьем, "
                     "ни аварией.")
        return _clamp("\n".join(lines))
    ok = gw.get("ok")
    if ok is True:
        mark = "🟢"
    elif ok is False:
        mark = "🔴"
    else:
        mark = "🔍"
    lat = gw.get("latency_ms")
    lat_min = gw.get("min_latency_ms")
    lat_max = gw.get("max_latency_ms")
    loss = gw.get("loss_pct")
    warn_lat = gw_cfg.get("latency_warn_ms")
    crit_lat = gw_cfg.get("latency_crit_ms")
    warn_loss = gw_cfg.get("loss_warn_pct")
    crit_loss = gw_cfg.get("loss_crit_pct")
    if isinstance(lat, (int, float)):
        lat_mark = "🟢"
        if isinstance(crit_lat, (int, float)) and lat >= float(crit_lat):
            lat_mark = "🔴"
        elif isinstance(warn_lat, (int, float)) and lat >= float(warn_lat):
            lat_mark = "🟡"
        rng = ""
        if isinstance(lat_min, (int, float)) and isinstance(lat_max, (int, float)) \
                and lat_min != lat_max:
            rng = f" (min {lat_min} / max {lat_max} ms)"
        lines.append(f"{mark} Задержка: {lat} ms{rng}")
    else:
        lines.append("🔍 Задержка: нет данных")
    if isinstance(loss, (int, float)):
        loss_mark = "🟢"
        if isinstance(crit_loss, (int, float)) and loss >= float(crit_loss):
            loss_mark = "🔴"
        elif isinstance(warn_loss, (int, float)) and loss >= float(warn_loss):
            loss_mark = "🟡"
        lines.append(f"{loss_mark} Потери: {loss}%")
    path = gw.get("path")
    path_label = {"direct": "direct", "derp": "DERP relay"}.get(path)
    if path_label:
        lines.append(f"Путь: {path_label}")
    replies = gw.get("replies")
    attempts = gw.get("attempts")
    if isinstance(replies, int) and isinstance(attempts, int):
        lines.append(f"Ответы: {replies}/{attempts}")
    if gw.get("error"):
        lines.append(f"Ошибка: {_esc(gw['error'])}")
    lines.append("")
    lines.append("_Read-only проверка; UNKNOWN не считается аварией._")
    return _clamp("\n".join(lines))


def netc_kb_rows() -> List[List[Any]]:
    """Network Center inline keyboard rows: (text, callback_data) tuples.

    Callback data stays far below the 64-byte Telegram limit.
    """
    return [
        [("🔍 Проверить сеть", "netc:check")],
        [("🔌 Интерфейсы", "netc:iface"), ("🧭 Маршруты", "netc:routes")],
        [("🌐 DNS", "netc:dns"), ("🔐 Tailscale", "netc:ts")],
        [("🌉 Gateway", "netc:gw")],
        [("🛰 VPN", "netc:vpn"), ("☁️ Cloud.ru", "netc:cloud")],
        [("🐳 Docker сети", "netc:dnet"), ("🗺 Топология", "netc:topo")],
        [("📈 Трафик", "netc:net")],
        [("◀️ Меню", "netc:menu")],
    ]