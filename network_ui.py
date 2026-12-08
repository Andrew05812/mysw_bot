"""network_ui.py — pure rendering functions for Network Center (mysw_bot 3.7.0).

Independent from Telegram, Docker and the host: inputs are parsed data
(dicts/lists produced by network_collector / network_diagnostics / safe
pre-filtered tailscale structures), output is Markdown text <= 4096 chars.

Honesty rule (spec 3.7.0 section 3): missing data renders UNKNOWN,
never NORMAL/OK. One working probe never implies the whole network is fine.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from metrics_store import sparkline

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


def render_dns_diag(diag: Optional[Dict[str, Any]]) -> str:
    """3.9.0 DNS Diagnostics screen (spec §5). Pure rendering of dns_probe
    results; UNKNOWN when there is no data - never implied OK."""
    if not isinstance(diag, dict) or not diag:
        return ("*DNS-диагностика*\n\n"
                "🔍 Нет данных. Запусти диагностику - результат появится здесь.")
    lines = ["*DNS-диагностика*", ""]
    servers = [s for s in (diag.get("servers") or []) if isinstance(s, str)]
    domains = [d for d in (diag.get("domains") or []) if isinstance(d, str)]
    if servers:
        lines.append(f"*Резолверы:* {', '.join(_esc(s) for s in servers)}")
    if domains:
        lines.append(f"*Домены:* {', '.join(_esc(d) for d in domains)}")
    summary = diag.get("summary") if isinstance(diag.get("summary"), dict) else {}
    overall = summary.get("overall")
    emoji = {"ok": "🟢", "dns_unreachable": "🔴", "degraded": "🟠",
             "unknown": "🔍"}.get(overall, "🔍")
    label = {"ok": "системный резолвер работает",
             "dns_unreachable": "прямые DNS-запросы не проходят",
             "degraded": "частичные сбои - см. детали",
             "unknown": "недостаточно данных для вывода"}.get(overall, overall or "нет данных")
    lines.append(f"{emoji} *Итог:* {label}")
    per_domain = summary.get("per_domain") if isinstance(summary.get("per_domain"), dict) else {}
    detail = summary.get("detail") if isinstance(summary.get("detail"), dict) else {}
    if per_domain:
        lines.append("")
        lines.append("*По доменам:*")
        verdict_labels = {
            "resolver_ok": "🟢 системный резолвер OK",
            "resolver_broken_direct_ok": "🟠 системный резолвер сломан, прямой DNS работает",
            "udp_blocked_tcp_ok": "🟠 UDP-53 блокируется, TCP-53 отвечает",
            "dns_unreachable": "🔴 DNS недоступен",
            "unknown": "🔍 нет данных",
        }
        for dom, verdict in per_domain.items():
            lines.append(f"  {_esc(dom)}: {verdict_labels.get(verdict, verdict)}")
            d = detail.get(dom) if isinstance(detail.get(dom), dict) else {}
            errs = [e for e in (d.get("direct_errors") or []) if isinstance(e, str)][:4]
            if errs:
                lines.append(f"     ошибки: {', '.join(_esc(e) for e in errs)}")
    checks = [c for c in (diag.get("checks") or []) if isinstance(c, dict)]
    if checks:
        lines.append("")
        lines.append("*Прямые запросы (доказательства):*")
        for c in checks[:16]:
            ok = c.get("ok")
            mark = "🟢" if ok is True else ("🔴" if ok is False else "🔍")
            lat = c.get("latency_ms")
            lat_s = f" {lat}ms" if isinstance(lat, (int, float)) else ""
            err = c.get("error")
            # Error values are internal dns_probe codes (stable constants),
            # not user input: render them raw so the exact code stays readable.
            err_s = f" — {err}" if err else ""
            lines.append(f"  {mark} {c.get('proto', '?')}/{_esc(c.get('server'))} "
                         f"{_esc(c.get('domain'))}{lat_s}{err_s}")
    resolver = [r for r in (diag.get("resolver") or []) if isinstance(r, dict)]
    if resolver:
        lines.append("")
        lines.append("*Системный резолвер (getaddrinfo):*")
        for r in resolver[:6]:
            ok = r.get("ok")
            mark = "🟢" if ok is True else ("🔴" if ok is False else "🔍")
            addrs = ", ".join(str(a) for a in (r.get("addresses") or [])[:3])
            err = r.get("error")
            if ok is True:
                lines.append(f"  {mark} {_esc(r.get('domain'))}: {addrs or 'OK'}")
            else:
                lines.append(f"  {mark} {_esc(r.get('domain'))}: "
                             f"{err if err else 'нет данных'}")
    lines.append("")
    lines.append("_Открытый TCP/53 не считается доказательством работающего DNS "
                 "- учитываются только реальные ответы._")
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


def _fmt_ts(ts: Any) -> str:
    try:
        return time.strftime("%d.%m %H:%M", time.localtime(int(ts)))
    except (TypeError, ValueError, OSError, OverflowError):
        return "?"


def _fmt_age(seconds: Any) -> str:
    try:
        s = max(0, int(seconds))
    except (TypeError, ValueError):
        return "?"
    if s < 3600:
        return f"{s // 60} мин назад"
    if s < 86400:
        return f"{s // 3600} ч {s % 3600 // 60} мин назад"
    return f"{s // 86400} д {s % 86400 // 3600} ч назад"


def _fmt_pct(v: Any) -> str:
    return f"{v}%" if isinstance(v, (int, float)) else "нет данных"


def _fmt_ms(v: Any) -> str:
    return f"{v:.0f} ms" if isinstance(v, (int, float)) else "нет данных"


def render_history(stats: Optional[Dict[str, Any]],
                   loss_points: Optional[List[tuple]] = None,
                   rtt_points: Optional[List[tuple]] = None,
                   period_label: str = "",
                   peer: Optional[str] = None,
                   latest_row: Optional[Dict[str, Any]] = None,
                   now_ts: Optional[int] = None) -> str:
    """Network History screen (3.8.1 §6).

    ``stats`` comes from NetworkStore.history_stats (None = empty window);
    points are (bucket_ts, avg) pairs from NetworkStore.downsampled (empty
    buckets are omitted upstream — no fabricated points). UNKNOWN data
    renders as "нет данных", never as 0% loss / 0 ms.
    """
    lines = ["*📊 История gateway*", ""]
    lines.append(f"Peer: {_esc(peer or '?')}")
    if period_label:
        lines.append(f"Период: {_esc(period_label)}")
    lines.append("")
    if not isinstance(stats, dict):
        lines.append("🔍 Нет измерений за выбранный период.")
        lines.append("")
        if isinstance(latest_row, dict) and latest_row.get("ts"):
            lines.append(f"_Последняя запись вне окна: {_fmt_ts(latest_row['ts'])}_")
        else:
            lines.append("_История пуста. Выполните серию: «🌉 Gateway»._")
        return _clamp("\n".join(lines))
    n_series = stats.get("series_count") or 0
    attempts = stats.get("attempts_done") or 0
    ok_n = stats.get("successes") or 0
    fail_n = stats.get("failures") or 0
    unknown_n = max(0, attempts - ok_n - fail_n)
    lines.append(f"Измерений: {n_series} · попыток выполнено: {attempts}")
    lines.append(f"Успешные: {ok_n} · неуспешные: {fail_n} · без результата: {unknown_n}")
    avg_loss = stats.get("avg_loss_pct")
    max_loss = stats.get("max_loss_pct")
    if avg_loss is None:
        lines.append("Средняя потеря: 🔍 нет данных (UNKNOWN)")
    else:
        mx = f" · макс {_fmt_pct(max_loss)}" if max_loss is not None else ""
        lines.append(f"Средняя потеря: {_fmt_pct(avg_loss)}{mx}")
    avg_rtt = stats.get("avg_rtt_ms")
    max_rtt = stats.get("max_rtt_ms")
    if avg_rtt is None and max_rtt is None:
        lines.append("Задержка: 🔍 нет данных (UNKNOWN)")
    else:
        lines.append(f"Задержка: ср {_fmt_ms(avg_rtt)} · макс {_fmt_ms(max_rtt)}")
    direct = stats.get("direct_count") or 0
    derp = stats.get("derp_count") or 0
    lines.append(f"Путь: Direct {direct} · DERP {derp}")
    degraded = stats.get("degraded_count")
    if degraded:
        lines.append(f"Серий со статусом != ok: {degraded}")
    if loss_points:
        lines.append("")
        lines.append("Потери по времени:")
        lines.append(f"`{sparkline(loss_points)}`")
    if rtt_points:
        lines.append("")
        lines.append("Задержка по времени:")
        lines.append(f"`{sparkline(rtt_points)}`")
    lines.append("")
    if isinstance(latest_row, dict) and latest_row.get("ts"):
        st = str(latest_row.get("status") or "?")
        mark = {"ok": "🟢", "unknown": "🔍"}.get(st, "🟠")
        att = (f"{latest_row.get('attempts_done')}/{latest_row.get('attempts_planned')}"
               f" попыток")
        lines.append(f"Текущее состояние: {mark} {_esc(st)} "
                     f"(последняя серия: {att}, потери {_fmt_pct(latest_row.get('loss_pct'))})")
        ts_last = latest_row["ts"]
        age = f" · {_fmt_age(now_ts - ts_last)}" if now_ts else ""
        lines.append(f"Последняя проверка: {_fmt_ts(ts_last)}{age}")
    else:
        lines.append("Текущее состояние: 🔍 нет сохранённых серий")
    return _clamp("\n".join(lines))


def _all_failed(probes: List[Dict[str, Any]]) -> bool:
    """True only when at least one probe has a DECIDED result and none ok.
    UNKNOWN (ok=None) probes never count as failures (spec §4/§8)."""
    decided = [p for p in probes if p.get("ok") is not None]
    return bool(decided) and not any(p.get("ok") is True for p in decided)


def render_diag(routes: Optional[List[Dict[str, Any]]] = None,
                probes: Optional[List[Dict[str, Any]]] = None,
                ts: Optional[Dict[str, Any]] = None,
                gw_latest: Optional[Dict[str, Any]] = None,
                gw_cfg: Optional[Dict[str, Any]] = None,
                now_ts: Optional[int] = None) -> str:
    """Segment-by-segment diagnostics (3.8.1 §7): local segment, external
    internet (several IP targets), DNS, Tailscale gateway, HTTPS health — plus
    a summary that states the PROBABLE localization only, never a definite
    cause. Missing data stays UNKNOWN."""
    gw_cfg = gw_cfg if isinstance(gw_cfg, dict) else {}
    peer_name = str(gw_cfg.get("peer") or "mysw-gw")
    lines = ["*🧩 Диагностика по участкам*", ""]

    routes = [r for r in (routes or []) if isinstance(r, dict)]
    defaults = [r for r in routes if r.get("dst") == "default"]
    lines.append("*1. Локальный сегмент*")
    if defaults:
        d = sorted(defaults, key=lambda r: (r.get("metric") is None,
                                            r.get("metric") or 0))[0]
        lines.append(f"🟢 default via {_esc(d.get('gateway')) or '?'} "
                     f"dev {_esc(d.get('iface')) or '?'}")
    else:
        lines.append("🔴 default-маршрут отсутствует")
    lines.append("")

    probes = [p for p in (probes or []) if isinstance(p, dict)]
    tcp = [p for p in probes if p.get("kind") == "tcp"]
    dns = [p for p in probes if p.get("kind") == "dns"]
    https = [p for p in probes if p.get("kind") == "https"]

    lines.append("*2. Внешний интернет (IP-пробы)*")
    if tcp:
        for p in tcp[:8]:
            lines.append(_fmt_probe(p))
    else:
        lines.append("🔍 IP-пробы не выполнялись")
    lines.append("")

    lines.append("*3. DNS*")
    if dns:
        for p in dns[:8]:
            lines.append(_fmt_probe(p))
    else:
        lines.append("🔍 DNS-пробы не выполнялись")
    lines.append("")

    lines.append(f"*4. Tailscale gateway ({_esc(peer_name)})*")
    safe = _safe_tailscale(ts)
    peer_entry = None
    for p in safe["peers"]:
        if (p.get("name") or "").lower() == peer_name.lower():
            peer_entry = p
            break
    if peer_entry is None:
        lines.append("🔍 peer не найден в tailscale status")
    elif peer_entry.get("online") is True:
        lines.append(f"🟢 peer online ({'relay' if peer_entry.get('relay') else 'direct'})")
    elif peer_entry.get("online") is False:
        lines.append("⚪ peer offline")
    else:
        lines.append("🔍 peer: состояние неизвестно")
    if isinstance(gw_latest, dict) and gw_latest.get("ts"):
        att = (f"{gw_latest.get('attempts_done')}/{gw_latest.get('attempts_planned')}"
               f" попыток")
        lines.append(f"Последняя серия: {att} · RTT ср {_fmt_ms(gw_latest.get('avg_rtt_ms'))}"
                     f" · потери {_fmt_pct(gw_latest.get('loss_pct'))}")
        direct = gw_latest.get("direct_count") or 0
        derp = gw_latest.get("derp_count") or 0
        lines.append(f"Direct {direct} · DERP {derp}")
        age = f" · {_fmt_age(now_ts - gw_latest['ts'])}" if now_ts else ""
        lines.append(f"_Замер: {_fmt_ts(gw_latest['ts'])}{age}_")
    else:
        lines.append("_Нет сохранённых серий (выполните «🌉 Gateway»)._")
    lines.append("")

    lines.append("*5. HTTPS health*")
    if https:
        for p in https[:8]:
            lines.append(_fmt_probe(p))
    else:
        lines.append("🔍 HTTPS-пробы не выполнялись")
    lines.append("")

    lines.append("*Сводка (вероятная локализация)*")
    lines.append(_diag_summary(defaults, tcp, dns, https, peer_entry, gw_latest))
    return _clamp("\n".join(lines))


def _diag_summary(defaults, tcp, dns, https, peer_entry, gw_latest) -> str:
    """Probable localization only (spec §7). UNKNOWN data never implies a
    specific fault."""
    all_probes = tcp + dns + https
    decided = [p for p in all_probes if p.get("ok") is not None]
    if not defaults:
        return "🔴 Проблема, вероятно, в локальном сегменте: нет маршрута по умолчанию."
    if not all_probes:
        return "🔍 Данных недостаточно для локализации (пробы не выполнялись)."
    if not decided:
        return "🔍 Данных недостаточно для локализации (нет определённых результатов)."
    internet_up = (any(p.get("ok") is True for p in tcp)
                   or any(p.get("ok") is True for p in https))
    if _all_failed(tcp) and _all_failed(dns):
        return "🔴 Внешний канал, вероятно, недоступен: не проходят ни IP-пробы, ни DNS."
    if _all_failed(tcp):
        return "🔴 Внешний канал, вероятно, недоступен: все IP-пробы не прошли."
    if _all_failed(dns) and internet_up:
        return "🟠 Вероятно, проблема с DNS: IP-пробы при этом проходят."
    if isinstance(peer_entry, dict) and peer_entry.get("online") is False:
        return ("🟠 Интернет работает; вероятно, проблема на стороне Tailscale "
                "или удалённого узла (peer offline).")
    if internet_up and isinstance(gw_latest, dict) \
            and isinstance(gw_latest.get("loss_pct"), (int, float)) \
            and float(gw_latest["loss_pct"]) > 0:
        return (f"🟡 Интернет работает; вероятно, деградация канала до gateway "
                f"(последняя серия: потери {_fmt_pct(gw_latest['loss_pct'])}).")
    if _all_failed(https) and internet_up:
        return ("🟠 Вероятно, проблемы TLS/HTTP на уровне отдельных целей "
                "(IP-пробы проходят).")
    if internet_up and peer_entry is None:
        return ("🟡 Интернет работает; peer не найден — состояние "
                "Tailscale-сегмента UNKNOWN.")
    return "🟢 Явных проблем не обнаружено по доступным данным."


def netc_kb_rows(show_30d: bool = False) -> List[List[Any]]:
    """Network Center inline keyboard rows: (text, callback_data) tuples.

    Callback data stays far below the 64-byte Telegram limit. The 30-day
    history button appears only when older data actually exists (bot.py
    checks the store before rebuilding the keyboard).
    """
    rows: List[List[Any]] = [
        [("🔍 Проверить сеть", "netc:check")],
        [("🔌 Интерфейсы", "netc:iface"), ("🧭 Маршруты", "netc:routes")],
        [("🌐 DNS", "netc:dns"), ("🧪 DNS-диагностика", "netc:dnsdiag")],
        [("🔐 Tailscale", "netc:ts")],
        [("🌉 Gateway", "netc:gw")],
        [("📊 1ч", "netc:hist1"), ("📊 24ч", "netc:hist24"), ("📊 7д", "netc:hist7")],
    ]
    mid: List[Any] = []
    if show_30d:
        mid.append(("📊 30д", "netc:hist30"))
    mid.append(("🧩 Диагностика", "netc:diag"))
    rows.append(mid)
    rows.append([("🛰 VPN", "netc:vpn"), ("☁️ Cloud.ru", "netc:cloud")])
    rows.append([("🐳 Docker сети", "netc:dnet"), ("🗺 Топология", "netc:topo")])
    rows.append([("📈 Трафик", "netc:net")])
    rows.append([("◀️ Меню", "netc:menu")])
    return rows