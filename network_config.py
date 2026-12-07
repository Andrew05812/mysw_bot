"""
network_config.py - Network Center configuration (mysw_bot 3.7.0)

Loads data/network_config.json, validates everything against bounds and
safe character sets, falls back to defaults on any error.

Design rules (spec 3.7.0 section 17):
- Config values are DATA, never commands. No field is ever passed to a shell.
- Probe targets are validated hostnames/IPs/https URLs only.
- Missing/corrupt config file -> defaults (never crashes the bot).
"""

import copy
import ipaddress
import json
import os
import re
from typing import Any, Dict

CONFIG_FILENAME = "network_config.json"

DEFAULT_CONFIG: Dict[str, Any] = {
    "collect_interval_sec": 300,
    "probe": {
        "tcp_targets": [
            {"host": "1.1.1.1", "port": 443},
            {"host": "8.8.8.8", "port": 53},
        ],
        "https_targets": [
            "https://1.1.1.1/",
            "https://www.gstatic.com/generate_204",
        ],
        "dns_domains": ["google.com", "cloudflare.com"],
        "timeout_sec": 5.0,
    },
    "dns": {
        "latency_warn_ms": 300.0,
        "latency_crit_ms": 1500.0,
    },
    "connectivity": {
        "latency_warn_ms": 150.0,
        "latency_crit_ms": 800.0,
        "min_https_ok": 1,
    },
    # 3.7.1 gateway diagnostics (tailscale ping to the gateway peer).
    # Threshold rationale: DERP relay measured 102-135 ms (2026-12-06);
    # warn 200 ms tolerates normal DERP jitter, crit 500 ms means a real
    # degradation. Attempts are bounded (2-8) so one tick stays cheap.
    # UNKNOWN (CLI missing / no replies) never maps to 0 ms or 0% loss.
    "tailscale_gateway": {
        "enabled": True,
        "peer": "mysw-gw",
        "timeout_sec": 15.0,
        "attempts": 3,
        "latency_warn_ms": 200.0,
        "latency_crit_ms": 500.0,
        "loss_warn_pct": 20.0,
        "loss_crit_pct": 50.0,
    },
    "critical": {
        "interfaces": ["wlp3s0"],
        "tailscale_peers": ["mysw-gw"],
    },
    "ui": {
        "show_down_optional": True,
        "max_route_rows": 30,
    },
}

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,15}$")


def _num(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _int_in(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _bool(value: Any, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def _valid_ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _safe_hostname(host: Any) -> bool:
    return isinstance(host, str) and bool(_HOSTNAME_RE.match(host))


def _safe_list(value: Any, pattern: re.Pattern, limit: int = 20) -> list:
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:limit]:
        if isinstance(item, str) and pattern.match(item):
            out.append(item)
    return out


def validate_config(raw: Any) -> Dict[str, Any]:
    """Validate raw dict against defaults; unknown keys dropped, bad values replaced."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg

    cfg["collect_interval_sec"] = _int_in(raw.get("collect_interval_sec"), 300, 60, 3600)

    probe = raw.get("probe") if isinstance(raw.get("probe"), dict) else {}
    tcp = []
    raw_tcp = probe.get("tcp_targets")
    if isinstance(raw_tcp, list):
        for t in raw_tcp[:6]:
            if isinstance(t, dict):
                host = t.get("host")
                port = _int_in(t.get("port"), 0, 0, 65535)
                if (_safe_hostname(host) or _valid_ip(host)) and 1 <= port <= 65535:
                    tcp.append({"host": host, "port": port})
    if tcp:
        cfg["probe"]["tcp_targets"] = tcp
    https = []
    raw_https = probe.get("https_targets")
    if isinstance(raw_https, list):
        for u in raw_https[:5]:
            if isinstance(u, str) and u.startswith("https://") and len(u) <= 200 \
                    and _safe_hostname(u[8:].split("/")[0]):
                https.append(u)
    if https:
        cfg["probe"]["https_targets"] = https
    domains = _safe_list(probe.get("dns_domains"), _HOSTNAME_RE, 8)
    if domains:
        cfg["probe"]["dns_domains"] = domains
    cfg["probe"]["timeout_sec"] = _num(probe.get("timeout_sec"), 5.0, 1.0, 30.0)

    dns = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}
    cfg["dns"]["latency_warn_ms"] = _num(dns.get("latency_warn_ms"), 300.0, 10.0, 10000.0)
    cfg["dns"]["latency_crit_ms"] = _num(dns.get("latency_crit_ms"), 1500.0, 100.0, 30000.0)

    conn = raw.get("connectivity") if isinstance(raw.get("connectivity"), dict) else {}
    cfg["connectivity"]["latency_warn_ms"] = _num(conn.get("latency_warn_ms"), 150.0, 10.0, 10000.0)
    cfg["connectivity"]["latency_crit_ms"] = _num(conn.get("latency_crit_ms"), 800.0, 50.0, 30000.0)
    cfg["connectivity"]["min_https_ok"] = _int_in(conn.get("min_https_ok"), 1, 1, 5)

    gw = raw.get("tailscale_gateway") if isinstance(raw.get("tailscale_gateway"), dict) else {}
    cfg["tailscale_gateway"]["enabled"] = _bool(gw.get("enabled"), True)
    peer = gw.get("peer")
    if _safe_hostname(peer):
        cfg["tailscale_gateway"]["peer"] = peer
    cfg["tailscale_gateway"]["timeout_sec"] = _num(gw.get("timeout_sec"), 15.0, 3.0, 60.0)
    cfg["tailscale_gateway"]["attempts"] = _int_in(gw.get("attempts"), 3, 2, 8)
    cfg["tailscale_gateway"]["latency_warn_ms"] = _num(gw.get("latency_warn_ms"), 200.0, 10.0, 10000.0)
    cfg["tailscale_gateway"]["latency_crit_ms"] = _num(gw.get("latency_crit_ms"), 500.0, 50.0, 30000.0)
    cfg["tailscale_gateway"]["loss_warn_pct"] = _num(gw.get("loss_warn_pct"), 20.0, 0.0, 100.0)
    cfg["tailscale_gateway"]["loss_crit_pct"] = _num(gw.get("loss_crit_pct"), 50.0, 0.0, 100.0)

    crit = raw.get("critical") if isinstance(raw.get("critical"), dict) else {}
    ifaces = _safe_list(crit.get("interfaces"), _IFACE_RE, 8)
    if ifaces:
        cfg["critical"]["interfaces"] = ifaces
    peers = _safe_list(crit.get("tailscale_peers"), _HOSTNAME_RE, 10)
    if peers:
        cfg["critical"]["tailscale_peers"] = peers

    ui = raw.get("ui") if isinstance(raw.get("ui"), dict) else {}
    cfg["ui"]["show_down_optional"] = _bool(ui.get("show_down_optional"), True)
    cfg["ui"]["max_route_rows"] = _int_in(ui.get("max_route_rows"), 30, 5, 100)

    return cfg


def load_network_config(data_dir: str) -> Dict[str, Any]:
    """Load config from data_dir/network_config.json; defaults on any problem."""
    path = os.path.join(data_dir, CONFIG_FILENAME)
    try:
        with open(path, "r", encoding="utf-8") as f:
            return validate_config(json.load(f))
    except (OSError, json.JSONDecodeError):
        return copy.deepcopy(DEFAULT_CONFIG)


def save_network_config(cfg: Dict[str, Any], data_dir: str) -> bool:
    """Atomically save validated config. Returns True on success."""
    validated = validate_config(cfg)
    path = os.path.join(data_dir, CONFIG_FILENAME)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(validated, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
