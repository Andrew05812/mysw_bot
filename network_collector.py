"""
network_collector.py - Network data collection & parsing (mysw_bot 3.7.0)

Pure parsing functions over `ip -j` JSON output and /sys/class/net counters,
plus a batched host snapshot script (ONE ssh round trip for addr/link/routes/
rules/counters) and a reset-safe RateCalculator.

Strictly read-only: this module never mutates interfaces, routes, DNS or
anything else on the host (spec 3.7.0 section 2).
"""

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

SYSFS_NET_DIR = "/sys/class/net"

# Batched host snapshot: a single command returns everything the Network
# Center needs. Strictly read-only ip/ss-free inspection.
SNAPSHOT_SCRIPT = (
    "python3 - <<'PYEOF'\n"
    "import json, subprocess, os\n"
    "def run(*cmd):\n"
    "    try:\n"
    "        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)\n"
    "        return r.stdout\n"
    "    except Exception:\n"
    "        return ''\n"
    "def jparse(s):\n"
    "    try:\n"
    "        return json.loads(s) if s.strip() else None\n"
    "    except Exception:\n"
    "        return None\n"
    "counters = {}\n"
    "base = '/sys/class/net'\n"
    "try:\n"
    "    for name in os.listdir(base):\n"
    "        d = {}\n"
    "        for key in ('rx_bytes', 'tx_bytes', 'rx_errors', 'tx_errors',\n"
    "                    'rx_dropped', 'tx_dropped'):\n"
    "            try:\n"
    "                p = os.path.join(base, name, 'statistics', key)\n"
    "                with open(p) as f:\n"
    "                    d[key] = int(f.read().strip())\n"
    "            except Exception:\n"
    "                pass\n"
    "        if d:\n"
    "            counters[name] = d\n"
    "except Exception:\n"
    "    pass\n"
    "out = {\n"
    "  'addr': jparse(run('ip', '-j', 'addr')),\n"
    "  'link': jparse(run('ip', '-j', 'link')),\n"
    "  'route4': jparse(run('ip', '-j', '-4', 'route', 'show')),\n"
    "  'route6': jparse(run('ip', '-j', '-6', 'route', 'show')),\n"
    "  'rules': jparse(run('ip', '-j', 'rule', 'show')),\n"
    "  'counters': counters,\n"
    "}\n"
    "print(json.dumps(out, ensure_ascii=False))\n"
    "PYEOF"
)


def classify_iface(name: str) -> str:
    """Classify interface into a kind used for grouping and display."""
    n = (name or "").lower()
    if n == "lo":
        return "loopback"
    if n.startswith("veth"):
        return "veth"
    if n.startswith("br-") or n == "docker0":
        return "docker_bridge"
    if n.startswith(("tailscale", "tun", "tap", "wg", "ppp")):
        return "vpn_tunnel"
    if n.startswith(("wlan", "wlp", "wlx")):
        return "wifi"
    if n.startswith(("en", "eth")):
        return "ethernet"
    return "other"


VIRTUAL_KINDS = {"veth", "docker_bridge", "vpn_tunnel", "loopback"}


def parse_interfaces(addr: Any, link: Any = None) -> List[Dict[str, Any]]:
    """Parse `ip -j addr` (+ optional `ip -j link`) into interface dicts.

    Unknown state stays None: callers must render UNKNOWN, never NORMAL.
    """
    links: Dict[str, Dict[str, Any]] = {}
    for l in link or []:
        if not isinstance(l, dict):
            continue
        # `ip -j link` gives bare flags (["UP","LOWER_UP"]); older text output
        # leaks "<LOOPBACK,UP,LOWER_UP>" tokens. Normalize both forms.
        flags: set = set()
        for f in l.get("flags") or []:
            for tok in str(f).strip("<> ").split(","):
                if tok:
                    flags.add(tok.strip().upper())
        links[l.get("ifname", "")] = {
            "up": "UP" in flags if flags else None,
            "lower_up": "LOWER_UP" in flags if flags else None,
            "operstate": l.get("operstate", "UNKNOWN"),
            "mtu": l.get("mtu"),
        }
    result = []
    for dev in addr or []:
        if not isinstance(dev, dict):
            continue
        name = dev.get("ifname", "")
        li = links.get(name, {})
        mac = dev.get("address") or None
        if mac in ("00:00:00:00:00:00", None):
            mac = None
        ipv4, ipv6 = [], []
        for a in dev.get("addr_info") or []:
            if not isinstance(a, dict):
                continue
            entry = {"ip": a.get("local", ""), "prefixlen": a.get("prefixlen")}
            fam = a.get("family", "")
            if fam == "inet":
                ipv4.append(entry)
            elif fam == "inet6":
                ipv6.append(entry)
        kind = classify_iface(name)
        result.append({
            "name": name,
            "kind": kind,
            "mac": mac,
            "up": li.get("up"),
            "lower_up": li.get("lower_up"),
            "operstate": li.get("operstate", "UNKNOWN"),
            "mtu": dev.get("mtu") or li.get("mtu"),
            "ipv4": ipv4,
            "ipv6": ipv6,
            "is_virtual": kind in VIRTUAL_KINDS,
        })
    return result


def parse_routes(routes: Any) -> List[Dict[str, Any]]:
    """Parse `ip -j route show` output (IPv4 and/or IPv6 combined)."""
    out = []
    for r in routes or []:
        if not isinstance(r, dict):
            continue
        out.append({
            "iface": r.get("dev"),
            "dst": r.get("dst"),
            "gateway": r.get("gateway"),
            "metric": r.get("metric"),
            "scope": r.get("scope"),
            "proto": r.get("proto"),
            "src": r.get("prefsrc"),
        })
    return out


def default_routes(routes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """All default routes sorted by metric. Multiple defaults are NOT an error
    (spec 3.7.0 section 5): return them all, let the UI/alerts decide."""
    defaults = [r for r in routes if r.get("dst") == "default"]
    return sorted(defaults, key=lambda r: (r.get("metric") is None,
                                           r.get("metric") or 0))


def active_gateway(routes: List[Dict[str, Any]]) -> Optional[str]:
    """Gateway of the lowest-metric default route, or None."""
    ds = default_routes(routes)
    return ds[0].get("gateway") if ds else None


def parse_rules(rules: Any) -> List[Dict[str, Any]]:
    """Parse `ip -j rule show` into a compact list."""
    out = []
    for r in rules or []:
        if not isinstance(r, dict):
            continue
        out.append({
            "priority": r.get("priority"),
            "src": r.get("src"),
            "dst": r.get("dst"),
            "table": r.get("tables"),
            "action": r.get("action"),
        })
    return out


def read_counters(sysfs_dir: str = SYSFS_NET_DIR) -> Dict[str, Dict[str, int]]:
    """Read per-interface counters from /sys/class/net (locally or from
    a snapshot dict). Returns {iface: {rx_bytes, tx_bytes, errors, dropped}}."""
    out: Dict[str, Dict[str, int]] = {}
    try:
        names = sorted(os.listdir(sysfs_dir))
    except OSError:
        return out
    for name in names:
        stats_dir = os.path.join(sysfs_dir, name, "statistics")
        d: Dict[str, int] = {}
        for key in ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                    "rx_dropped", "tx_dropped"):
            try:
                with open(os.path.join(stats_dir, key), "r") as f:
                    d[key] = int(f.read().strip())
            except (OSError, ValueError):
                pass
        if d:
            d["errors"] = d.get("rx_errors", 0) + d.get("tx_errors", 0)
            d["dropped"] = d.get("rx_dropped", 0) + d.get("tx_dropped", 0)
            out[name] = d
    return out


def counters_from_snapshot(snapshot: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """Normalize counters section from a host SNAPSHOT_SCRIPT output."""
    raw = (snapshot or {}).get("counters") or {}
    out: Dict[str, Dict[str, int]] = {}
    if not isinstance(raw, dict):
        return out
    for name, d in raw.items():
        if not isinstance(d, dict):
            continue
        entry = {}
        for key in ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                    "rx_dropped", "tx_dropped"):
            v = d.get(key)
            if isinstance(v, int):
                entry[key] = v
        if entry:
            entry["errors"] = entry.get("rx_errors", 0) + entry.get("tx_errors", 0)
            entry["dropped"] = entry.get("rx_dropped", 0) + entry.get("tx_dropped", 0)
            out[name] = entry
    return out


class RateCalculator:
    """Reset-safe per-interface rate calculation.

    When a counter goes backwards (interface recreated, driver reset),
    the delta is DISCARDED - never reported as a huge bogus rate
    (spec 3.7.0 section 13.1).
    """

    def __init__(self) -> None:
        self._prev: Dict[str, Tuple[float, int, int]] = {}

    def update(self, iface: str, rx: int, tx: int, ts: Optional[float] = None
               ) -> Optional[Tuple[float, float]]:
        """Feed a counter sample; returns (rx_bps, tx_bps) or None."""
        if ts is None:
            ts = time.time()
        rx = int(rx)
        tx = int(tx)
        prev = self._prev.get(iface)
        self._prev[iface] = (ts, rx, tx)
        if prev is None:
            return None
        pts, prx, ptx = prev
        dt = ts - pts
        if dt <= 0:
            return None
        if rx < prx or tx < ptx:
            return None  # counter reset - discard, do not fabricate traffic
        return ((rx - prx) / dt, (tx - ptx) / dt)

    def forget(self, iface: str) -> None:
        self._prev.pop(iface, None)

    def clear(self) -> None:
        self._prev.clear()


def parse_resolv_conf(text: str) -> Dict[str, List[str]]:
    """Parse /etc/resolv.conf text into {'nameservers': [...], 'search': [...]}."""
    servers: List[str] = []
    search: List[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("nameserver"):
            parts = line.split()
            if len(parts) >= 2:
                servers.append(parts[1])
        elif line.startswith("search"):
            search = line.split()[1:]
    return {"nameservers": servers, "search": search}


def parse_resolvectl_dns(text: str) -> List[Dict[str, Any]]:
    """Parse `resolvectl status` per-link DNS server lines (best effort).

    Recognizes 'Link N (name):' sections and 'Current DNS Server:' /
    'DNS Servers:' entries. Read-only parsing of provided text only.
    """
    links: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("Link ") and "(" in line and ")" in line:
            current = {"link": line, "dns_servers": []}
            links.append(current)
        elif current is not None:
            if line.startswith("Current DNS Server:"):
                val = line.split(":", 1)[1].strip()
                if val and val not in current["dns_servers"]:
                    current["dns_servers"].append(val)
            elif line.startswith("DNS Servers:"):
                for tok in line.split(":", 1)[1].split():
                    if tok not in current["dns_servers"]:
                        current["dns_servers"].append(tok)
    return links
