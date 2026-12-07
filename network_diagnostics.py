"""
network_diagnostics.py - Connectivity probes (mysw_bot 3.7.0)

Read-only probes only: TCP connect, minimal DNS query over UDP (no new
dependencies), HTTPS HEAD. ICMP/ping is NOT used - it requires root which
the bot does not have (spec 3.7.0 section 6: "don't rely on ping alone").

Heavy diagnostics (tracepath) are a separate explicit function, never part
of periodic collection (spec 3.7.0 section 6).

All functions are pure/blocking - run them via asyncio.to_thread.
"""

import concurrent.futures
import re
import socket
import ssl
import struct
import time
import random
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import network_collector as nc


@dataclass
class ProbeResult:
    kind: str                    # tcp | dns | https | tracepath
    target: str
    ok: Optional[bool] = None    # None = not executed -> UNKNOWN, never NORMAL
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    ts: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind, "target": self.target, "ok": self.ok,
            "latency_ms": self.latency_ms, "error": self.error, "ts": self.ts,
        }


def _now() -> float:
    return time.time()


def tcp_probe(host: str, port: int, timeout: float = 5.0) -> ProbeResult:
    """TCP connect probe. Succeeds if the connection opens."""
    target = f"{host}:{port}"
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            lat = (time.monotonic() - t0) * 1000.0
            return ProbeResult("tcp", target, ok=True, latency_ms=round(lat, 1), ts=_now())
    except socket.timeout:
        return ProbeResult("tcp", target, ok=False, error="timeout", ts=_now())
    except OSError as e:
        return ProbeResult("tcp", target, ok=False, error=str(e)[:100], ts=_now())


def https_probe(url: str, timeout: float = 5.0) -> ProbeResult:
    """HTTPS HEAD request with normal TLS verification."""
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "mysw-bot-netcheck/1.0"})
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            lat = (time.monotonic() - t0) * 1000.0
            ok = 200 <= resp.status < 400
            return ProbeResult("https", url, ok=ok, latency_ms=round(lat, 1),
                               error=None if ok else f"status={resp.status}", ts=_now())
    except Exception as e:
        return ProbeResult("https", url, ok=False, error=f"{type(e).__name__}: {e}"[:100], ts=_now())


def _build_dns_query(tid: int, domain: str) -> bytes:
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def dns_query(server: str, domain: str, timeout: float = 5.0) -> ProbeResult:
    """Minimal DNS A-query over UDP against an explicit resolver.

    A server that answers NXDOMAIN/SERVFAIL with a valid header still proves
    the resolver works at IP level: ok=True for NXDOMAIN (server is fine,
    domain missing), ok=False for timeout/no-answer/rcode errors.
    """
    target = f"{domain}@{server}"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    tid = random.randint(0, 0xFFFF)
    try:
        t0 = time.monotonic()
        sock.sendto(_build_dns_query(tid, domain), (server, 53))
        data, _ = sock.recvfrom(2048)
        lat = (time.monotonic() - t0) * 1000.0
        if len(data) < 12:
            return ProbeResult("dns", target, ok=False, error="short response",
                               ts=_now())
        rid, flags, _qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        if rid != tid:
            return ProbeResult("dns", target, ok=False, error="id mismatch", ts=_now())
        rcode = flags & 0x0F
        if rcode == 0:
            return ProbeResult("dns", target, ok=True, latency_ms=round(lat, 1),
                               error=None if an else "empty answer", ts=_now())
        if rcode == 3:  # NXDOMAIN - resolver answered, domain missing
            return ProbeResult("dns", target, ok=True, latency_ms=round(lat, 1),
                               error="NXDOMAIN", ts=_now())
        return ProbeResult("dns", target, ok=False, error=f"rcode={rcode}",
                           latency_ms=round(lat, 1), ts=_now())
    except socket.timeout:
        return ProbeResult("dns", target, ok=False, error="timeout", ts=_now())
    except OSError as e:
        return ProbeResult("dns", target, ok=False, error=str(e)[:100], ts=_now())
    finally:
        sock.close()


def run_probes_batch(probe_cfg: Dict[str, Any],
                     dns_servers: Optional[List[str]] = None,
                     max_workers: int = 4) -> List[ProbeResult]:
    """Run all configured probes with bounded parallelism.

    Blocking: wrap in asyncio.to_thread at the call site. Never scans
    ports beyond the explicitly configured targets (spec 3.7.0 section 6).
    """
    probe_cfg = probe_cfg or {}
    timeout = float(probe_cfg.get("timeout_sec", 5.0))
    tasks = []
    for t in probe_cfg.get("tcp_targets", []):
        tasks.append(("tcp", t["host"], int(t["port"])))
    domains = probe_cfg.get("dns_domains", [])
    for srv in (dns_servers or [])[:3]:
        for dom in domains[:3]:
            tasks.append(("dns", srv, dom))
    for url in probe_cfg.get("https_targets", []):
        tasks.append(("https", url, None))

    results: List[ProbeResult] = []

    def _run(kind, a, b):
        if kind == "tcp":
            return tcp_probe(a, b, timeout)
        if kind == "dns":
            return dns_query(a, b, timeout)
        return https_probe(a, timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = [ex.submit(_run, k, a, b) for (k, a, b) in tasks]
        for f in concurrent.futures.as_completed(futs):
            try:
                results.append(f.result())
            except Exception:
                pass  # a failed probe must never break the batch
    return results


# ---- Tailscale gateway diagnostics (spec 3.7.1 section 4) ------------------
# Pure parsers over `tailscale ping` text output. No host access here:
# the blocking call lives in bot.py (host_run); these functions must stay
# deterministic and testable offline. Honesty rule: no replies without
# positive evidence => UNKNOWN (ok=None), never 0 ms / 0% loss.

_TS_PONG_RE = re.compile(r"pong from .* in (\d+(?:\.\d+)?)\s*ms")
_TS_NO_REPLY_RE = re.compile(r"is down or offline|no reply|failed to ping", re.IGNORECASE)
_TS_TIMEOUT_RE = re.compile(r"timed? ?out", re.IGNORECASE)


def parse_tailscale_ping_output(output: str) -> Dict[str, Any]:
    """Parse `tailscale ping` stdout/stderr into per-reply evidence."""
    out: Dict[str, Any] = {"replies": 0, "latencies_ms": [], "paths": [],
                           "no_reply_evidence": False}
    for line in str(output or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = _TS_PONG_RE.search(line)
        if m and line.lower().startswith("pong from"):
            try:
                lat = float(m.group(1))
            except ValueError:
                continue
            if not (0.0 <= lat <= 60000.0):
                continue
            out["replies"] += 1
            out["latencies_ms"].append(lat)
            out["paths"].append("derp" if "via derp(" in line.lower() else "direct")
        elif _TS_NO_REPLY_RE.search(line):
            out["no_reply_evidence"] = True
    return out


def summarize_tailscale_ping(output: str, peer: str, attempts: int) -> Dict[str, Any]:
    """Build a gateway summary from raw ping output.

    Returns: peer, ok (True/False/None), latency_ms/min/max (avg of replies,
    None when no replies), loss_pct, attempts, replies, path (direct|derp|
    unknown), error, ts. CLI-missing callers must pass output="" (-> UNKNOWN);
    this function never turns "no data" into 0 ms or healthy.
    """
    attempts = max(1, int(attempts or 1))
    stats = parse_tailscale_ping_output(output)
    replies = stats["replies"]
    lats = stats["latencies_ms"]
    result: Dict[str, Any] = {
        "peer": peer,
        "attempts": attempts,
        "replies": replies,
        "latency_ms": None,
        "min_latency_ms": None,
        "max_latency_ms": None,
        "loss_pct": None,
        "path": "unknown",
        "error": None,
        "ts": _now(),
    }
    if replies:
        result["latency_ms"] = round(sum(lats) / len(lats), 1)
        result["min_latency_ms"] = round(min(lats), 1)
        result["max_latency_ms"] = round(max(lats), 1)
        result["loss_pct"] = round(100.0 * (attempts - replies) / attempts, 1)
        if "derp" in stats["paths"] and "direct" not in stats["paths"]:
            result["path"] = "derp"
        elif "direct" in stats["paths"]:
            result["path"] = "direct"  # mixed: prefer the better path
    elif stats["no_reply_evidence"]:
        # positive evidence the peer did not answer
        result["ok"] = False
        result["loss_pct"] = 100.0
        result["error"] = "no reply from peer"
    else:
        # no output / nothing recognizable / CLI missing => UNKNOWN
        result["ok"] = None
    if result.get("ok") is None and replies:
        result["ok"] = True
    return result


# Layered connectivity states (spec 3.7.0 section 3).
ST_UNKNOWN = "UNKNOWN"
ST_INTERFACE_DOWN = "INTERFACE_DOWN"
ST_NO_DEFAULT_ROUTE = "NO_DEFAULT_ROUTE"
ST_DNS_FAILURE = "DNS_FAILURE"
ST_GATEWAY_UNREACHABLE = "GATEWAY_UNREACHABLE"
ST_INTERNET_OK = "INTERNET_OK"
ST_PARTIAL = "PARTIAL"
ST_INTERNET_UNAVAILABLE = "INTERNET_UNAVAILABLE"


def evaluate_connectivity(interfaces: List[Dict[str, Any]],
                          routes: List[Dict[str, Any]],
                          results: List[ProbeResult],
                          min_https_ok: int = 1) -> Dict[str, Any]:
    """Layered assessment: interface -> route -> DNS/IP -> HTTPS.

    Rules (spec 3.7.0 section 3):
    - never return NORMAL/OK when probes were not executed (-> UNKNOWN)
    - one working external address does not make the network healthy
      (mixed results -> PARTIAL)
    - distinguish DNS failure from full internet loss
    """
    executed = [r for r in results if r.ok is not None]
    detail = ""

    phys = [i for i in interfaces if not i.get("is_virtual")]
    if phys and not any(i.get("up") for i in phys):
        return {"state": ST_INTERFACE_DOWN,
                "detail": "all physical interfaces down",
                "evidence": [i["name"] for i in phys]}
    if interfaces and not nc.default_routes(routes):
        return {"state": ST_NO_DEFAULT_ROUTE,
                "detail": "no default route in routing table",
                "evidence": []}
    if not executed:
        return {"state": ST_UNKNOWN,
                "detail": "probes not executed",
                "evidence": []}

    dns_rs = [r for r in executed if r.kind == "dns"]
    tcp_rs = [r for r in executed if r.kind == "tcp"]
    https_rs = [r for r in executed if r.kind == "https"]

    dns_ok = any(r.ok for r in dns_rs) if dns_rs else None
    ip_ok = any(r.ok for r in tcp_rs) if tcp_rs else None

    all_ok = all(r.ok for r in executed)
    any_ok = any(r.ok for r in executed)

    if all_ok:
        return {"state": ST_INTERNET_OK, "detail": "all executed probes ok",
                "evidence": [r.target for r in executed]}
    if not any_ok:
        # nothing works: check which layer explains it
        if dns_rs and not dns_ok and (ip_ok is None or not ip_ok) and not https_rs:
            return {"state": ST_DNS_FAILURE, "detail": "all DNS probes failed",
                    "evidence": [r.target for r in executed]}
        return {"state": ST_INTERNET_UNAVAILABLE,
                "detail": "all probes failed (interface up, route present)",
                "evidence": [f"{r.kind}:{r.target}" for r in executed]}
    # mixed: partial connectivity, name the failing layers
    failing = sorted({r.kind for r in executed if not r.ok})
    state = ST_PARTIAL
    if dns_rs and not dns_ok and not https_rs and not tcp_rs:
        state = ST_DNS_FAILURE
    detail = "failing probes: " + ", ".join(failing)
    return {"state": state, "detail": detail,
            "evidence": [f"{r.kind}:{r.target} FAIL" for r in executed if not r.ok]}
