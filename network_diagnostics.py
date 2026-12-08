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
from urllib.parse import urlsplit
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
    # Phased timing (3.7.1 §5): per-phase ms or None for phases not reached.
    # Only https probes carry this; None means "no phase data", never 0 ms.
    phases: Optional[Dict[str, Optional[float]]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind, "target": self.target, "ok": self.ok,
            "latency_ms": self.latency_ms, "error": self.error, "ts": self.ts,
            "phases": self.phases,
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


def _parse_https_target(url: str):
    parts = urlsplit(url)
    scheme = (parts.scheme or "https").lower()
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host, port, path


def https_probe(url: str, timeout: float = 5.0) -> ProbeResult:
    """Phased HTTPS probe: DNS -> TCP -> TLS -> HTTP HEAD (3.7.1 §5).

    Each phase is timed separately so a slow total can be attributed to DNS,
    TCP connect, TLS handshake or HTTP response instead of hiding behind one
    combined timeout. Per-phase timeout applies to TCP/TLS/HTTP; DNS uses the
    system resolver (socket.getaddrinfo has no timeout parameter). The total
    is the honest sum - the probe timeout is NEVER raised to hide slowness.

    Honesty rules:
    - phases not reached stay None (never reported as 0 ms);
    - error is prefixed with the failed phase and distinguishes "timeout"
      from other exceptions;
    - TLS verification stays on (ssl.create_default_context).
    """
    phases: Dict[str, Optional[float]] = {"dns_ms": None, "tcp_ms": None,
                                          "tls_ms": None, "http_ms": None,
                                          "total_ms": None}
    try:
        scheme, host, port, path = _parse_https_target(url)
    except ValueError as e:
        return ProbeResult("https", url, ok=False,
                           error=f"url: {type(e).__name__}"[:100], ts=_now())
    if not host or scheme not in ("http", "https"):
        return ProbeResult("https", url, ok=False,
                           error="unsupported url", ts=_now())

    t_start = time.monotonic()

    def elapsed_ms() -> float:
        return round((time.monotonic() - t_start) * 1000.0, 1)

    def fail(phase: str, err: str) -> ProbeResult:
        phases["total_ms"] = elapsed_ms()
        return ProbeResult("https", url, ok=False,
                           error=f"{phase}: {err}"[:100], ts=_now(),
                           phases=dict(phases))

    # -- DNS (system resolver) --
    try:
        t = time.monotonic()
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        phases["dns_ms"] = round((time.monotonic() - t) * 1000.0, 1)
    except OSError as e:  # gaierror and others
        return fail("dns", str(e) or type(e).__name__)

    # -- TCP connect (first address that works) --
    sock = None
    conn_err = "unreachable"
    t = time.monotonic()
    for family, stype, proto, _canon, addr in infos:
        s = None
        try:
            s = socket.socket(family, stype, proto)
            s.settimeout(timeout)
            s.connect(addr)
            sock = s
            break
        except OSError as e:
            conn_err = ("timeout" if isinstance(e, socket.timeout)
                        else str(e) or type(e).__name__)
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    if sock is None:
        return fail("tcp", conn_err)
    phases["tcp_ms"] = round((time.monotonic() - t) * 1000.0, 1)

    # -- TLS handshake (skipped for plain http targets) --
    tls_sock = sock
    if scheme == "https":
        try:
            t = time.monotonic()
            ctx = ssl.create_default_context()
            tls_sock = ctx.wrap_socket(sock, server_hostname=host)
            phases["tls_ms"] = round((time.monotonic() - t) * 1000.0, 1)
        except OSError as e:
            # socket.timeout is an OSError; SSLError too
            detail = ("timeout" if isinstance(e, socket.timeout)
                      else type(e).__name__)
            try:
                sock.close()
            except OSError:
                pass
            return fail("tls", detail)

    # -- HTTP HEAD --
    status = None
    try:
        t = time.monotonic()
        request = (f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\n"
                   "User-Agent: mysw-bot-netcheck/1.0\r\nAccept: */*\r\n"
                   "Connection: close\r\n\r\n").encode("ascii")
        tls_sock.sendall(request)
        chunks = []
        total = 0
        while b"\r\n\r\n" not in b"".join(chunks) and total < 16384:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        head = b"".join(chunks).split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = head.split()
        phases["http_ms"] = round((time.monotonic() - t) * 1000.0, 1)
        if len(parts) < 2 or not parts[1].isdigit():
            return fail("http", "no status line")
        status = int(parts[1])
    except OSError as e:
        return fail("http", "timeout" if isinstance(e, socket.timeout)
                    else str(e) or type(e).__name__)
    finally:
        try:
            tls_sock.close()
        except OSError:
            pass

    ok = 200 <= status < 400
    phases["total_ms"] = elapsed_ms()
    return ProbeResult("https", url, ok=ok, latency_ms=phases["total_ms"],
                       error=None if ok else f"status={status}",
                       ts=_now(), phases=dict(phases))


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


# ---- Gateway reliability series (spec 3.8.1 section 4) ----------------------
# The series is N separate `tailscale ping -c 1 --timeout T <peer>` runs.
# Rationale (tailscale 1.104.7 `ping --help`): the CLI stops early once a
# direct path is established (--until-direct defaults to true) and shares one
# verdict per invocation, so a single multi-ping run cannot give honest
# per-attempt evidence. One process per attempt yields per-attempt RTT and
# per-attempt path (a series may legitimately switch Direct <-> DERP).
# Honesty rules:
#   * RTT of a failed attempt is None, never 0;
#   * loss is computed only over attempts with a definite result
#     (ok True/False); "unknown" attempts (CLI missing, garbage output)
#     are reported separately and never counted as losses;
#   * a series that stopped early (series timeout) or has too few decided
#     attempts is INCOMPLETE -> ok=None (UNKNOWN), never 0% loss or "down".

_GW_PEER_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,252})[a-zA-Z0-9]$")


@dataclass
class GatewayAttempt:
    no: int                          # 1-based attempt number within the series
    ts: Optional[float]              # wall-clock ts when the attempt finished
    ok: Optional[bool]               # True=pong, False=fail/timeout, None=no evidence
    rtt_ms: Optional[float] = None   # None for failed attempts (never 0)
    error: Optional[str] = None
    path: Optional[str] = None       # "direct" | "derp" | None (no reply)

    def to_dict(self) -> Dict[str, Any]:
        return {"no": self.no, "ts": self.ts, "ok": self.ok,
                "rtt_ms": self.rtt_ms, "error": self.error, "path": self.path}


def classify_ping_output(output: str) -> Dict[str, Any]:
    """Classify one `tailscale ping -c 1` invocation (single attempt evidence).

    Returns {ok, rtt_ms, error, path}. ok=None when the output carries no
    evidence at all (CLI missing, empty/garbage) - UNKNOWN, never a failure.
    """
    text = str(output or "")
    stats = parse_tailscale_ping_output(text)
    if stats["replies"]:
        lats = stats["latencies_ms"]
        rtt = round(sum(lats) / len(lats), 1)
        paths = stats["paths"]
        if "derp" in paths and "direct" not in paths:
            path = "derp"
        elif "direct" in paths:
            path = "direct"
        else:
            path = None
        return {"ok": True, "rtt_ms": rtt, "error": None, "path": path}
    if stats["no_reply_evidence"]:
        return {"ok": False, "rtt_ms": None, "error": "no reply from peer", "path": None}
    if _TS_TIMEOUT_RE.search(text):
        return {"ok": False, "rtt_ms": None, "error": "timeout", "path": None}
    if not text.strip():
        return {"ok": None, "rtt_ms": None, "error": "no output", "path": None}
    return {"ok": None, "rtt_ms": None, "error": "unrecognized output", "path": None}


def summarize_gateway_series(peer: str, planned: int,
                             attempts: List[GatewayAttempt],
                             duration_ms: Optional[float] = None,
                             stop_reason: Optional[str] = None) -> Dict[str, Any]:
    """Aggregate per-attempt evidence into a series summary.

    Keys are a superset of summarize_tailscale_ping() (peer/attempts/replies/
    latency_ms/min/max/loss_pct/path/error/ts) so the existing alert
    observation builder keeps working, plus attempts_done/failures/unknown/
    jitter_ms/direct_count/derp_count/path_changes/duration_ms/stop_reason/
    complete/status.
    """
    planned = max(1, int(planned or 1))
    done = len(attempts)
    ok_list = [a for a in attempts if a.ok is True]
    bad_list = [a for a in attempts if a.ok is False]
    unk_list = [a for a in attempts if a.ok is None]
    lats = [a.rtt_ms for a in ok_list if a.rtt_ms is not None]
    direct = sum(1 for a in attempts if a.path == "direct")
    derp = sum(1 for a in attempts if a.path == "derp")
    seq = [a.path for a in attempts if a.path in ("direct", "derp")]
    path_changes = sum(1 for i in range(1, len(seq)) if seq[i] != seq[i - 1])

    result: Dict[str, Any] = {
        "peer": peer,
        "attempts": planned,
        "attempts_done": done,
        "replies": len(ok_list),
        "failures": len(bad_list),
        "unknown": len(unk_list),
        "latency_ms": round(sum(lats) / len(lats), 1) if lats else None,
        "min_latency_ms": round(min(lats), 1) if lats else None,
        "max_latency_ms": round(max(lats), 1) if lats else None,
        "jitter_ms": round(max(lats) - min(lats), 1) if len(lats) > 1 else None,
        "loss_pct": None,
        "path": "unknown",
        "direct_count": direct,
        "derp_count": derp,
        "path_changes": path_changes,
        "error": None,
        "ts": _now(),
        "duration_ms": round(duration_ms, 1) if duration_ms is not None else None,
        "stop_reason": stop_reason,
        "complete": done == planned and stop_reason is None,
        "status": "unknown",
    }
    if direct and derp:
        result["path"] = "mixed"
    elif direct:
        result["path"] = "direct"
    elif derp:
        result["path"] = "derp"

    # Loss only over decided attempts; unknowns are not failures (3.8.1 §4).
    decided = len(ok_list) + len(bad_list)
    if decided:
        result["loss_pct"] = round(100.0 * len(bad_list) / decided, 1)

    # Insufficient sample -> UNKNOWN, regardless of what few attempts showed.
    min_decided = min(5, planned)
    if decided < min_decided or stop_reason is not None or done == 0:
        result["ok"] = None
        result["status"] = "incomplete" if (stop_reason is not None or done < planned) else "unknown"
        if unk_list and not bad_list and not ok_list:
            errs = sorted({a.error for a in unk_list if a.error})
            if errs:
                result["error"] = ("no usable output: " + "; ".join(errs))[:100]
        return result

    if not ok_list:
        result["ok"] = False
        result["status"] = "down"
        errs = sorted({a.error for a in bad_list if a.error})
        result["error"] = "; ".join(errs)[:100] or "no reply from peer"
    elif not bad_list and not unk_list:
        result["ok"] = True
        result["status"] = "ok"
    else:
        # Reachable but degraded: losses and/or unknown attempts alongside replies.
        result["ok"] = True
        result["status"] = "degraded"
        if unk_list:
            errs = sorted({a.error for a in unk_list if a.error})
            if errs:
                result["error"] = ("partial: " + "; ".join(errs))[:100]
    return result


def run_gateway_ping_series(peer: str, gw_cfg: Dict[str, Any], run_cmd,
                            sleep=time.sleep) -> Dict[str, Any]:
    """Blocking series runner (spec 3.8.1 §4). Call via asyncio.to_thread.

    run_cmd(command: str, timeout_sec: int) -> str: injectable host wrapper
    (bot.py adapts host_run; tests inject a fake - no real network here).
    sleep: injectable pause between attempts (tests pass a no-op).

    The peer is re-validated here (defense in depth: config is DATA, and a
    hand-edited file must never reach the shell). All other interpolations
    are ints/floats, so no shell metacharacters can enter the command.
    """
    gw_cfg = gw_cfg or {}
    if not isinstance(peer, str) or not _GW_PEER_RE.match(peer):
        return summarize_gateway_series(str(peer)[:64], 1, [], stop_reason="invalid peer")
    try:
        planned = int(gw_cfg.get("attempts", 10))
    except (TypeError, ValueError):
        planned = 10
    planned = max(2, min(20, planned))
    try:
        per_attempt = float(gw_cfg.get("timeout_sec", 5.0))
    except (TypeError, ValueError):
        per_attempt = 5.0
    per_attempt = max(1.0, min(30.0, per_attempt))
    try:
        interval = float(gw_cfg.get("interval_sec", 1.0))
    except (TypeError, ValueError):
        interval = 1.0
    interval = max(0.0, min(10.0, interval))
    try:
        series_timeout = float(gw_cfg.get("series_timeout_sec", 90.0))
    except (TypeError, ValueError):
        series_timeout = 90.0
    series_timeout = max(10.0, min(600.0, series_timeout))

    attempts: List[GatewayAttempt] = []
    stop_reason: Optional[str] = None
    t0 = time.monotonic()
    for i in range(1, planned + 1):
        remaining = series_timeout - (time.monotonic() - t0)
        if remaining <= 0:
            stop_reason = "series_timeout"
            break
        wall = min(int(per_attempt) + 5, max(1, int(remaining) + 1))
        cmd = (f"timeout {wall} tailscale ping -c 1 "
               f"--timeout {per_attempt:g}s {peer}")
        try:
            out = run_cmd(cmd, wall)
        except Exception as e:  # host/SSH error: evidence-free attempt, not a loss
            out = ""
            cls = {"ok": None, "rtt_ms": None,
                   "error": f"run error: {type(e).__name__}"[:60], "path": None}
        else:
            cls = classify_ping_output(out)
        attempts.append(GatewayAttempt(no=i, ts=_now(), ok=cls["ok"],
                                       rtt_ms=cls["rtt_ms"], error=cls["error"],
                                       path=cls["path"]))
        if i < planned:
            left = series_timeout - (time.monotonic() - t0)
            nap = min(interval, max(0.0, left))
            if nap > 0:
                sleep(nap)
            if series_timeout - (time.monotonic() - t0) <= 0:
                stop_reason = "series_timeout"
    duration_ms = (time.monotonic() - t0) * 1000.0
    result = summarize_gateway_series(peer, planned, attempts,
                                      duration_ms=duration_ms,
                                      stop_reason=stop_reason)
    # Per-attempt detail for history storage (3.8.1 §5). Additive key: the
    # alert observation builder and UI never read it.
    result["attempts_detail"] = [a.to_dict() for a in attempts]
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
