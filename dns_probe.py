"""dns_probe.py - DNS diagnostics for 3.9.0 (spec §5).

Read-only, dependency-free probes with EXACT error classification. The
historical case this module exists for: an IPv6 resolver (e.g. Tailscale's
``fd7a:115c:a1e0::53``) unreachable because the host lacks an IPv6 route -
that must be reported as ``address_family_unsupported`` /
``network_unreachable``, never as a generic failure or, worse, as DNS being
healthy.

Hard rules (spec §5):
- An open TCP/53 port is NOT proof of a working resolver: only real queries
  count as evidence.
- System resolver (getaddrinfo) is probed separately from direct queries so
  "resolver broken" and "DNS down" are distinguishable.
- No data -> UNKNOWN, never NORMAL and never zero.
- Pure/blocking functions: run via asyncio.to_thread in bot.py.
"""
from __future__ import annotations

import errno
import random
import socket
import struct
import time
from typing import Any, Dict, List, Optional

from network_diagnostics import _build_dns_query  # single query-builder

ERROR_MESSAGES = {
    "timeout": "таймаут",
    "refused": "connection refused",
    "address_family_unsupported": "address family not supported",
    "network_unreachable": "network unreachable",
    "host_unreachable": "host unreachable",
    "permission_denied": "permission denied",
    "malformed": "malformed response",
    "short_response": "short response",
    "id_mismatch": "id mismatch",
    "not_found": "name not found",
    "temp_failure": "temporary resolution failure",
    "unknown": "unknown error",
}


def _now() -> float:
    return time.time()


def classify_socket_error(e: BaseException) -> str:
    """Map any exception from a socket op to a stable error code."""
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, ConnectionResetError):
        return "refused"
    msg = (str(e) or type(e).__name__).lower()
    # Historical case: fd7a:115c:a1e0::53 on a host without IPv6 route.
    if "address family" in msg or "address family for hostname not supported" in msg:
        return "address_family_unsupported"
    if "network unreachable" in msg or "network is unreachable" in msg:
        return "network_unreachable"
    if "host unreachable" in msg or "no route to host" in msg:
        return "host_unreachable"
    if "permission denied" in msg or "not permitted" in msg:
        return "permission_denied"
    if isinstance(e, socket.gaierror):
        if "not known" in msg or "name or service not known" in msg:
            return "not_found"
        if "temporary failure" in msg:
            return "temp_failure"
    # errno module (not socket attrs): values differ between Linux and Windows.
    _errno_map = {errno.EAFNOSUPPORT: "address_family_unsupported",
                  errno.ENETUNREACH: "network_unreachable",
                  errno.EHOSTUNREACH: "host_unreachable"}
    if isinstance(e, OSError) and e.errno in _errno_map:
        return _errno_map[e.errno]
    return "unknown"


def _sock_family(server: str):
    """Pick the socket family for a resolver address. IPv6 literals contain
    ':' - everything else is treated as IPv4 (names are not resolved here:
    diagnostics address resolvers by IP)."""
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _parse_response(data: bytes, tid: int) -> Dict[str, Any]:
    """Minimal DNS header parse. Raises ValueError on a malformed packet."""
    if len(data) < 12:
        raise ValueError("short_response")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != tid:
        raise ValueError("id_mismatch")
    return {"rcode": flags & 0x0F, "tc": bool(flags & 0x0200), "answers": an}


def _answer_ok(parsed: Dict[str, Any], lat: float) -> Dict[str, Any]:
    """A valid DNS reply - even NXDOMAIN - proves the resolver works."""
    rcode = parsed["rcode"]
    if rcode == 0:
        err = None if parsed["answers"] else "empty answer"
    elif rcode == 3:  # NXDOMAIN: server answered, domain missing
        err = "NXDOMAIN"
    else:
        err = f"rcode={rcode}"
    return {"ok": rcode in (0, 3), "latency_ms": round(lat, 1), "error": err}


def dns_query_udp(server: str, domain: str, timeout: float = 3.0) -> Dict[str, Any]:
    """A-query over UDP. Never raises; returns a result dict."""
    out: Dict[str, Any] = {"server": server, "domain": domain, "proto": "udp",
                           "ok": None, "latency_ms": None, "error": None,
                           "truncated": False, "ts": _now()}
    tid = random.randint(0, 0xFFFF)
    query = _build_dns_query(tid, domain)
    try:
        with socket.socket(_sock_family(server), socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            t0 = time.monotonic()
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(2048)
            lat = (time.monotonic() - t0) * 1000.0
            try:
                parsed = _parse_response(data, tid)
            except ValueError as ve:
                out["error"] = str(ve)
                return out
            out["truncated"] = parsed["tc"]
            out.update(_answer_ok(parsed, lat))
    except OSError as e:
        out["ok"] = False
        out["error"] = classify_socket_error(e)
    return out


def dns_query_tcp(server: str, domain: str, timeout: float = 3.0) -> Dict[str, Any]:
    """A-query over TCP (RFC 7766: 2-byte length prefix). Used to compare
    UDP vs TCP behaviour - NOT as evidence of DNS health on its own."""
    out: Dict[str, Any] = {"server": server, "domain": domain, "proto": "tcp",
                           "ok": None, "latency_ms": None, "error": None,
                           "truncated": False, "ts": _now()}
    tid = random.randint(0, 0xFFFF)
    query = _build_dns_query(tid, domain)
    framed = struct.pack("!H", len(query)) + query
    try:
        with socket.socket(_sock_family(server), socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            t0 = time.monotonic()
            sock.connect((server, 53))
            sock.sendall(framed)
            hdr = _recv_exact(sock, 2)
            data = _recv_exact(sock, struct.unpack("!H", hdr)[0])
            lat = (time.monotonic() - t0) * 1000.0
            out.update(_answer_ok(_parse_response(data, tid), lat))
    except OSError as e:
        out["ok"] = False
        out["error"] = classify_socket_error(e)
    except ValueError as ve:
        out["ok"] = False
        out["error"] = str(ve)
    return out


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ValueError("short_response")
        buf += chunk
    return buf


def resolve_via_system(domain: str) -> Dict[str, Any]:
    """getaddrinfo - what the OS resolver actually does. Never raises."""
    out: Dict[str, Any] = {"domain": domain, "ok": None, "addresses": [],
                           "error": None, "ts": _now()}
    try:
        infos = socket.getaddrinfo(domain, None)
        addrs: List[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in addrs:
                addrs.append(addr)
        out["ok"] = True
        out["addresses"] = addrs[:4]
    except socket.gaierror as e:
        out["ok"] = False
        out["error"] = classify_socket_error(e)
    except OSError as e:
        out["ok"] = False
        out["error"] = classify_socket_error(e)
    return out


def probe_server(server: str, domain: str, timeout: float = 3.0,
                 with_tcp: bool = False) -> List[Dict[str, Any]]:
    """UDP query for one (server, domain). On truncation, follow with TCP
    (standard resolver behaviour). with_tcp adds an explicit TCP probe -
    for the UDP-vs-TCP comparison in the diagnostics screen."""
    results = [dns_query_udp(server, domain, timeout)]
    if results[0].get("truncated") or with_tcp:
        results.append(dns_query_tcp(server, domain, timeout))
    return results


def dns_diagnostics(domains: Optional[List[str]] = None,
                    servers: Optional[List[str]] = None,
                    timeout: float = 3.0,
                    max_servers: int = 3) -> Dict[str, Any]:
    """Full DNS diagnostic pass (spec §5). Read-only.

    Returns {"ts", "domains", "servers", "resolver": {...}, "checks": [...],
             "summary": {...}}. Unknown/error states stay unknown - no
    defaults are invented.
    """
    domains = [d for d in (domains or []) if isinstance(d, str) and d][:4]
    servers = [s for s in (servers or []) if isinstance(s, str) and s][:max_servers]
    checks: List[Dict[str, Any]] = []
    for server in servers:
        for domain in domains:
            checks.extend(probe_server(server, domain, timeout))
    resolver_checks = [resolve_via_system(d) for d in domains]
    result = {"ts": _now(), "domains": domains, "servers": servers,
              "checks": checks, "resolver": resolver_checks,
              "summary": summarize_dns_diag(checks, resolver_checks, servers)}
    return result


def summarize_dns_diag(checks: List[Dict[str, Any]],
                       resolver: List[Dict[str, Any]],
                       servers: List[str]) -> Dict[str, Any]:
    """Evidence-based verdict per domain (spec §5).

    - resolver OK                       -> resolver_ok
    - resolver fails, direct OK         -> config issue (system resolver), DNS itself works
    - resolver fails, ALL direct fail   -> dns_unreachable
    - direct queries only via TCP       -> udp_blocked (evidence both ways)
    - no servers/domains to test        -> UNKNOWN (empty verdict, never OK)
    """
    per_domain: Dict[str, Dict[str, Any]] = {}
    for rc in resolver:
        per_domain[rc["domain"]] = {
            "resolver_ok": rc.get("ok"), "resolver_error": rc.get("error"),
            "direct_ok": None, "direct_via_tcp_only": False, "direct_errors": []}
    for c in checks:
        entry = per_domain.get(c["domain"])
        if entry is None:
            entry = per_domain.setdefault(c["domain"], {
                "resolver_ok": None, "resolver_error": None,
                "direct_ok": None, "direct_via_tcp_only": False,
                "direct_errors": []})
        if c.get("ok"):
            if c.get("proto") == "tcp":
                entry["direct_via_tcp_only"] = True
            entry["direct_ok"] = True
        elif entry["direct_ok"] is not True and c.get("error"):
            entry["direct_errors"].append(f"{c.get('proto')}:{c['error']}")
    verdicts: Dict[str, str] = {}
    for domain, e in per_domain.items():
        if e["resolver_ok"] is True:
            verdicts[domain] = "resolver_ok"
        elif e["resolver_ok"] is None:
            verdicts[domain] = "unknown"
        elif e["direct_ok"] is True:
            verdicts[domain] = ("udp_blocked_tcp_ok" if e["direct_via_tcp_only"]
                                else "resolver_broken_direct_ok")
        elif e["direct_errors"]:
            verdicts[domain] = "dns_unreachable"
        else:
            verdicts[domain] = "unknown"
    if not servers and not resolver:
        overall = "unknown"
    elif any(v in ("dns_unreachable",) for v in verdicts.values()):
        overall = "dns_unreachable"
    elif any(v == "resolver_ok" for v in verdicts.values()):
        overall = "ok"
    elif verdicts and all(v in ("unknown",) for v in verdicts.values()):
        overall = "unknown"
    else:
        overall = "degraded"
    return {"overall": overall, "per_domain": verdicts,
            "detail": {d: e for d, e in per_domain.items()}}


def format_error(code: Optional[str]) -> str:
    """Human label for a stable error code (Russian, short)."""
    if code is None:
        return "нет данных"
    return ERROR_MESSAGES.get(code, code)