"""Unit tests for dns_probe (3.9.0 §5 - DNS Diagnostics).

No real network: sockets and getaddrinfo are faked. The historical case
(IPv6 resolver fd7a:115c:a1e0::53 -> "Address family ... not supported")
must map to a precise error code, never to a generic failure or to OK.
"""
import errno
import socket
import struct

import dns_probe


# ---- error classification ----------------------------------------------------

class TestClassifySocketError:
    def test_timeout(self):
        assert dns_probe.classify_socket_error(socket.timeout()) == "timeout"

    def test_refused(self):
        assert dns_probe.classify_socket_error(
            ConnectionRefusedError()) == "refused"

    def test_historical_ipv6_case_gaierror(self):
        e = socket.gaierror("Address family for hostname not supported")
        assert dns_probe.classify_socket_error(e) == "address_family_unsupported"

    def test_eafnosupport_errno(self):
        e = OSError(errno.EAFNOSUPPORT, "raw errno case")
        assert dns_probe.classify_socket_error(e) == "address_family_unsupported"

    def test_network_unreachable(self):
        e = OSError(errno.ENETUNREACH, "Network is unreachable")
        assert dns_probe.classify_socket_error(e) == "network_unreachable"

    def test_host_unreachable(self):
        e = OSError("No route to host")
        assert dns_probe.classify_socket_error(e) == "host_unreachable"

    def test_permission_denied(self):
        e = OSError(13, "Permission denied")
        assert dns_probe.classify_socket_error(e) == "permission_denied"

    def test_gaierror_not_found(self):
        e = socket.gaierror("Name or service not known")
        assert dns_probe.classify_socket_error(e) == "not_found"

    def test_gaierror_temp_failure(self):
        e = socket.gaierror("Temporary failure in name resolution")
        assert dns_probe.classify_socket_error(e) == "temp_failure"

    def test_unknown_fallback(self):
        assert dns_probe.classify_socket_error(OSError(42, "weird")) == "unknown"


# ---- fake sockets ------------------------------------------------------------

def _dns_reply(tid: int, rcode: int = 0, ancount: int = 1, tc: bool = False) -> bytes:
    flags = 0x8180 | (0x0200 if tc else 0)
    flags = (flags & ~0x000F) | rcode
    return struct.pack(">HHHHHH", tid, flags, 1, ancount, 0, 0)


class FakeUDPSock:
    """Captures the query, replies with the SAME transaction id."""

    last_instance = None

    def __init__(self, family=socket.AF_INET, type=socket.SOCK_DGRAM):
        self.family = family
        self.rcode = 0
        self.ancount = 1
        self.tc = False
        self.reply_hook = None
        FakeUDPSock.last_instance = self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def sendto(self, data, addr):
        self.sent = data
        self.sent_addr = addr

    def recvfrom(self, n):
        tid = struct.unpack(">H", self.sent[:2])[0]
        return _dns_reply(tid, self.rcode, self.ancount, self.tc), ("1.2.3.4", 53)


class FakeTCPSock:
    def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM):
        self.family = family
        self.rcode = 0
        self._buf = b""
        FakeUDPSock.last_instance = self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def connect(self, addr):
        self.sent_addr = addr

    def sendall(self, data):
        self.query = data[2:]  # strip 2-byte length prefix
        tid = struct.unpack(">H", self.query[:2])[0]
        reply = _dns_reply(tid, self.rcode)
        self._buf = struct.pack("!H", len(reply)) + reply

    def recv(self, n):
        if not self._buf:
            return b""
        chunk, self._buf = self._buf[:n], self._buf[n:]
        return chunk


# ---- udp / tcp queries -------------------------------------------------------

class TestDnsQueryUdp:
    def test_happy_path_echoes_tid_and_measures(self, monkeypatch):
        monkeypatch.setattr(dns_probe.socket, "socket", FakeUDPSock)
        r = dns_probe.dns_query_udp("8.8.8.8", "example.com")
        assert r["ok"] is True and r["error"] is None
        assert isinstance(r["latency_ms"], float)
        assert r["truncated"] is False

    def test_ipv6_server_uses_af_INET6(self, monkeypatch):
        monkeypatch.setattr(dns_probe.socket, "socket", FakeUDPSock)
        dns_probe.dns_query_udp("fd7a:115c:a1e0::53", "example.com")
        assert FakeUDPSock.last_instance.family == socket.AF_INET6

    def test_ipv4_server_uses_af_INET(self, monkeypatch):
        monkeypatch.setattr(dns_probe.socket, "socket", FakeUDPSock)
        dns_probe.dns_query_udp("1.1.1.1", "example.com")
        assert FakeUDPSock.last_instance.family == socket.AF_INET

    def test_ipv6_server_without_route_precise_error(self, monkeypatch):
        def boom(family, type):
            raise OSError(errno.EAFNOSUPPORT,
                          "Address family not supported by protocol")
        monkeypatch.setattr(dns_probe.socket, "socket", boom)
        r = dns_probe.dns_query_udp("fd7a:115c:a1e0::53", "example.com")
        assert r["ok"] is False
        assert r["error"] == "address_family_unsupported"  # historical case

    def test_timeout_precise_error(self, monkeypatch):
        class Slow(FakeUDPSock):
            def recvfrom(self, n):
                raise socket.timeout()
        monkeypatch.setattr(dns_probe.socket, "socket", Slow)
        assert dns_probe.dns_query_udp("8.8.8.8", "x.com")["error"] == "timeout"

    def test_nxdomain_counts_as_working_resolver(self, monkeypatch):
        class Nxd(FakeUDPSock):
            def recvfrom(self, n):
                tid = struct.unpack(">H", self.sent[:2])[0]
                return _dns_reply(tid, rcode=3), ("1.2.3.4", 53)
        monkeypatch.setattr(dns_probe.socket, "socket", Nxd)
        r = dns_probe.dns_query_udp("8.8.8.8", "gone.invalid")
        assert r["ok"] is True and r["error"] == "NXDOMAIN"

    def test_empty_answer_flagged(self, monkeypatch):
        class Empty(FakeUDPSock):
            def recvfrom(self, n):
                tid = struct.unpack(">H", self.sent[:2])[0]
                return _dns_reply(tid, rcode=0, ancount=0), ("1.2.3.4", 53)
        monkeypatch.setattr(dns_probe.socket, "socket", Empty)
        r = dns_probe.dns_query_udp("8.8.8.8", "x.com")
        # NODATA: resolver answered -> works; empty answer noted as info
        assert r["ok"] is True and r["error"] == "empty answer"

    def test_id_mismatch_detected(self, monkeypatch):
        class WrongId(FakeUDPSock):
            def recvfrom(self, n):
                return _dns_reply(0xBEEF), ("1.2.3.4", 53)
        monkeypatch.setattr(dns_probe.socket, "socket", WrongId)
        assert dns_probe.dns_query_udp("8.8.8.8", "x.com")["error"] == "id_mismatch"

    def test_truncation_sets_tc_flag(self, monkeypatch):
        class Trunc(FakeUDPSock):
            def recvfrom(self, n):
                tid = struct.unpack(">H", self.sent[:2])[0]
                return _dns_reply(tid, tc=True), ("1.2.3.4", 53)
        monkeypatch.setattr(dns_probe.socket, "socket", Trunc)
        assert dns_probe.dns_query_udp("8.8.8.8", "x.com")["truncated"] is True


class TestDnsQueryTcp:
    def test_tcp_query_roundtrip(self, monkeypatch):
        monkeypatch.setattr(dns_probe.socket, "socket", FakeTCPSock)
        r = dns_probe.dns_query_tcp("8.8.8.8", "example.com")
        assert r["ok"] is True and r["proto"] == "tcp"

    def test_tcp_refused_precise_error(self, monkeypatch):
        def boom(family, type):
            class S(FakeTCPSock):
                def connect(self, addr):
                    raise ConnectionRefusedError()
            return S()
        monkeypatch.setattr(dns_probe.socket, "socket", boom)
        assert dns_probe.dns_query_tcp("8.8.8.8", "x.com")["error"] == "refused"

    def test_tcp_truncated_stream_flagged(self, monkeypatch):
        class Cut(FakeTCPSock):
            def sendall(self, data):
                self._buf = b"\x00\x12"  # claims 18 bytes, sends none
        monkeypatch.setattr(dns_probe.socket, "socket", Cut)
        r = dns_probe.dns_query_tcp("8.8.8.8", "x.com")
        assert r["ok"] is False and r["error"] == "short_response"


class TestProbeServer:
    def test_truncated_udp_falls_back_to_tcp(self, monkeypatch):
        calls = []

        def fake_udp(server, domain, timeout=3.0):
            calls.append("udp")
            return {"ok": True, "proto": "udp", "truncated": True, "error": None}

        def fake_tcp(server, domain, timeout=3.0):
            calls.append("tcp")
            return {"ok": True, "proto": "tcp", "truncated": False, "error": None}

        monkeypatch.setattr(dns_probe, "dns_query_udp", fake_udp)
        monkeypatch.setattr(dns_probe, "dns_query_tcp", fake_tcp)
        res = dns_probe.probe_server("8.8.8.8", "big.example.com")
        assert calls == ["udp", "tcp"] and len(res) == 2

    def test_with_tcp_always_probes_both(self, monkeypatch):
        calls = []
        monkeypatch.setattr(dns_probe, "dns_query_udp",
                            lambda *a, **k: calls.append("udp") or {
                                "ok": True, "truncated": False})
        monkeypatch.setattr(dns_probe, "dns_query_tcp",
                            lambda *a, **k: calls.append("tcp") or {"ok": True})
        dns_probe.probe_server("8.8.8.8", "x.com", with_tcp=True)
        assert calls == ["udp", "tcp"]


# ---- system resolver ---------------------------------------------------------

class TestResolveViaSystem:
    def test_ok_addresses(self, monkeypatch):
        monkeypatch.setattr(
            socket, "getaddrinfo",
            lambda *a, **k: [(2, 1, 6, "", ("93.184.216.1", 0))])
        r = dns_probe.resolve_via_system("example.com")
        assert r["ok"] is True and r["addresses"] == ["93.184.216.1"]

    def test_gaierror_precise(self, monkeypatch):
        def boom(*a, **k):
            raise socket.gaierror("Temporary failure in name resolution")
        monkeypatch.setattr(socket, "getaddrinfo", boom)
        r = dns_probe.resolve_via_system("example.com")
        assert r["ok"] is False and r["error"] == "temp_failure"

    def test_historical_getaddrinfo_case(self, monkeypatch):
        def boom(*a, **k):
            raise socket.gaierror("Address family for hostname not supported")
        monkeypatch.setattr(socket, "getaddrinfo", boom)
        r = dns_probe.resolve_via_system("example.com")
        assert r["error"] == "address_family_unsupported"


# ---- orchestration -----------------------------------------------------------

class TestDnsDiagnostics:
    def test_input_limits_and_unknown_without_data(self):
        r = dns_probe.dns_diagnostics([], [], 1.0)
        assert r["summary"]["overall"] == "unknown"
        assert r["checks"] == [] and r["resolver"] == []

    def test_full_pass_shape(self, monkeypatch):
        monkeypatch.setattr(dns_probe, "probe_server",
                            lambda s, d, t=3.0, with_tcp=False: [
                                {"ok": True, "proto": "udp", "truncated": False,
                                 "server": s, "domain": d, "latency_ms": 5.0,
                                 "error": None}])
        monkeypatch.setattr(dns_probe, "resolve_via_system",
                            lambda d: {"ok": True, "domain": d,
                                       "addresses": ["1.2.3.4"], "error": None})
        r = dns_probe.dns_diagnostics(["a.com"], ["8.8.8.8"], 1.0)
        assert r["summary"]["overall"] == "ok"
        assert r["summary"]["per_domain"]["a.com"] == "resolver_ok"
        assert len(r["checks"]) == 1 and len(r["resolver"]) == 1

    def test_server_cap(self, monkeypatch):
        seen = []
        monkeypatch.setattr(dns_probe, "probe_server",
                            lambda s, d, t=3.0, with_tcp=False: seen.append(s) or [])
        dns_probe.dns_diagnostics(["a.com"], ["1.1.1.1", "2.2.2.2", "3.3.3.3",
                                              "4.4.4.4"], 1.0, max_servers=3)
        assert len(seen) == 3


# ---- summarize ---------------------------------------------------------------

def _c(server, domain, proto, ok, error=None):
    return {"server": server, "domain": domain, "proto": proto,
            "ok": ok, "error": error}


def _r(domain, ok, error=None):
    return {"domain": domain, "ok": ok, "error": error}


class TestSummarize:
    def test_no_data_is_unknown_never_ok(self):
        s = dns_probe.summarize_dns_diag([], [], [])
        assert s["overall"] == "unknown"

    def test_resolver_ok(self):
        s = dns_probe.summarize_dns_diag(
            [], [_r("a.com", True)], ["8.8.8.8"])
        assert s["overall"] == "ok"
        assert s["per_domain"]["a.com"] == "resolver_ok"

    def test_resolver_broken_but_direct_ok(self):
        s = dns_probe.summarize_dns_diag(
            [_c("8.8.8.8", "a.com", "udp", True)],
            [_r("a.com", False, "temp_failure")], ["8.8.8.8"])
        assert s["per_domain"]["a.com"] == "resolver_broken_direct_ok"

    def test_open_tcp_53_alone_is_not_verdict_ok(self):
        # spec §5: открытый TCP/53 не доказательство; UDP не прошёл
        s = dns_probe.summarize_dns_diag(
            [_c("8.8.8.8", "a.com", "udp", False, "timeout"),
             _c("8.8.8.8", "a.com", "tcp", True)],
            [_r("a.com", False, "timeout")], ["8.8.8.8"])
        assert s["per_domain"]["a.com"] == "udp_blocked_tcp_ok"
        assert s["overall"] == "degraded"  # never "ok" without real UDP evidence

    def test_all_direct_fail_is_unreachable(self):
        s = dns_probe.summarize_dns_diag(
            [_c("fd7a:115c:a1e0::53", "a.com", "udp", False,
                "address_family_unsupported")],
            [_r("a.com", False, "temp_failure")], ["fd7a:115c:a1e0::53"])
        assert s["per_domain"]["a.com"] == "dns_unreachable"
        assert s["overall"] == "dns_unreachable"

    def test_unknown_when_no_checks_for_domain(self):
        s = dns_probe.summarize_dns_diag(
            [], [_r("a.com", None)], ["8.8.8.8"])
        assert s["per_domain"]["a.com"] == "unknown"

    def test_detail_carries_error_codes_as_evidence(self):
        s = dns_probe.summarize_dns_diag(
            [_c("8.8.8.8", "a.com", "udp", False, "timeout")],
            [_r("a.com", False, "temp_failure")], ["8.8.8.8"])
        d = s["detail"]["a.com"]
        assert d["direct_errors"] == ["udp:timeout"]
        assert d["resolver_error"] == "temp_failure"


class TestFormatError:
    def test_none_is_no_data(self):
        assert dns_probe.format_error(None) == "нет данных"

    def test_known_code(self):
        assert dns_probe.format_error("timeout") == "таймаут"

    def test_unknown_code_passthrough(self):
        assert dns_probe.format_error("rcode=5") == "rcode=5"