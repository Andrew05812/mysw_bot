"""Unit tests for phased HTTPS probes (3.7.1 section 5).

Focus: DNS/TCP/TLS/HTTP/total must be measured separately; a phase that
was not reached stays None (never 0 ms); errors name the failing phase and
distinguish timeout from other failures. No real network: socket/ssl/time
are monkeypatched, fully deterministic.
"""
import socket
import ssl
import types

import network_diagnostics as nd
import network_ui


# ---- deterministic clock ---------------------------------------------------

class _Clock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        self.t += 0.010  # every monotonic() call advances 10 ms
        return self.t


def _install_clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(nd, "time",
                        types.SimpleNamespace(monotonic=clock.monotonic,
                                              time=lambda: 1234.5))
    return clock


# ---- fake sockets -----------------------------------------------------------

ADDRS = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
          ("93.184.216.34", 443))]


class FakeSocket:
    def __init__(self, behavior):
        self.b = behavior
        self.sent = b""
        self.closed = False
        self.timeouts = []

    def settimeout(self, t):
        self.timeouts.append(t)

    def connect(self, addr):
        if self.b.get("connect_exc"):
            raise self.b["connect_exc"]

    def sendall(self, data):
        self.sent = data

    def recv(self, n):
        if self.b.get("recv_exc"):
            raise self.b["recv_exc"]
        resp = self.b.get("response", b"HTTP/1.1 200 OK\r\n\r\n")
        chunk, resp = resp[:n], resp[n:]
        self.b["response"] = resp
        return chunk

    def close(self):
        self.closed = True


def _install_sockets(monkeypatch, behavior=None, factory=None):
    behavior = behavior if behavior is not None else {}
    made = factory if factory is not None else []

    def fake_socket(*args, **kwargs):
        s = FakeSocket(behavior)
        made.append(s)
        return s

    monkeypatch.setattr(nd.socket, "socket", fake_socket)
    monkeypatch.setattr(nd.socket, "getaddrinfo",
                        lambda *a, **k: list(ADDRS))
    return made


def _install_tls(monkeypatch, exc=None):
    def fake_wrap(sock, server_hostname=None):
        if exc:
            raise exc
        return sock  # same fake, TLS phase measured around it

    monkeypatch.setattr(nd.ssl, "create_default_context",
                        lambda: types.SimpleNamespace(wrap_socket=fake_wrap))


# ---- success path -----------------------------------------------------------

def test_https_success_all_phases_measured(monkeypatch):
    _install_clock(monkeypatch)
    made = _install_sockets(monkeypatch)
    _install_tls(monkeypatch)

    r = nd.https_probe("https://example.com/health", timeout=5.0)
    assert r.kind == "https" and r.ok is True and r.error is None
    ph = r.phases
    assert ph is not None
    for key in ("dns_ms", "tcp_ms", "tls_ms", "http_ms", "total_ms"):
        assert isinstance(ph[key], (int, float)) and ph[key] > 0
    assert r.latency_ms == ph["total_ms"]
    # sockets are closed, no leak (§6 item 12)
    assert all(s.closed for s in made)
    # HEAD request shape
    assert made[0].sent.startswith(b"HEAD /health HTTP/1.1\r\n")
    assert b"Host: example.com" in made[0].sent


def test_https_uses_per_phase_timeout_not_raised(monkeypatch):
    _install_clock(monkeypatch)
    made = _install_sockets(monkeypatch)
    _install_tls(monkeypatch)
    nd.https_probe("https://example.com", timeout=5.0)
    # timeout is passed to the socket as-is; never inflated to hide slowness
    assert made[0].timeouts == [5.0]


# ---- phase failures ----------------------------------------------------------

def test_dns_failure_names_phase_and_leaves_rest_none(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch)
    monkeypatch.setattr(nd.socket, "getaddrinfo",
                        lambda *a, **k: (_ for _ in ()).throw(
                            socket.gaierror("name resolution failed")))
    r = nd.https_probe("https://no-such-host.invalid")
    assert r.ok is False
    assert r.error.startswith("dns:")
    assert r.phases["dns_ms"] is None
    for key in ("tcp_ms", "tls_ms", "http_ms"):
        assert r.phases[key] is None  # not reached -> None, never 0
    assert r.latency_ms is None


def test_tcp_timeout_is_distinguishable(monkeypatch):
    _install_clock(monkeypatch)
    made = _install_sockets(monkeypatch, {"connect_exc": socket.timeout()})
    _install_tls(monkeypatch)
    r = nd.https_probe("https://example.com")
    assert r.ok is False
    assert r.error == "tcp: timeout"
    assert r.phases["dns_ms"] is not None  # DNS worked
    assert r.phases["tcp_ms"] is None
    assert all(s.closed for s in made)


def test_tcp_refused_is_not_timeout(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch, {"connect_exc": ConnectionRefusedError("refused")})
    _install_tls(monkeypatch)
    r = nd.https_probe("https://example.com")
    assert r.error == "tcp: refused"


def test_tls_failure_leaves_http_none(monkeypatch):
    _install_clock(monkeypatch)
    made = _install_sockets(monkeypatch)
    _install_tls(monkeypatch, exc=ssl.SSLError("certificate verify failed"))
    r = nd.https_probe("https://example.com")
    assert r.ok is False
    assert r.error == "tls: SSLError"
    assert r.phases["tcp_ms"] is not None
    assert r.phases["tls_ms"] is None and r.phases["http_ms"] is None
    assert all(s.closed for s in made)


def test_tls_timeout(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch)
    _install_tls(monkeypatch, exc=socket.timeout())
    r = nd.https_probe("https://example.com")
    assert r.error == "tls: timeout"


def test_http_timeout(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch, {"recv_exc": socket.timeout()})
    _install_tls(monkeypatch)
    r = nd.https_probe("https://example.com")
    assert r.ok is False
    assert r.error == "http: timeout"
    assert r.phases["tls_ms"] is not None and r.phases["http_ms"] is None


def test_http_status_500(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch,
                     {"response": b"HTTP/1.1 500 Internal Server Error\r\n\r\n"})
    _install_tls(monkeypatch)
    r = nd.https_probe("https://example.com")
    assert r.ok is False
    assert r.error == "status=500"
    # all phases completed: server answered, so nothing is UNKNOWN
    assert all(v is not None for v in r.phases.values())
    assert r.latency_ms == r.phases["total_ms"]


def test_http_no_status_line(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch, {"response": b""})  # connection closed empty
    _install_tls(monkeypatch)
    r = nd.https_probe("https://example.com")
    assert r.ok is False
    assert r.error == "http: no status line"


# ---- url handling ------------------------------------------------------------

def test_plain_http_skips_tls(monkeypatch):
    _install_clock(monkeypatch)
    made = _install_sockets(monkeypatch,
                            {"response": b"HTTP/1.1 200 OK\r\n\r\n"})
    _install_tls(monkeypatch)
    r = nd.https_probe("http://example.com/status")
    assert r.ok is True
    assert r.phases["tls_ms"] is None  # not applicable, not 0
    assert made[0].sent.startswith(b"HEAD /status HTTP/1.1\r\n")


def test_unsupported_scheme(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch)
    r = nd.https_probe("ftp://example.com")
    assert r.ok is False
    assert r.error == "unsupported url"
    assert r.phases is None  # probe never started, no phase data at all


def test_bad_url(monkeypatch):
    _install_clock(monkeypatch)
    _install_sockets(monkeypatch)
    r = nd.https_probe("http://[broken")
    assert r.ok is False
    assert r.error.startswith("url:")


# ---- ProbeResult compatibility -----------------------------------------------

def test_to_dict_keeps_old_keys_and_adds_phases():
    r = nd.ProbeResult("tcp", "h:1", ok=True, latency_ms=1.0, ts=2.0)
    d = r.to_dict()
    for key in ("kind", "target", "ok", "latency_ms", "error", "ts"):
        assert key in d
    assert d["phases"] is None  # tcp probes carry no phases


# ---- UI phase rendering -------------------------------------------------------

def test_ui_shows_phase_breakdown():
    p = {"kind": "https", "target": "https://e.com", "ok": False,
         "error": "tls: timeout",
         "phases": {"dns_ms": 5.0, "tcp_ms": 48.0, "tls_ms": None,
                    "http_ms": None, "total_ms": 5300.0}}
    line = network_ui._fmt_probe(p)
    assert "dns:5" in line and "tcp:48" in line
    assert "tls:?" in line and "http:?" in line  # unknown, not 0
    assert "tls:0" not in line and "http:0" not in line


def test_ui_without_phases_unchanged():
    p = {"kind": "tcp", "target": "h:443", "ok": True, "latency_ms": 12.0}
    assert "[" not in network_ui._fmt_probe(p)
    p2 = {"kind": "https", "target": "u", "ok": True, "latency_ms": 90.0,
          "phases": None}
    assert "[" not in network_ui._fmt_probe(p2)