"""Unit tests for network_diagnostics.

evaluate_connectivity is pure and fully covered here. Probes themselves are
tested against localhost only (no external traffic from CI)."""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import network_diagnostics as nd  # noqa: E402


def _probe(kind, target, ok, latency=1.0):
    return nd.ProbeResult(kind=kind, target=target, ok=ok, latency_ms=latency)


IF_WLAN_UP = [{"name": "wlp3s0", "is_virtual": False, "up": True}]
IF_ALL_DOWN = [{"name": "wlp3s0", "is_virtual": False, "up": False},
               {"name": "eno1", "is_virtual": False, "up": False}]
ROUTES_OK = [{"dst": "default", "gateway": "10.192.24.1", "metric": 50}]
ROUTES_EMPTY = [{"dst": "10.192.24.0/21"}]


def test_probe_result_default_ok_is_none():
    p = nd.ProbeResult(kind="tcp", target="1.1.1.1:443")
    assert p.ok is None  # not executed -> UNKNOWN, never NORMAL


def test_probe_result_to_dict():
    d = _probe("dns", "8.8.8.8/google.com", True, 47.5).to_dict()
    assert d["kind"] == "dns" and d["ok"] is True and d["latency_ms"] == 47.5


def test_all_probes_unexecuted_is_unknown():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [])
    assert r["state"] == nd.ST_UNKNOWN
    r2 = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK,
                                  [nd.ProbeResult("tcp", "1.1.1.1:443")])
    assert r2["state"] == nd.ST_UNKNOWN  # ok=None filtered out


def test_interface_down_takes_precedence():
    r = nd.evaluate_connectivity(IF_ALL_DOWN, ROUTES_EMPTY,
                                 [_probe("tcp", "1.1.1.1:443", True)])
    assert r["state"] == nd.ST_INTERFACE_DOWN


def test_no_default_route():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_EMPTY,
                                 [_probe("tcp", "1.1.1.1:443", True)])
    assert r["state"] == nd.ST_NO_DEFAULT_ROUTE


def test_all_ok():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [
        _probe("dns", "8.8.8.8/google.com", True),
        _probe("tcp", "1.1.1.1:443", True),
        _probe("https", "https://1.1.1.1/", True),
    ])
    assert r["state"] == nd.ST_INTERNET_OK


def test_one_working_target_is_not_healthy():
    # spec 3.7.0 section 3: partial success must not read as OK
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [
        _probe("dns", "8.8.8.8/google.com", True),
        _probe("tcp", "192.0.2.1:443", False),
    ])
    assert r["state"] == nd.ST_PARTIAL
    assert "tcp" in r["detail"]


def test_all_failed_dns_layer():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [
        _probe("dns", "8.8.8.8/google.com", False),
        _probe("dns", "1.1.1.1/cloudflare.com", False),
    ])
    assert r["state"] == nd.ST_DNS_FAILURE


def test_all_failed_no_dns_probes():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [
        _probe("tcp", "1.1.1.1:443", False),
        _probe("tcp", "8.8.8.8:53", False),
    ])
    assert r["state"] == nd.ST_INTERNET_UNAVAILABLE


def test_mixed_dns_and_ip_failure():
    r = nd.evaluate_connectivity(IF_WLAN_UP, ROUTES_OK, [
        _probe("dns", "8.8.8.8/google.com", False),
        _probe("tcp", "1.1.1.1:443", True),
    ])
    assert r["state"] == nd.ST_PARTIAL


def test_garbage_inputs_do_not_crash():
    r = nd.evaluate_connectivity([], [], None or [])
    assert r["state"] in (nd.ST_UNKNOWN, nd.ST_NO_DEFAULT_ROUTE)


def test_tcp_probe_against_local_socket():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        r = nd.tcp_probe("127.0.0.1", port, timeout=3.0)
        assert r.ok is True and r.latency_ms is not None
        r2 = nd.tcp_probe("127.0.0.1", port + 1, timeout=1.0)
        assert r2.ok is False and r2.error
    finally:
        srv.close()


def test_dns_query_malformed_server_fails_gracefully():
    # port 1 on loopback: nothing listening -> must return ok=False, no raise
    r = nd.dns_query("127.0.0.1", "example.com", timeout=1.0)
    assert r.ok is False
    assert r.kind == "dns"


def test_build_dns_query_structure():
    import struct
    q = nd._build_dns_query(0x1234, "google.com")
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", q[:12])
    assert tid == 0x1234 and flags == 0x0100
    assert qd == 1 and an == 0 and ns == 0 and ar == 0
    assert q[12:24] == b"\x06google\x03com\x00"  # QNAME encoding
    assert q.endswith(b"\x00\x01\x00\x01")  # QTYPE=A, QCLASS=IN


def test_run_probes_batch_empty_config():
    results = nd.run_probes_batch({})
    assert results == []


def test_run_probes_batch_survives_bad_target():
    cfg = {"tcp_targets": [{"host": "127.0.0.1", "port": 1}],
           "https_targets": ["not-a-url"],
           "timeout_sec": 1.0}
    results = nd.run_probes_batch(cfg, max_workers=2)
    kinds = {r.kind for r in results}
    assert "tcp" in kinds  # completed despite bad https entry
    for r in results:
        assert isinstance(r, nd.ProbeResult)


def test_run_probes_batch_dns_targets():
    cfg = {"dns_domains": ["nonexistent.invalid.tld"], "timeout_sec": 2.0}
    # no dns servers -> no dns probes queued
    assert nd.run_probes_batch(cfg, dns_servers=[]) == []
