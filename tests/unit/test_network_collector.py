"""Unit tests for network_collector (pure parsing, fixture-based, no host)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import network_collector as nc  # noqa: E402

ADDR_FIXTURE = [
    {"ifname": "lo", "mtu": 65536, "address": "00:00:00:00:00:00",
     "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "wlp3s0", "mtu": 1500, "address": "aa:bb:cc:dd:ee:ff",
     "addr_info": [{"family": "inet", "local": "10.192.25.20", "prefixlen": 21},
                   {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]},
    {"ifname": "eno1", "mtu": 1500, "address": "00:11:22:33:44:55",
     "addr_info": []},
    {"ifname": "tailscale0", "mtu": 1280, "address": "00:00:00:00:00:00",
     "addr_info": [{"family": "inet", "local": "100.116.158.118", "prefixlen": 32}]},
    {"ifname": "veth1234abcd", "mtu": 1500, "addr_info": []},
    {"ifname": "docker0", "mtu": 1500, "addr_info": []},
]

LINK_FIXTURE = [
    {"ifname": "lo", "flags": ["<LOOPBACK", "<UP", "<LOWER_UP"],
     "operstate": "UNKNOWN", "mtu": 65536},
    {"ifname": "wlp3s0", "flags": ["<BROADCAST", "<UP", "<LOWER_UP"],
     "operstate": "UP", "mtu": 1500},
    {"ifname": "eno1", "flags": ["<BROADCAST"], "operstate": "DOWN", "mtu": 1500},
    {"ifname": "tailscale0", "flags": ["<UP"], "operstate": "UNKNOWN", "mtu": 1280},
]

ROUTE_FIXTURE = [
    {"dev": "wlp3s0", "dst": "default", "gateway": "10.192.24.1", "metric": 50},
    {"dev": "wlp3s0", "dst": "62.112.106.130", "metric": 50},
    {"dev": "tailscale0", "dst": "100.64.0.0/10"},
]


def test_classify_iface():
    assert nc.classify_iface("lo") == "loopback"
    assert nc.classify_iface("vethabc123") == "veth"
    assert nc.classify_iface("docker0") == "docker_bridge"
    assert nc.classify_iface("br-c04c856b7e63") == "docker_bridge"
    assert nc.classify_iface("tailscale0") == "vpn_tunnel"
    assert nc.classify_iface("wg0") == "vpn_tunnel"
    assert nc.classify_iface("wlp3s0") == "wifi"
    assert nc.classify_iface("eno1") == "ethernet"
    assert nc.classify_iface("xyz9") == "other"
    assert nc.classify_iface(None) == "other"


def test_parse_interfaces_merges_link_and_addr():
    ifaces = {i["name"]: i for i in nc.parse_interfaces(ADDR_FIXTURE, LINK_FIXTURE)}
    wifi = ifaces["wlp3s0"]
    assert wifi["kind"] == "wifi"
    assert wifi["up"] is True and wifi["lower_up"] is True
    assert wifi["ipv4"][0]["ip"] == "10.192.25.20"
    assert len(wifi["ipv6"]) == 1
    assert ifaces["eno1"]["up"] is False
    assert ifaces["lo"]["mac"] is None  # zero mac hidden
    assert ifaces["lo"]["is_virtual"] is True
    assert ifaces["wlp3s0"]["is_virtual"] is False


def test_parse_interfaces_real_ip_j_flag_format():
    # Regression: real `ip -j link` emits bare flags, no "<" prefix.
    link = [
        {"ifname": "eno1", "flags": ["BROADCAST", "UP", "LOWER_UP"],
         "operstate": "UP", "mtu": 1500},
        {"ifname": "wlp3s0", "flags": ["BROADCAST", "UP"],
         "operstate": "DORMANT", "mtu": 1500},
        {"ifname": "eno2", "flags": [], "operstate": "DOWN", "mtu": 1500},
    ]
    addr = [{"ifname": n, "mtu": 1500, "addr_info": []}
            for n in ("eno1", "wlp3s0", "eno2")]
    ifaces = {i["name"]: i for i in nc.parse_interfaces(addr, link)}
    assert ifaces["eno1"]["up"] is True
    assert ifaces["eno1"]["lower_up"] is True
    assert ifaces["wlp3s0"]["up"] is True
    assert ifaces["wlp3s0"]["lower_up"] is False
    # Empty flags -> unknown, never a fake DOWN.
    assert ifaces["eno2"]["up"] is None
    assert ifaces["eno2"]["lower_up"] is None


def test_parse_interfaces_unknown_state_is_none():
    ifaces = nc.parse_interfaces(ADDR_FIXTURE)  # no link data
    eno = [i for i in ifaces if i["name"] == "eno1"][0]
    assert eno["up"] is None and eno["lower_up"] is None
    assert eno["operstate"] == "UNKNOWN"


def test_parse_interfaces_tolerates_garbage():
    assert nc.parse_interfaces(None) == []
    assert nc.parse_interfaces([None, "x", {"ifname": "eth0"}])


def test_multiple_default_routes_not_an_error():
    routes = nc.parse_routes([
        {"dev": "wlp3s0", "dst": "default", "gateway": "10.192.24.1", "metric": 50},
        {"dev": "eno1", "dst": "default", "gateway": "192.168.1.1", "metric": 100},
    ])
    defaults = nc.default_routes(routes)
    assert len(defaults) == 2
    assert defaults[0]["metric"] == 50  # sorted by metric
    assert nc.active_gateway(routes) == "10.192.24.1"


def test_no_default_route():
    routes = nc.parse_routes([{"dev": "wlp3s0", "dst": "10.192.24.0/21",
                               "metric": 50}])
    assert nc.default_routes(routes) == []
    assert nc.active_gateway(routes) is None


def test_parse_rules():
    rules = nc.parse_rules([{"priority": 0, "src": "100.116.158.118",
                             "tables": [52], "action": ""}])
    assert rules[0]["priority"] == 0
    assert nc.parse_rules(None) == []


def test_read_counters_tmp_sysfs(tmp_path):
    stats = tmp_path / "wlp3s0" / "statistics"
    stats.mkdir(parents=True)
    (stats / "rx_bytes").write_text("1000")
    (stats / "tx_bytes").write_text("2000")
    (stats / "rx_errors").write_text("1")
    (stats / "rx_dropped").write_text("2")
    out = nc.read_counters(str(tmp_path))
    assert out["wlp3s0"]["rx_bytes"] == 1000
    assert out["wlp3s0"]["errors"] == 1
    assert out["wlp3s0"]["dropped"] == 2


def test_read_counters_missing_dir():
    assert nc.read_counters("/nonexistent/sysfs/path") == {}


def test_counters_from_snapshot():
    snap = {"counters": {"eth0": {"rx_bytes": 5, "rx_errors": "bad"},
                         "bad": "not-a-dict",
                         "eth1": {"rx_bytes": 7}}}
    out = nc.counters_from_snapshot(snap)
    assert out["eth0"]["rx_bytes"] == 5
    assert out["eth0"]["errors"] == 0
    assert "bad" not in out
    assert nc.counters_from_snapshot(None) == {}


def test_rate_calculator_first_sample_none():
    rc = nc.RateCalculator()
    assert rc.update("eth0", 100, 50, ts=0.0) is None


def test_rate_calculator_normal_delta():
    rc = nc.RateCalculator()
    rc.update("eth0", 100, 50, ts=0.0)
    rx, tx = rc.update("eth0", 200, 150, ts=10.0)
    assert rx == 10.0 and tx == 10.0


def test_rate_calculator_counter_reset_not_fabricated():
    rc = nc.RateCalculator()
    rc.update("eth0", 1000000, 500000, ts=0.0)
    assert rc.update("eth0", 10, 10, ts=10.0) is None


def test_rate_calculator_zero_or_negative_dt():
    rc = nc.RateCalculator()
    rc.update("eth0", 100, 100, ts=10.0)
    assert rc.update("eth0", 200, 200, ts=10.0) is None
    assert rc.update("eth0", 300, 300, ts=5.0) is None


def test_rate_calculator_forget():
    rc = nc.RateCalculator()
    rc.update("eth0", 100, 100, ts=0.0)
    rc.forget("eth0")
    assert rc.update("eth0", 999, 999, ts=1.0) is None


def test_parse_resolv_conf():
    text = ("# comment\nnameserver 127.0.0.53\n"
            "options edns0\nsearch taildbba3c.ts.net\nnameserver 8.8.8.8\n")
    out = nc.parse_resolv_conf(text)
    assert out["nameservers"] == ["127.0.0.53", "8.8.8.8"]
    assert out["search"] == ["taildbba3c.ts.net"]
    assert nc.parse_resolv_conf("") == {"nameservers": [], "search": []}


def test_parse_resolvectl_dns():
    text = ("Global\n--------\n  DNS Servers: 127.0.0.53\n"
            "Link 2 (wlp3s0)\n--------\n"
            "  Current DNS Server: 10.192.24.1\n"
            "Link 5 (tailscale0)\n--------\n"
            "  DNS Servers: 100.100.100.100\n")
    links = nc.parse_resolvectl_dns(text)
    assert len(links) == 2
    assert links[0]["dns_servers"] == ["10.192.24.1"]
    assert links[1]["dns_servers"] == ["100.100.100.100"]
    assert nc.parse_resolvectl_dns("") == []
