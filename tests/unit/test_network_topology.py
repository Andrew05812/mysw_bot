"""Unit tests for network_topology (mysw_bot 3.7.0, spec sections 5/8/12)."""
import network_topology as nt


def _iface(name="eth0", up=True, is_virtual=False):
    return {"name": name, "kind": "physical", "up": up, "lower_up": up,
            "is_virtual": is_virtual, "ipv4": [{"ip": "10.0.0.5", "prefixlen": 24}],
            "ipv6": [], "mtu": 1500, "operstate": "UP", "mac": None}


def _route(iface="eth0", dst="default", gw="10.0.0.1", metric=100):
    return {"iface": iface, "dst": dst, "gateway": gw, "metric": metric,
            "scope": None, "proto": "dhcp", "src": None}


def test_no_data_gives_unknown_not_ok():
    topo = nt.build_topology()
    states = {n["id"]: n["state"] for n in topo["nodes"]}
    assert states["internet"] == nt.UNKNOWN
    assert states["tailscale"] == nt.UNKNOWN
    links = {l["kind"]: l["status"] for l in topo["links"]}
    assert links["internet"] == nt.UNKNOWN


def test_route_without_probe_is_assumed_not_confirmed():
    topo = nt.build_topology(interfaces=[_iface()], routes=[_route()])
    gw_links = [l for l in topo["links"] if l["kind"] == "default-route"]
    assert len(gw_links) == 1
    assert gw_links[0]["status"] == nt.ASSUMED


def test_tcp_probe_confirming_internet():
    probes = [{"kind": "tcp", "target": "1.1.1.1:443", "ok": True,
               "latency_ms": 5.0, "error": None, "ts": 0.0}]
    topo = nt.build_topology(probe_results=probes)
    il = [l for l in topo["links"] if l["kind"] == "internet"][0]
    assert il["status"] == nt.CONFIRMED


def test_tcp_probe_failing_marks_unavailable():
    probes = [{"kind": "tcp", "target": "1.1.1.1:443", "ok": False,
               "latency_ms": None, "error": "timeout", "ts": 0.0}]
    topo = nt.build_topology(probe_results=probes)
    il = [l for l in topo["links"] if l["kind"] == "internet"][0]
    assert il["status"] == nt.UNAVAILABLE


def test_dns_probe_does_not_confirm_internet():
    probes = [{"kind": "dns", "target": "google.com", "ok": True,
               "latency_ms": 9.0, "error": None, "ts": 0.0}]
    topo = nt.build_topology(probe_results=probes)
    il = [l for l in topo["links"] if l["kind"] == "internet"][0]
    assert il["status"] == nt.UNKNOWN


def test_down_interface_unavailable():
    topo = nt.build_topology(interfaces=[_iface(up=False)])
    il = [l for l in topo["links"] if l["to"] == "iface:eth0"][0]
    assert il["status"] == nt.UNAVAILABLE


def test_virtual_and_loopback_skipped():
    topo = nt.build_topology(interfaces=[_iface(name="lo"),
                                         _iface(name="br0", is_virtual=True)])
    ids = {n["id"] for n in topo["nodes"]}
    assert "iface:lo" not in ids
    assert "iface:br0" not in ids


def test_tailscale_running_peers_confirmed_offline_unavailable():
    ts = {"self": {"backend": "Running", "hostname": "mysw", "os": "linux",
                   "ips": ["100.64.0.1"]}}
    peers = [{"name": "mysw-gw", "online": True, "relay": False,
              "exit_node": False, "os": "linux"},
             {"name": "laptop", "online": False, "relay": False,
              "exit_node": False, "os": "windows"}]
    topo = nt.build_topology(ts_self=ts["self"], ts_peers=peers)
    states = {n["id"]: n["state"] for n in topo["nodes"]}
    assert states["peer:mysw-gw"] == nt.CONFIRMED
    assert states["peer:laptop"] == nt.UNAVAILABLE


def test_exit_node_config_does_not_claim_usage():
    ts = {"self": {"backend": "Running"}}
    peers = [{"name": "mysw-gw", "online": True, "exit_node": True}]
    topo = nt.build_topology(ts_self=ts["self"], ts_peers=peers)
    for lk in topo["links"]:
        assert "exit" not in lk["kind"]
        assert "exit" not in lk["evidence"].lower()


def test_multiple_default_routes_both_present_not_error():
    routes = [_route(iface="eth0", metric=100), _route(iface="wlan0", metric=50)]
    topo = nt.build_topology(interfaces=[_iface(), _iface(name="wlan0")],
                             routes=routes)
    gw_links = [l for l in topo["links"] if l["kind"] == "default-route"]
    assert len(gw_links) == 2
    assert all(l["status"] == nt.ASSUMED for l in gw_links)


def test_mermaid_contains_nodes_and_statuses():
    topo = nt.build_topology(interfaces=[_iface()], routes=[_route()])
    m = nt.to_mermaid(topo)
    assert m.startswith("graph LR")
    assert "iface_eth0" in m
    assert "stroke-dasharray" in m  # assumed links are dashed


def test_render_no_data_honest():
    text = nt.render_topology(nt.build_topology())
    assert "Данных" in text or "🔍" in text


def test_render_lists_statuses():
    topo = nt.build_topology(interfaces=[_iface()], routes=[_route()])
    text = nt.render_topology(topo)
    assert "предположительно" in text
    assert "неизвестно" in text