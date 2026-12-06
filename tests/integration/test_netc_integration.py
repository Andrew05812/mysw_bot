"""Integration tests for the 3.7.0 Network Center pipeline.

Wires the real modules together end-to-end (collector data shapes ->
diagnostics -> alerts observations -> AlertEngine) using fixture data only:
no Telegram, no Docker, no host access. Plus UX invariants from spec §15.
"""
import json
import tempfile
import os

import alert_engine
import network_alerts as na
import network_collector as nc
import network_diagnostics as nd
import network_ui
import network_ui as _nu


RAW_IFACE_WL = """3: wlp3s0 <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    link/ether aa:bb:cc:dd:ee:ff
    inet 192.168.1.50/24 brd 192.168.1.255 scope global wlp3s0
"""
RAW_IFACE_LO = """1: lo <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN
    inet 127.0.0.1/8 scope host lo
"""
# `ip -j route show` shape: two defaults (wifi + tailscale), per spec 5 that
# is NOT an error.
RAW_ROUTES = [
    {"dst": "default", "dev": "wlp3s0", "gateway": "192.168.1.1",
     "metric": 600, "proto": "dhcp", "scope": "global", "prefsrc": "192.168.1.50"},
    {"dst": "192.168.1.0/24", "dev": "wlp3s0",
     "metric": 600, "proto": "kernel", "scope": "link", "prefsrc": "192.168.1.50"},
    {"dst": "default", "dev": "tailscale0", "gateway": "10.0.0.1",
     "metric": 100, "proto": "static", "scope": "global"},
]


def _snapshot():
    ifaces = nc.parse_interfaces(RAW_IFACE_WL + RAW_IFACE_LO)
    routes = nc.parse_routes(RAW_ROUTES)
    return ifaces, routes


def _probes_ok():
    return [
        nd.ProbeResult("tcp", "1.1.1.1:443", True, 12.0, None, 1.0),
        nd.ProbeResult("tcp", "8.8.8.8:53", True, 14.0, None, 1.0),
        nd.ProbeResult("https", "https://1.1.1.1/", True, 40.0, None, 1.0),
        nd.ProbeResult("dns", "google.com", True, 30.0, None, 1.0),
        nd.ProbeResult("dns", "cloudflare.com", True, 28.0, None, 1.0),
    ]


def _probes_dead():
    return [
        nd.ProbeResult("tcp", "1.1.1.1:443", False, None, "timeout", 1.0),
        nd.ProbeResult("tcp", "8.8.8.8:53", False, None, "timeout", 1.0),
        nd.ProbeResult("https", "https://1.1.1.1/", False, None, "timeout", 1.0),
        nd.ProbeResult("dns", "google.com", False, None, "timeout", 1.0),
        nd.ProbeResult("dns", "cloudflare.com", False, None, "timeout", 1.0),
    ]


# ---- full pipeline: healthy -------------------------------------------------

def test_pipeline_healthy_flow_produces_no_alerts():
    ifaces, routes = _snapshot()
    probes = _probes_ok()
    verdict = nd.evaluate_connectivity(ifaces, routes, probes, min_https_ok=1)
    assert verdict["state"] == nd.ST_INTERNET_OK
    obs = na.observations(
        verdict=verdict, probes=[p.to_dict() for p in probes],
        interfaces=ifaces, routes=routes,
        tailscale={"self": {"backend": "Running"},
                   "peers": [{"name": "mysw-gw", "online": True}]},
        critical_cfg={"tailscale_peers": ["mysw-gw"]})
    eng = alert_engine.AlertEngine({})
    for rid, val in obs.items():
        evs = eng.evaluate(rid, val, 1000)
        assert evs == [], (rid, evs)
    assert eng.active_incidents() == []


# ---- full pipeline: total outage -------------------------------------------

def test_pipeline_outage_alerts_after_confirm():
    ifaces, routes = _snapshot()
    probes = _probes_dead()
    verdict = nd.evaluate_connectivity(ifaces, routes, probes, min_https_ok=1)
    assert verdict["state"] in (nd.ST_INTERNET_UNAVAILABLE, nd.ST_UNKNOWN)
    obs = na.observations(
        verdict=verdict, probes=[p.to_dict() for p in probes],
        interfaces=ifaces, routes=routes)
    assert obs["net_internet"] is False
    assert obs["net_default_route"] is True  # routes exist even when offline
    eng = alert_engine.AlertEngine({})
    events = []
    for ts in (1000, 1300):  # two collection ticks
        for rid, val in obs.items():
            events.extend(eng.evaluate(rid, val, ts))
    types = {e["type"] for e in events}
    assert "alert" in types
    assert "net_internet" in eng.active_incidents()


# ---- full pipeline: local fault must not spam probe-failure alerts ----------

def test_pipeline_iface_down_suppresses_probe_noise():
    ifaces = [{"name": "wlp3s0", "kind": "wifi", "up": False, "lower_up": False,
               "operstate": "DOWN", "ipv4": [], "ipv6": [], "is_virtual": False}]
    routes = []
    probes = _probes_dead()
    verdict = nd.evaluate_connectivity(ifaces, routes, probes, min_https_ok=1)
    assert verdict["state"] == nd.ST_INTERFACE_DOWN
    obs = na.observations(verdict=verdict, probes=[p.to_dict() for p in probes],
                          interfaces=ifaces, routes=routes)
    # Local fault: probe noise and DNS blame are suppressed (no false DNS alert).
    assert obs["net_probe_failures"] is None
    assert obs["net_dns"] is None
    # But local fault itself is observable.
    assert obs["net_phys_down"] is False
    assert obs["net_default_route"] is False


# ---- UNKNOWN end-to-end: never NORMAL, never alert --------------------------

def test_pipeline_empty_snapshot_is_all_unknown():
    obs = na.observations(
        verdict={"state": nd.ST_UNKNOWN}, probes=[], interfaces=[],
        routes=None, tailscale=None, critical_cfg={})
    assert all(v is None for v in obs.values())
    eng = alert_engine.AlertEngine({})
    for rid, val in obs.items():
        assert eng.evaluate(rid, val, 100) == []
    assert eng.active_incidents() == []


# ---- state persistence round-trip -------------------------------------------

def test_engine_state_survives_save_load_roundtrip():
    eng = alert_engine.AlertEngine({})
    eng.evaluate("net_internet", False, 1000)
    eng.evaluate("net_internet", False, 1300)
    assert eng.active_incidents() == ["net_internet"]
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "alert_state.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(eng.state, f)
        with open(path, encoding="utf-8") as f:
            loaded = json.load(f)
        eng2 = alert_engine.AlertEngine({}, loaded)
        assert eng2.active_incidents() == ["net_internet"]
        # After restart, recovery still works.
        evs = eng2.evaluate("net_internet", True, 2000)
        assert evs and evs[0]["type"] == "recovery"


# ---- UX invariants (spec §15) ------------------------------------------------

def test_netcenter_callbacks_within_64_bytes():
    for row in network_ui.netc_kb_rows():
        for _text, data in row:
            assert len(data.encode("utf-8")) <= 64, data


def test_netcenter_renders_within_4096_bytes():
    big_ifaces = [
        {"name": f"veth{i}", "kind": "veth", "up": True, "operstate": "UP",
         "ipv4": [f"10.0.{i}.1/24"], "ipv6": [], "is_virtual": True}
        for i in range(60)
    ]
    text = network_ui.render_interfaces(big_ifaces, show_down_optional=False)
    assert len(text.encode("utf-8")) <= 4096