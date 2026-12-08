"""Unit tests for network_alerts (3.7.0 Etap F, spec section 14).

Focus: false-positive defense. Ambiguous evidence must yield None (UNKNOWN),
never a fabricated alert or a fabricated NORMAL.
"""
import alert_engine
import network_alerts as na
import network_diagnostics as nd


def _iface(name, kind, up):
    return {"name": name, "kind": kind, "up": up, "lower_up": up,
            "operstate": "UP" if up else "DOWN", "ipv4": [], "ipv6": [],
            "is_virtual": kind in ("loopback", "veth", "docker_bridge")}


def _probe(kind, target, ok):
    return {"kind": kind, "target": target, "ok": ok,
            "latency_ms": 10.0 if ok else None, "error": None, "ts": 1.0}


def _verdict(state):
    return {"state": state, "detail": "", "evidence": []}


def _route(gw="192.168.1.1", metric=100):
    return {"iface": "wlp3s0", "dst": "default", "gateway": gw,
            "metric": metric, "scope": "global", "proto": "dhcp"}


# ---- observations(): nothing collected -> nothing claimed ----------------

def test_no_evidence_yields_all_unknown():
    obs = na.observations()
    assert set(obs) == set(na.NET_ALERT_RULES)
    assert all(v is None for v in obs.values())


# ---- net_internet ---------------------------------------------------------

def test_net_internet_conclusive_states_only():
    assert na.net_internet_obs(_verdict(nd.ST_INTERNET_OK)) is True
    assert na.net_internet_obs(_verdict(nd.ST_INTERNET_UNAVAILABLE)) is False
    assert na.net_internet_obs(_verdict(nd.ST_GATEWAY_UNREACHABLE)) is False


def test_net_internet_inconclusive_is_none():
    # One working address must not mean "healthy" (section 3).
    assert na.net_internet_obs(_verdict(nd.ST_PARTIAL)) is None
    assert na.net_internet_obs(_verdict(nd.ST_DNS_FAILURE)) is None
    assert na.net_internet_obs(_verdict(nd.ST_INTERFACE_DOWN)) is None
    assert na.net_internet_obs(_verdict(nd.ST_NO_DEFAULT_ROUTE)) is None
    assert na.net_internet_obs(_verdict(nd.ST_UNKNOWN)) is None
    assert na.net_internet_obs(None) is None


# ---- net_dns ---------------------------------------------------------------

def test_dns_ok():
    probes = [_probe("dns", "google.com", True), _probe("dns", "x", False)]
    assert na.net_dns_obs(probes) is True


def test_dns_only_failure_flagged_when_ip_connectivity_works():
    probes = [_probe("dns", "google.com", False), _probe("dns", "cf.com", False),
              _probe("tcp", "1.1.1.1:443", True)]
    assert na.net_dns_obs(probes) is False


def test_dns_failure_not_reported_during_full_outage():
    # All DNS failed but so did TCP/HTTPS: full outage belongs to net_internet.
    probes = [_probe("dns", "google.com", False), _probe("tcp", "1.1.1.1:443", False)]
    assert na.net_dns_obs(probes) is None


def test_dns_no_probes_is_unknown():
    assert na.net_dns_obs([]) is None
    assert na.net_dns_obs([_probe("tcp", "1.1.1.1:443", True)]) is None


# ---- net_gateway -----------------------------------------------------------

def test_net_gateway_mapping():
    assert na.net_gateway_obs(_verdict(nd.ST_GATEWAY_UNREACHABLE)) is False
    assert na.net_gateway_obs(_verdict(nd.ST_INTERNET_OK)) is True
    assert na.net_gateway_obs(_verdict(nd.ST_DNS_FAILURE)) is None
    assert na.net_gateway_obs(None) is None


# ---- net_default_route ------------------------------------------------------

def test_default_route_states():
    assert na.net_default_route_obs(None) is None
    assert na.net_default_route_obs([]) is False
    assert na.net_default_route_obs([_route()]) is True


def test_multiple_default_routes_are_not_an_error():
    # Section 5: several routes must not automatically be an error.
    routes = [_route(metric=100), _route(gw="10.0.0.1", metric=200)]
    assert na.net_default_route_obs(routes) is True


# ---- net_phys_down ----------------------------------------------------------

def test_phys_down_requires_all_physical_known_down():
    ifaces = [_iface("eno1", "ethernet", False), _iface("wlp3s0", "wifi", True)]
    assert na.net_phys_down_obs(ifaces) is True  # one up -> healthy


def test_phys_down_all_down():
    ifaces = [_iface("eno1", "ethernet", False), _iface("wlp3s0", "wifi", False)]
    assert na.net_phys_down_obs(ifaces) is False


def test_phys_down_unknown_sample_is_none():
    # eno1 cable pulled (False) but wlp3s0 state unknown -> no verdict.
    ifaces = [_iface("eno1", "ethernet", False), _iface("wlp3s0", "wifi", None)]
    assert na.net_phys_down_obs(ifaces) is None


def test_phys_down_single_cable_pull_among_healthy_is_not_host_failure():
    # One down + several up must stay healthy, not alert.
    ifaces = [_iface("eno1", "ethernet", False), _iface("eno2", "ethernet", True),
              _iface("wlp3s0", "wifi", True)]
    assert na.net_phys_down_obs(ifaces) is True


def test_phys_down_no_physical_ifaces_is_none():
    ifaces = [_iface("tailscale0", "vpn_tunnel", True), _iface("docker0", "docker_bridge", True)]
    assert na.net_phys_down_obs(ifaces) is None


# ---- net_tailscale ----------------------------------------------------------

def test_tailscale_backend_states():
    assert na.net_tailscale_obs({"self": {"backend": "Running"}}) is True
    assert na.net_tailscale_obs({"self": {"backend": "Stopped"}}) is False
    assert na.net_tailscale_obs({"self": {"backend": "NeedsLogin"}}) is False


def test_tailscale_unknown_is_none():
    assert na.net_tailscale_obs(None) is None
    assert na.net_tailscale_obs({"self": {}}) is None
    assert na.net_tailscale_obs({"self": {"backend": None}}) is None


# ---- net_cloud_peer ---------------------------------------------------------

CRIT = {"tailscale_peers": ["mysw-gw"]}


def _ts(peers):
    return {"self": {"hostname": "mysw", "backend": "Running"}, "peers": peers}


def test_cloud_peer_online_offline():
    peers = [{"name": "mysw-gw", "online": True, "relay": True, "exit_node": False}]
    assert na.net_cloud_peer_obs(_ts(peers), CRIT) is True
    peers[0]["online"] = False
    assert na.net_cloud_peer_obs(_ts(peers), CRIT) is False


def test_cloud_peer_missing_is_none_not_false():
    # Section 12: no fabricated connections; absence != failure.
    assert na.net_cloud_peer_obs(_ts([]), CRIT) is None
    assert na.net_cloud_peer_obs(None, CRIT) is None


def test_cloud_peer_no_expected_peers_is_none():
    assert na.net_cloud_peer_obs(_ts([]), {}) is None


def test_cloud_peer_online_unknown_is_none():
    peers = [{"name": "mysw-gw", "online": None}]
    assert na.net_cloud_peer_obs(_ts(peers), CRIT) is None


# ---- net_probe_failures -----------------------------------------------------

def test_probe_failures_counts_distinct_failed_targets():
    probes = [_probe("tcp", "1.1.1.1:443", False), _probe("tcp", "8.8.8.8:53", True),
              _probe("https", "https://x/", False)]
    assert na.net_probe_failures_obs(_verdict(nd.ST_PARTIAL), probes) == 2


def test_probe_failures_zero_when_all_ok():
    probes = [_probe("tcp", "1.1.1.1:443", True)]
    assert na.net_probe_failures_obs(_verdict(nd.ST_INTERNET_OK), probes) == 0


def test_probe_failures_suppressed_during_local_faults():
    probes = [_probe("tcp", "1.1.1.1:443", False), _probe("tcp", "8.8.8.8:53", False)]
    for st in (nd.ST_INTERFACE_DOWN, nd.ST_NO_DEFAULT_ROUTE,
               nd.ST_GATEWAY_UNREACHABLE, nd.ST_UNKNOWN):
        assert na.net_probe_failures_obs(_verdict(st), probes) is None


def test_probe_failures_none_when_not_executed():
    assert na.net_probe_failures_obs(_verdict(nd.ST_INTERNET_OK), []) is None


# ---- net_iface_errors -------------------------------------------------------

IFACES = [_iface("wlp3s0", "wifi", True), _iface("tailscale0", "vpn_tunnel", True)]


def _counters(errors=0, dropped=0):
    return {"wlp3s0": {"rx_bytes": 1, "tx_bytes": 2, "rx_errors": errors,
                       "tx_errors": 0, "rx_dropped": dropped, "tx_dropped": 0}}


def test_iface_errors_needs_previous_sample():
    assert na.net_iface_errors_obs(IFACES, None, _counters()) is None
    assert na.net_iface_errors_obs(IFACES, _counters(), None) is None


def test_iface_errors_delta():
    prev = _counters(errors=10, dropped=5)
    curr = _counters(errors=12, dropped=7)
    assert na.net_iface_errors_obs(IFACES, prev, curr) == 4


def test_iface_errors_counter_reset_is_none_not_spike():
    # Section 13: a reset must never fabricate a huge traffic/error burst.
    prev = _counters(errors=1000)
    curr = _counters(errors=3)
    assert na.net_iface_errors_obs(IFACES, prev, curr) is None


def test_iface_errors_no_tracked_ifaces_is_none():
    prev = {"docker0": {"rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}}
    curr = {"docker0": {"rx_errors": 5, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}}
    assert na.net_iface_errors_obs(IFACES, prev, curr) is None


# ---- net_ts_loss (3.8.1 §8): numeric loss rule on the existing engine ------

def _gw(loss, complete=True):
    return {"ok": True, "complete": complete, "loss_pct": loss}


def test_ts_loss_obs_requires_complete_series():
    # INCOMPLETE (busy-guard/stopped) series would understate loss -> UNKNOWN.
    assert na.net_ts_loss_obs(None) is None
    assert na.net_ts_loss_obs("x") is None
    assert na.net_ts_loss_obs(_gw(30.0, complete=False)) is None


def test_ts_loss_obs_unknown_loss_is_none_not_zero():
    # All-UNKNOWN series: loss is genuinely unknown, never fabricated 0%.
    assert na.net_ts_loss_obs(_gw(None)) is None
    assert na.net_ts_loss_obs(_gw("10%")) is None
    assert na.net_ts_loss_obs({}) is None


def test_ts_loss_obs_complete_numeric_series():
    assert na.net_ts_loss_obs(_gw(10.0)) == 10.0
    assert na.net_ts_loss_obs(_gw(0)) == 0.0
    assert na.net_ts_loss_obs(_gw(100.0)) == 100.0


def test_engine_net_ts_loss_single_bad_series_no_incident():
    eng = alert_engine.AlertEngine({})
    # 1 timeout out of 10 = 10.0, below warn=20: never opens an incident,
    # even when repeated.
    assert eng.evaluate("net_ts_loss", 10.0, 100) == []
    assert eng.evaluate("net_ts_loss", 10.0, 400) == []
    assert eng.active_incidents() == []
    # UNKNOWN never flips state.
    assert eng.evaluate("net_ts_loss", None, 700) == []
    assert eng.active_incidents() == []


def test_engine_net_ts_loss_crit_confirm_and_recover():
    eng = alert_engine.AlertEngine({})
    # 60.0 >= crit=50: confirm=2 -> first sample alone is not an alert.
    assert eng.evaluate("net_ts_loss", 60.0, 100) == []
    evs = eng.evaluate("net_ts_loss", 60.0, 400)
    assert len(evs) == 1 and evs[0]["type"] == "alert" and evs[0]["level"] == 2
    assert eng.active_incidents() == ["net_ts_loss"]
    # Hysteresis band (recover=5 .. warn=20): level kept, no spam.
    assert eng.evaluate("net_ts_loss", 15.0, 700) == []
    # Recovery at 0.0 <= recover.
    evs = eng.evaluate("net_ts_loss", 0.0, 1000)
    assert len(evs) == 1 and evs[0]["type"] == "recovery"
    assert eng.active_incidents() == []


def test_engine_net_ts_loss_warn_level():
    eng = alert_engine.AlertEngine({})
    assert eng.evaluate("net_ts_loss", 30.0, 100) == []  # confirm=2
    evs = eng.evaluate("net_ts_loss", 30.0, 400)
    assert len(evs) == 1 and evs[0]["level"] == 1


# ---- integration with the existing AlertEngine ------------------------------

def test_engine_net_rules_confirm_and_recover():
    eng = alert_engine.AlertEngine({})
    # confirm=2: one bad sample must not alert.
    assert eng.evaluate("net_internet", False, 100) == []
    evs = eng.evaluate("net_internet", False, 400)
    assert len(evs) == 1 and evs[0]["type"] == "alert" and evs[0]["level"] == 2
    # UNKNOWN never flips state.
    assert eng.evaluate("net_internet", None, 700) == []
    assert eng.active_incidents() == ["net_internet"]
    evs = eng.evaluate("net_internet", True, 1000)
    assert len(evs) == 1 and evs[0]["type"] == "recovery"
    assert eng.active_incidents() == []


def test_engine_net_probe_failures_thresholds():
    eng = alert_engine.AlertEngine({})
    # 1 failed target -> warn level after confirm=2 samples.
    assert eng.evaluate("net_probe_failures", 1, 100) == []
    evs = eng.evaluate("net_probe_failures", 1, 400)
    assert len(evs) == 1 and evs[0]["level"] == 1
    # 2 failed targets -> critical after confirm=2 (past cooldown 1800).
    assert eng.evaluate("net_probe_failures", 2, 4000) == []
    evs = eng.evaluate("net_probe_failures", 2, 4300)
    assert len(evs) == 1 and evs[0]["level"] == 2
    # zero -> recovery.
    evs = eng.evaluate("net_probe_failures", 0, 7000)
    assert len(evs) == 1 and evs[0]["type"] == "recovery"


def test_engine_net_iface_errors_cooldown_and_threshold():
    eng = alert_engine.AlertEngine({})
    # Below warn (50): no alert.
    assert eng.evaluate("net_iface_errors", 40, 100) == []
    # confirm=2: single bad sample is not an alert.
    assert eng.evaluate("net_iface_errors", 60, 400) == []
    evs = eng.evaluate("net_iface_errors", 60, 700)
    assert len(evs) == 1 and evs[0]["level"] == 1
    # Still bad: no repeat alert.
    assert eng.evaluate("net_iface_errors", 60, 1000) == []
    assert eng.active_incidents() == ["net_iface_errors"]


def test_engine_net_rules_disabled_via_config():
    eng = alert_engine.AlertEngine({"rules": {"net_dns": False}})
    assert eng.evaluate("net_dns", False, 100) == []
    assert eng.evaluate("net_dns", False, 400) == []
    # other net rules still work
    assert "net_internet" in eng.rules


def test_all_net_rules_exist_in_default_config():
    eng = alert_engine.AlertEngine({})
    for rid in na.NET_ALERT_RULES:
        assert rid in eng.rules, rid
        assert eng.rules[rid].get("enabled", True)