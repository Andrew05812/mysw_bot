"""Unit tests for network_ui (mysw_bot 3.7.0, spec section 3).

Key contract: no data => UNKNOWN, never NORMAL/OK. All renderers must be
crash-safe on empty/None input and keep output within Telegram limits.
"""
import network_ui


def _iface(name="eth0", up=True, lower_up=True, ipv4=None):
    return {
        "name": name, "kind": "physical", "mac": "aa:bb:cc:dd:ee:ff",
        "up": up, "lower_up": lower_up, "operstate": "UP" if up else "DOWN",
        "mtu": 1500, "ipv4": ipv4 or [{"ip": "192.168.1.10", "prefixlen": 24}],
        "ipv6": [], "is_virtual": False,
    }


def _route(dst="default", gw="192.168.1.1", iface="eth0", metric=100):
    return {"iface": iface, "dst": dst, "gateway": gw, "metric": metric,
            "scope": None, "proto": "dhcp", "src": None}


# --- connectivity: UNKNOWN must never masquerade as NORMAL -----------------

def test_connectivity_none_state_is_unknown():
    text = network_ui.render_connectivity(None, None, None)
    assert "UNKNOWN" in text
    assert "Интернет доступен" not in text


def test_connectivity_unknown_state_string_is_unknown():
    text = network_ui.render_connectivity("SOMETHING_NEW", "x", None)
    assert "UNKNOWN" in text


def test_connectivity_without_probes_says_not_run():
    text = network_ui.render_connectivity("INTERNET_OK", None, None)
    assert "не выполнялись" in text


def test_connectivity_ok_state_with_probes():
    probes = [{"kind": "tcp", "target": "1.1.1.1:443", "ok": True,
               "latency_ms": 12.3, "error": None, "ts": 0.0}]
    text = network_ui.render_connectivity("INTERNET_OK", "all good", probes)
    assert "Интернет доступен" in text
    assert "1.1.1.1:443" in text


def test_connectivity_dns_failure_state_rendered():
    text = network_ui.render_connectivity("DNS_FAILURE", None, None)
    assert "Ошибка DNS" in text


# --- limits and escaping ----------------------------------------------------

def test_output_clamped_to_4096():
    big = [_route(dst=f"10.{i}.{i}.0/24", gw="192.168.1.1") for i in range(200)]
    text = network_ui.render_routing(big)
    assert len(text) <= network_ui.MAX_TG_LEN == 4096


def test_markdown_specials_escaped():
    ifaces = [_iface(ipv4=[{"ip": "10.0.0.1", "prefixlen": 24}])]
    ifaces[0]["name"] = "ev*_lo]cal"
    text = network_ui.render_interfaces(ifaces)
    assert "ev\\*_lo\\]cal" in text or "ev*_" not in text


# --- routing ----------------------------------------------------------------

def test_single_default_route_shown_first():
    routes = [_route(dst="10.0.0.0/24", gw=None, iface="eth0"),
              _route(dst="default", gw="192.168.1.1")]
    text = network_ui.render_routing(routes)
    assert text.index("default") < text.index("10.0.0.0/24")


def test_multiple_default_routes_not_an_error():
    routes = [_route(iface="eth0", metric=100), _route(iface="wg0", metric=50)]
    text = network_ui.render_routing(routes)
    assert "не ошибка" in text
    assert text.index("wg0") < text.index("eth0")  # sorted by metric


def test_routing_none_shows_missing_default():
    text = network_ui.render_routing(None)
    assert "отсутствует" in text


# --- interfaces -------------------------------------------------------------

def test_iface_down_marked_down():
    text = network_ui.render_interfaces([_iface(up=False)])
    assert "DOWN" in text


def test_iface_no_carrier_marked():
    text = network_ui.render_interfaces([_iface(up=True, lower_up=False)])
    assert "NO-CARRIER" in text


def test_interfaces_empty_none_safe():
    text = network_ui.render_interfaces(None)
    assert len(text) > 0


# --- tailscale: whitelist only, no secrets ----------------------------------

def test_tailscale_filters_unknown_fields():
    ts = {"self": {"hostname": "mysw-gw", "os": "linux", "backend": "Running",
                   "ips": ["100.64.0.1"],
                   "privateKey": "SECRET-KEY-MUST-NOT-LEAK",
                   "nodeKey": "SECRET-UUID-MUST-NOT-LEAK"},
          "peers": []}
    text = network_ui.render_tailscale(ts)
    assert "SECRET" not in text
    assert "mysw-gw" in text


def test_tailscale_exit_node_fact_not_claimed():
    text = network_ui.render_tailscale({"self": {}, "peers": []}, None)
    assert "не определялся" in text


def test_tailscale_none_is_safe():
    text = network_ui.render_tailscale(None)
    assert len(text) > 0


# --- other renderers --------------------------------------------------------

def test_render_cloud_none_shows_unavailable():
    text = network_ui.render_cloud(None)
    assert "UNAVAILABLE" in text.upper() or "\U0001f50d" in text


def test_render_docker_networks_empty():
    text = network_ui.render_docker_networks([])
    assert len(text) > 0


def test_render_menu_no_data():
    text = network_ui.render_menu(None, None)
    assert "недоступен" in text or "UNKNOWN" in text or "\U0001f50d" in text


def test_render_vpn_none_safe():
    text = network_ui.render_vpn(None, None)
    assert len(text) > 0


# --- keyboard ---------------------------------------------------------------

def _flat_callbacks():
    return [data for row in network_ui.netc_kb_rows()
            for (_label, data) in row]


def test_netc_kb_rows_callback_data_within_64_bytes():
    for row in network_ui.netc_kb_rows():
        for (_label, data) in row:
            assert len(data.encode("utf-8")) <= 64


def test_netc_kb_rows_have_back_button():
    flat = _flat_callbacks()
    assert "netc:menu" in flat
    assert "netc:check" in flat