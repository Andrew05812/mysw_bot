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


# --- network history (3.8.1 §6) ---------------------------------------------

def _stats(**over):
    base = {"series_count": 2, "attempts_done": 20, "successes": 18,
            "failures": 2, "avg_loss_pct": 10.0, "avg_rtt_ms": 42.3,
            "max_rtt_ms": 60.0, "max_loss_pct": 30.0, "direct_count": 17,
            "derp_count": 1, "last_ts": 1000000, "degraded_count": 1}
    base.update(over)
    return base


def test_history_none_stats_no_fabricated_zero():
    text = network_ui.render_history(None, None, None, "24 часа", peer="mysw-gw")
    assert "Нет измерений" in text
    assert "История пуста" in text
    assert "0%" not in text  # UNKNOWN must never render as 0% loss


def test_history_none_stats_with_latest_outside_window():
    latest = {"ts": 999999, "status": "ok"}
    text = network_ui.render_history(None, None, None, "1 час",
                                     peer="mysw-gw", latest_row=latest)
    assert "вне окна" in text


def test_history_with_data_and_sparkline():
    pts = [(1000000 + i * 60, float(i)) for i in range(6)]
    text = network_ui.render_history(
        _stats(), pts, pts, "24 часа", peer="mysw-gw",
        latest_row={"ts": 1000000, "status": "ok", "loss_pct": 10.0,
                    "attempts_done": 10, "attempts_planned": 10},
        now_ts=1000360)
    assert "Измерений: 2" in text
    assert "Direct 17" in text and "DERP 1" in text
    assert network_ui.sparkline is not None or "▁" in text
    assert any(ch in text for ch in " ▁▂▃▄▅▆▇█")
    assert "Текущее состояние" in text


def test_history_unknown_avg_loss_not_zero():
    text = network_ui.render_history(
        _stats(avg_loss_pct=None, avg_rtt_ms=None, max_rtt_ms=None,
               max_loss_pct=None), None, None, "7 дней", peer="mysw-gw")
    assert "нет данных" in text
    assert "Средняя потеря: 0%" not in text


def test_history_clamped():
    pts = [(i, float(i)) for i in range(3000)]
    text = network_ui.render_history(_stats(), pts, pts, "30 дней",
                                     peer="x" * 500)
    assert len(text) <= 4096


# --- segment diagnostics (3.8.1 §7) -----------------------------------------

def _probe(kind, ok, target="t", error=None, latency=None):
    return {"kind": kind, "target": target, "ok": ok, "error": error,
            "latency_ms": latency, "phases": None}


def test_diag_no_routes_no_probes_local_segment_wins():
    # Missing default route is a definite local failure: rule #1 outranks
    # "not enough data" (probes never even ran in that state).
    text = network_ui.render_diag(None, None, None, None, {})
    assert "default-маршрут отсутствует" in text
    assert "не выполнялись" in text
    assert "локальном сегменте" in text


def test_diag_no_routes_but_probes_ran_still_local():
    text = network_ui.render_diag([], [_probe("tcp", True)], None, None, {})
    assert "локальном сегменте" in text


def test_diag_missing_default_route_local_segment():
    text = network_ui.render_diag([], [_probe("tcp", True)], None, None, {})
    assert "локальном сегменте" in text


def test_diag_dns_failure_with_tcp_ok():
    routes = [_route()]
    probes = [_probe("tcp", True, "1.1.1.1:443", latency=12.0),
              _probe("dns", False, "google.com", error="SERVFAIL")]
    text = network_ui.render_diag(routes, probes, None, None, {})
    assert "проблема с DNS" in text


def test_diag_all_ok_peer_online_no_problem():
    routes = [_route()]
    probes = [_probe("tcp", True, "1.1.1.1:443", latency=10.0),
              _probe("dns", True, "google.com"),
              _probe("https", True, "https://1.1.1.1/")]
    ts = {"peers": [{"name": "mysw-gw", "online": True, "relay": False}]}
    text = network_ui.render_diag(routes, probes, ts, None, {"peer": "mysw-gw"})
    assert "Явных проблем не обнаружено" in text
    assert "peer online" in text


def test_diag_all_unknown_probes_not_declared_down():
    routes = [_route()]
    probes = [_probe("tcp", None, "1.1.1.1:443", error="no output"),
              _probe("dns", None, "google.com")]
    text = network_ui.render_diag(routes, probes, None, None, {})
    assert "Данных недостаточно" in text
    assert "недоступен" not in text


def test_diag_gw_loss_degradation_hint():
    routes = [_route()]
    probes = [_probe("tcp", True, "1.1.1.1:443", latency=10.0),
              _probe("dns", True, "google.com")]
    ts = {"peers": [{"name": "mysw-gw", "online": True}]}
    gw_latest = {"ts": 1000000, "status": "degraded", "loss_pct": 20.0,
                 "attempts_done": 10, "attempts_planned": 10,
                 "avg_rtt_ms": 55.0, "direct_count": 8, "derp_count": 2}
    text = network_ui.render_diag(routes, probes, ts, gw_latest,
                                  {"peer": "mysw-gw"}, now_ts=1000060)
    assert "деградация" in text
    assert "Последняя серия: 10/10" in text


def test_diag_peer_offline_localized_to_tailscale():
    routes = [_route()]
    probes = [_probe("tcp", True, "1.1.1.1:443", latency=10.0)]
    ts = {"peers": [{"name": "mysw-gw", "online": False}]}
    text = network_ui.render_diag(routes, probes, ts, None, {"peer": "mysw-gw"})
    assert "peer offline" in text


def test_diag_clamped():
    probes = [_probe("https", False, "https://x/" * 40, error="e" * 300)
              for _ in range(50)]
    text = network_ui.render_diag([_route() for _ in range(200)], probes,
                                  None, None, {})
    assert len(text) <= 4096


# --- keyboard ---------------------------------------------------------------

def _flat_callbacks(show30=False):
    return [data for row in network_ui.netc_kb_rows(show_30d=show30)
            for (_label, data) in row]


def test_netc_kb_rows_callback_data_within_64_bytes():
    for show30 in (False, True):
        for row in network_ui.netc_kb_rows(show_30d=show30):
            for (_label, data) in row:
                assert len(data.encode("utf-8")) <= 64


def test_netc_kb_rows_have_back_button():
    flat = _flat_callbacks()
    assert "netc:menu" in flat
    assert "netc:check" in flat


def test_netc_kb_history_and_diag_buttons():
    flat = _flat_callbacks()
    for cb in ("netc:hist1", "netc:hist24", "netc:hist7", "netc:diag"):
        assert cb in flat
    assert "netc:hist30" not in flat  # hidden until 30d data exists


def test_netc_kb_show_30d_adds_button():
    flat = _flat_callbacks(show30=True)
    assert "netc:hist30" in flat
    assert len(flat) == len(set(flat))  # no duplicates

# ---- 3.9.0 DNS Diagnostics rendering (spec §5) --------------------------------

def test_render_dns_diag_empty_is_unknown_not_ok():
    for bad in (None, {}, [], "x"):
        text = network_ui.render_dns_diag(bad)
        assert "Нет данных" in text
        assert "системный резолвер работает" not in text


def test_render_dns_diag_full_shows_evidence():
    diag = {
        "servers": ["8.8.8.8", "fd7a:115c:a1e0::53"],
        "domains": ["google.com"],
        "checks": [
            {"proto": "udp", "server": "8.8.8.8", "domain": "google.com",
             "ok": True, "latency_ms": 12.3, "error": None},
            {"proto": "udp", "server": "fd7a:115c:a1e0::53",
             "domain": "google.com", "ok": False, "latency_ms": None,
             "error": "address_family_unsupported"},
        ],
        "resolver": [{"domain": "google.com", "ok": True,
                      "addresses": ["142.250.1.1"], "error": None}],
        "summary": {"overall": "ok",
                    "per_domain": {"google.com": "resolver_ok"},
                    "detail": {"google.com": {"direct_errors": [
                        "udp:address_family_unsupported"]}}},
    }
    text = network_ui.render_dns_diag(diag)
    assert "8.8.8.8" in text and "fd7a:115c:a1e0::53" in text
    assert "системный резолвер работает" in text
    assert "Прямые запросы" in text
    assert "address_family_unsupported" in text  # точный тип ошибки виден
    assert len(text.encode("utf-8")) <= 4096


def test_render_dns_diag_large_output_clamped():
    diag = {
        "servers": [f"10.0.0.{i}" for i in range(3)],
        "domains": ["a.com", "b.com", "c.com", "d.com"],
        "checks": [
            {"proto": "udp", "server": f"10.0.0.1", "domain": "x" * 60,
             "ok": False, "latency_ms": None, "error": "e" * 80}
            for _ in range(200)
        ],
        "resolver": [],
        "summary": {"overall": "unknown", "per_domain": {}, "detail": {}},
    }
    text = network_ui.render_dns_diag(diag)
    assert len(text.encode("utf-8")) <= 4096
