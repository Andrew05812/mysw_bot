"""Unit tests for network_analytics (mysw_bot 3.7.0, Etap E)."""
import network_analytics as na

IFACES = [
    {"name": "lo", "kind": "loopback"},
    {"name": "wlp3s0", "kind": "wifi"},
    {"name": "eno1", "kind": "ethernet"},
    {"name": "tailscale0", "kind": "vpn_tunnel"},
    {"name": "vethabc1", "kind": "veth"},
    {"name": "docker0", "kind": "docker_bridge"},
]


def _counters(rx, tx, **extra):
    d = {"rx_bytes": rx, "tx_bytes": tx}
    d.update(extra)
    return {"wlp3s0": {"rx_bytes": rx, "tx_bytes": tx},
            "eno1": {"rx_bytes": 0, "tx_bytes": 0},
            "tailscale0": {"rx_bytes": 1000, "tx_bytes": 2000}}


def test_no_prev_sample_is_not_zero():
    a = na.rates_from(None, _counters(1, 2), None, 10.0, IFACES)
    assert a["ok"] is False
    assert a["reason"] == "no_samples"


def test_rates_normal_delta():
    prev = {"wlp3s0": {"rx_bytes": 1_000_000, "tx_bytes": 500_000},
            "eno1": {"rx_bytes": 10, "tx_bytes": 20},
            "tailscale0": {"rx_bytes": 0, "tx_bytes": 0}}
    curr = {"wlp3s0": {"rx_bytes": 2_000_000, "tx_bytes": 1_500_000},
            "eno1": {"rx_bytes": 10, "tx_bytes": 20},
            "tailscale0": {"rx_bytes": 0, "tx_bytes": 0}}
    a = na.rates_from(prev, curr, 0.0, 10.0, IFACES)
    assert a["ok"] is True
    assert a["window_sec"] == 10.0
    per = {e["name"]: e for e in a["per_iface"]}
    # Only tracked kinds present; virtual ones excluded entirely.
    assert set(per) == {"wlp3s0", "eno1", "tailscale0"}
    assert abs(per["wlp3s0"]["rx_bps"] - 100_000) < 1e-6
    assert abs(per["wlp3s0"]["tx_bps"] - 100_000) < 1e-6
    assert per["eno1"]["status"] == "ok"
    # Total sums only ok entries (rx 100000 + 0 + 0).
    assert abs(a["total"]["rx_bps"] - 100_000) < 1e-6


def test_counter_reset_discarded_not_fabricated():
    prev = {"wlp3s0": {"rx_bytes": 9_000_000, "tx_bytes": 9_000_000}}
    curr = {"wlp3s0": {"rx_bytes": 100, "tx_bytes": 100}}
    a = na.rates_from(prev, curr, 0.0, 10.0, [{"name": "wlp3s0", "kind": "wifi"}])
    per = {e["name"]: e for e in a["per_iface"]}
    assert per["wlp3s0"]["status"] == "reset"
    assert per["wlp3s0"]["rx_bps"] is None
    assert a["total"] is None  # nothing valid -> total unknown, not 0


def test_missing_counter_is_no_data():
    prev = {"wlp3s0": {"rx_bytes": 100, "tx_bytes": 100}}
    curr = {"eno1": {"rx_bytes": 100, "tx_bytes": 100}}
    a = na.rates_from(prev, curr, 0.0, 10.0,
                      [{"name": "wlp3s0", "kind": "wifi"},
                       {"name": "eno1", "kind": "ethernet"}])
    per = {e["name"]: e for e in a["per_iface"]}
    assert per["wlp3s0"]["status"] == "no_data"
    assert per["eno1"]["status"] == "no_data"
    assert a["total"] is None


def test_bad_window_rejected():
    c = {"wlp3s0": {"rx_bytes": 1, "tx_bytes": 1}}
    a = na.rates_from(c, c, 10.0, 5.0, IFACES)
    assert a["ok"] is False
    assert a["reason"] == "bad_window"


def test_negative_counter_value_ignored():
    prev = {"wlp3s0": {"rx_bytes": -5, "tx_bytes": 0}}
    curr = {"wlp3s0": {"rx_bytes": 100, "tx_bytes": 0}}
    a = na.rates_from(prev, curr, 0.0, 10.0, IFACES)
    per = {e["name"]: e for e in a["per_iface"]}
    assert per["wlp3s0"]["status"] == "no_data"


def test_render_unknown_not_zero():
    text = na.render_rates(None)
    assert "н" in text  # honest placeholder
    a = na.rates_from(None, {}, None, None, IFACES)
    text = na.render_rates(a)
    assert "предыдущего замера" in text


def test_render_reset_says_discarded():
    prev = {"wlp3s0": {"rx_bytes": 9_000_000, "tx_bytes": 0}}
    curr = {"wlp3s0": {"rx_bytes": 1, "tx_bytes": 0}}
    a = na.rates_from(prev, curr, 0.0, 10.0,
                      [{"name": "wlp3s0", "kind": "wifi"}])
    text = na.render_rates(a)
    assert "сброшен" in text
    assert "0.0 Мбит" not in text  # no fabricated rate


def test_format_bps():
    assert na.format_bps(None) == "н/д"
    assert "Мбит/с" in na.format_bps(5_000_000)
    assert "бит/с" == na.format_bps(123)[-5:] or "бит/с" in na.format_bps(123)


def test_render_length_clamped():
    ifaces = [{"name": f"eth{i}", "kind": "ethernet"} for i in range(500)]
    prev = {f"eth{i}": {"rx_bytes": 0, "tx_bytes": 0} for i in range(500)}
    curr = {f"eth{i}": {"rx_bytes": 1_000_000, "tx_bytes": 1_000_000}
            for i in range(500)}
    a = na.rates_from(prev, curr, 0.0, 10.0, ifaces)
    assert len(na.render_rates(a)) <= na.MAX_TG_LEN