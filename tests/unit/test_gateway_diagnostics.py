"""Unit tests for tailscale gateway diagnostics (3.7.1 section 4).

Focus: honesty. CLI missing, empty output or no replies without evidence
must yield UNKNOWN (ok=None / observation None), never 0 ms / 0% loss /
healthy. Engine rule net_ts_gateway must preserve state on UNKNOWN.
No host access, no Telegram API - all I/O is monkeypatched.
"""
import network_alerts as na
import network_config
import network_diagnostics as nd
import network_ui
from alert_engine import AlertEngine

import bot

GW_CFG = {
    "enabled": True, "peer": "mysw-gw", "timeout_sec": 15.0, "attempts": 3,
    "latency_warn_ms": 200.0, "latency_crit_ms": 500.0,
    "loss_warn_pct": 20.0, "loss_crit_pct": 50.0,
}

PING_OK_DIRECT = (
    "pong from mysw-gw (100.116.216.113:41641) via 100.116.158.118:41641 in 1.2 ms\n"
    "pong from mysw-gw (100.116.216.113:41641) via 100.116.158.118:41641 in 1.1 ms\n"
    "pong from mysw-gw (100.116.216.113:41641) via 100.116.158.118:41641 in 1.3 ms\n"
)
PING_OK_DERP = (
    "pong from mysw-gw (100.116.216.113:41641) via derp(hel) in 102ms\n"
    "pong from mysw-gw (100.116.216.113:41641) via derp(hel) in 135ms\n"
    "pong from mysw-gw (100.116.216.113:41641) via derp(hel) in 120ms\n"
)
PING_NO_REPLY = (
    "my-gw is down or offline\n"
)
PING_MIXED = (
    "pong from mysw-gw (100.116.216.113:41641) via derp(hel) in 130 ms\n"
    "pong from mysw-gw (100.116.216.113:41641) via 100.116.158.118:41641 in 1.1 ms\n"
)


# ---- parse_tailscale_ping_output ------------------------------------------

def test_parse_pong_direct():
    s = nd.parse_tailscale_ping_output(PING_OK_DIRECT)
    assert s["replies"] == 3
    assert s["paths"] == ["direct", "direct", "direct"]
    assert not s["no_reply_evidence"]


def test_parse_pong_derp():
    s = nd.parse_tailscale_ping_output(PING_OK_DERP)
    assert s["replies"] == 3
    assert set(s["paths"]) == {"derp"}


def test_parse_no_reply_evidence():
    s = nd.parse_tailscale_ping_output(PING_NO_REPLY)
    assert s["replies"] == 0
    assert s["no_reply_evidence"] is True


def test_parse_empty_and_garbage():
    for out in ("", None, "command not found", "❌ SSH error: boom",
                "❌ SSH exit_code=127"):
        s = nd.parse_tailscale_ping_output(out)
        assert s["replies"] == 0
        assert s["no_reply_evidence"] is False


def test_parse_rejects_absurd_latency():
    out = "pong from mysw-gw via 1.2.3.4:41641 in 99999999 ms"
    s = nd.parse_tailscale_ping_output(out)
    assert s["replies"] == 0


# ---- summarize_tailscale_ping ---------------------------------------------

def test_summarize_healthy_direct():
    r = nd.summarize_tailscale_ping(PING_OK_DIRECT, "mysw-gw", 3)
    assert r["ok"] is True
    assert r["replies"] == 3 and r["attempts"] == 3
    assert r["loss_pct"] == 0.0
    assert r["path"] == "direct"
    assert r["min_latency_ms"] <= r["latency_ms"] <= r["max_latency_ms"]


def test_summarize_healthy_derp():
    r = nd.summarize_tailscale_ping(PING_OK_DERP, "mysw-gw", 3)
    assert r["ok"] is True
    assert r["path"] == "derp"


def test_summarize_partial_loss():
    r = nd.summarize_tailscale_ping(
        "pong from mysw-gw via 1.2.3.4:41641 in 100 ms", "mysw-gw", 3)
    assert r["ok"] is True
    assert r["replies"] == 1
    assert r["loss_pct"] == round(100.0 * 2 / 3, 1)


def test_summarize_mixed_prefers_direct():
    r = nd.summarize_tailscale_ping(PING_MIXED, "mysw-gw", 3)
    assert r["ok"] is True
    assert r["path"] == "direct"


def test_summarize_no_reply_evidence():
    r = nd.summarize_tailscale_ping(PING_NO_REPLY, "mysw-gw", 3)
    assert r["ok"] is False
    assert r["loss_pct"] == 100.0
    assert r["latency_ms"] is None  # never 0 ms
    assert r["error"] == "no reply from peer"


def test_summarize_unknown_on_missing_cli():
    for out in ("", "bash: tailscale: command not found", "❌ SSH timeout"):
        r = nd.summarize_tailscale_ping(out, "mysw-gw", 3)
        assert r["ok"] is None
        assert r["latency_ms"] is None
        assert r["loss_pct"] is None


# ---- bot._netc_gateway_ping (host_run monkeypatched) -----------------------

def test_gateway_ping_uses_bounded_command(monkeypatch):
    seen = {}

    def fake_host_run(cmd, timeout=None):
        seen["cmd"] = cmd
        return PING_OK_DERP

    monkeypatch.setattr(bot, "host_run", fake_host_run)
    r = bot._netc_gateway_ping(GW_CFG)
    assert r["ok"] is True
    assert "tailscale ping" in seen["cmd"]
    assert "-c 3" in seen["cmd"]
    assert seen["cmd"].rstrip().endswith("mysw-gw")


def test_gateway_ping_unknown_on_ssh_error(monkeypatch):
    monkeypatch.setattr(bot, "host_run",
                        lambda cmd, timeout=None: "❌ SSH error: refused")
    r = bot._netc_gateway_ping(GW_CFG)
    assert r["ok"] is None


def test_gateway_ping_rejects_bad_peer(monkeypatch):
    seen = {}

    def fake_host_run(cmd, timeout=None):
        seen["cmd"] = cmd
        return ""

    monkeypatch.setattr(bot, "host_run", fake_host_run)
    bot._netc_gateway_ping({**GW_CFG, "peer": "bad; rm -rf /"})
    assert seen["cmd"].rstrip().endswith("mysw-gw")


def test_gateway_ping_clamps_attempts_and_timeout(monkeypatch):
    seen = {}

    def fake_host_run(cmd, timeout=None):
        seen["cmd"] = cmd
        return ""

    monkeypatch.setattr(bot, "host_run", fake_host_run)
    bot._netc_gateway_ping({**GW_CFG, "attempts": 99, "timeout_sec": 999})
    assert "-c 8" in seen["cmd"]
    assert seen["cmd"].startswith("timeout 60 ")


# ---- net_ts_gateway_obs ----------------------------------------------------

def test_obs_none_without_inputs():
    assert na.net_ts_gateway_obs(None, GW_CFG) is None
    assert na.net_ts_gateway_obs({"ok": None}, GW_CFG) is None
    assert na.net_ts_gateway_obs({"ok": True}, None) is None


def test_obs_disabled_config():
    assert na.net_ts_gateway_obs({"ok": False}, {**GW_CFG, "enabled": False}) is None


def test_obs_no_reply_is_false():
    assert na.net_ts_gateway_obs({"ok": False, "loss_pct": 100.0}, GW_CFG) is False


def test_obs_crit_thresholds_are_false():
    good = {"ok": True, "latency_ms": 120.0, "loss_pct": 0.0}
    assert na.net_ts_gateway_obs({**good, "latency_ms": 600.0}, GW_CFG) is False
    assert na.net_ts_gateway_obs({**good, "loss_pct": 55.0}, GW_CFG) is False


def test_obs_warn_level_stays_true():
    # warn degradation is UI information, not an alert (crit only)
    ok = {"ok": True, "latency_ms": 300.0, "loss_pct": 30.0}
    assert na.net_ts_gateway_obs(ok, GW_CFG) is True


def test_obs_missing_metrics_is_none():
    assert na.net_ts_gateway_obs({"ok": True}, GW_CFG) is None


def test_observations_includes_gateway_rule():
    obs = na.observations(gw_summary={"ok": True, "latency_ms": 10.0,
                                      "loss_pct": 0.0}, gw_cfg=GW_CFG)
    assert obs["net_ts_gateway"] is True
    obs2 = na.observations()  # defaults -> UNKNOWN everywhere
    assert obs2["net_ts_gateway"] is None


# ---- alert_engine rule -----------------------------------------------------

def test_engine_rule_registered_bool():
    eng = AlertEngine()
    assert "net_ts_gateway" in eng.rules
    assert "net_ts_gateway" in __import__("alert_engine").BOOL_HEALTH_RULES
    assert "net_ts_gateway" in na.NET_ALERT_RULES


def test_engine_confirm_then_alert_and_recovery():
    eng = AlertEngine()
    bad = False
    # confirm=2: first failure alone must not alert
    assert eng.evaluate("net_ts_gateway", bad, 1000) == []
    events = eng.evaluate("net_ts_gateway", bad, 1300)
    assert len(events) == 1 and events[0]["type"] == "alert"
    # recovery needs confirm-like immediate bool drop: one True recovers
    events = eng.evaluate("net_ts_gateway", True, 1600)
    assert len(events) == 1 and events[0]["type"] == "recovery"


def test_engine_unknown_preserves_state():
    eng = AlertEngine()
    eng.evaluate("net_ts_gateway", False, 1000)
    eng.evaluate("net_ts_gateway", False, 1300)  # incident open
    assert eng.active_incidents() == ["net_ts_gateway"]
    # UNKNOWN (None) must neither open nor recover anything
    assert eng.evaluate("net_ts_gateway", None, 1600) == []
    assert eng.active_incidents() == ["net_ts_gateway"]


# ---- network_config validation ---------------------------------------------

def test_config_defaults():
    cfg = network_config.validate_config({})
    gw = cfg["tailscale_gateway"]
    assert gw["peer"] == "mysw-gw"
    assert gw["enabled"] is True
    assert gw["attempts"] == 3
    assert gw["latency_warn_ms"] < gw["latency_crit_ms"]
    assert gw["loss_warn_pct"] <= gw["loss_crit_pct"]


def test_config_validation_clamps_and_filters():
    cfg = network_config.validate_config({"tailscale_gateway": {
        "peer": "bad; echo pwn", "attempts": 999, "timeout_sec": -5,
        "latency_warn_ms": "abc", "enabled": "yes",
    }})
    gw = cfg["tailscale_gateway"]
    assert gw["peer"] == "mysw-gw"          # bad hostname -> default
    assert gw["attempts"] == 8               # clamped to upper bound
    assert gw["timeout_sec"] == 3.0          # clamped to lower bound
    assert gw["latency_warn_ms"] == 200.0    # garbage -> default
    assert gw["enabled"] is True             # non-bool -> default


# ---- network_ui.render_gateway ----------------------------------------------

def test_render_unknown_never_shows_zero():
    text = network_ui.render_gateway({"ok": None, "peer": "mysw-gw"}, GW_CFG)
    assert "UNKNOWN" in text or "Нет данных" in text
    assert "0 ms" not in text
    assert "🔴" not in text  # UNKNOWN is not a fault


def test_render_none_summary():
    text = network_ui.render_gateway(None, GW_CFG)
    assert "Нет данных" in text


def test_render_healthy():
    r = nd.summarize_tailscale_ping(PING_OK_DERP, "mysw-gw", 3)
    text = network_ui.render_gateway(r, GW_CFG)
    assert "🟢" in text
    assert "DERP relay" in text
    assert "119.0 ms" in text  # avg of 102/135/120


def test_render_fault():
    r = nd.summarize_tailscale_ping(PING_NO_REPLY, "mysw-gw", 3)
    text = network_ui.render_gateway(r, GW_CFG)
    assert "🔴" in text
    assert "100.0%" in text


def test_render_disabled():
    text = network_ui.render_gateway(None, {**GW_CFG, "enabled": False})
    assert "отключена" in text


def test_kb_rows_have_gateway_button_within_64_bytes():
    flat = [data for row in network_ui.netc_kb_rows()
            for (_t, data) in row if isinstance(data, str)]
    assert "netc:gw" in flat
    assert all(len(d.encode("utf-8")) <= 64 for d in flat)