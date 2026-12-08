"""Unit tests for tailscale gateway diagnostics (3.7.1 section 4, extended
by 3.8.1 section 4: reliability series of N single-ping attempts).

Focus: honesty. CLI missing, empty output or no replies without evidence
must yield UNKNOWN (ok=None / observation None), never 0 ms / 0% loss /
healthy. Unknown attempts are never counted as failures. Insufficient
decided samples yield UNKNOWN, not "down". Engine rule net_ts_gateway must
preserve state on UNKNOWN.
No host access, no Telegram API - all I/O is monkeypatched.
"""
import asyncio

import network_alerts as na
import network_config
import network_diagnostics as nd
import network_ui
from alert_engine import AlertEngine

import bot

GW_CFG = {
    "enabled": True, "peer": "mysw-gw",
    "timeout_sec": 5.0, "attempts": 10, "interval_sec": 1.0,
    "series_timeout_sec": 90.0,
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


# ---- bot._netc_gateway_series (host_run monkeypatched) ----------------------

PING_OK_DIRECT_ONE = (
    "pong from mysw-gw (100.116.216.113:41641) "
    "via 100.116.158.118:41641 in 1.2 ms"
)
PING_OK_DERP_ONE = "pong from mysw-gw (100.116.216.113:41641) via derp(hel) in 102ms"


def _fake_runner(outputs):
    """host_run fake: returns outputs[i] per call, last one repeats."""
    calls = []

    def fake(cmd, timeout=None):
        calls.append(cmd)
        return outputs[min(len(calls) - 1, len(outputs) - 1)]

    return fake, calls


def test_gateway_series_single_ping_per_attempt(monkeypatch):
    fake, calls = _fake_runner([PING_OK_DIRECT_ONE])
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["ok"] is True and r["status"] == "ok"
    assert r["attempts_done"] == 10 and r["replies"] == 10
    assert r["loss_pct"] == 0.0 and r["complete"] is True
    assert r["path"] == "direct"
    assert len(calls) == 10
    for cmd in calls:
        assert "tailscale ping -c 1" in cmd      # one ping per invocation
        assert "--timeout 5s" in cmd             # per-attempt timeout, not wall
        assert cmd.startswith("timeout ")        # outer wall-clock guard
        assert cmd.rstrip().endswith("mysw-gw")  # peer last, validated


def test_gateway_series_partial_loss_is_honest(monkeypatch):
    outs = [PING_OK_DIRECT_ONE] * 7 + [PING_NO_REPLY] * 3
    fake, _ = _fake_runner(outs)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["replies"] == 7
    assert r["failures"] == 3 and r["unknown"] == 0
    assert r["loss_pct"] == 30.0                 # 3/10, not hidden
    assert r["ok"] is True and r["status"] == "degraded"


def test_gateway_series_one_timeout_of_ten_is_honest_loss(monkeypatch):
    # §11 "1/10": one timeout out of 10 -> exactly 10% loss, degraded, and
    # the numeric observation feeds the engine (below default warn=20).
    outs = [PING_OK_DIRECT_ONE] * 9 + [PING_NO_REPLY]
    fake, _ = _fake_runner(outs)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["replies"] == 9 and r["failures"] == 1 and r["unknown"] == 0
    assert r["loss_pct"] == 10.0
    assert r["ok"] is True and r["status"] == "degraded"
    assert na.net_ts_loss_obs(r) == 10.0              # numeric rule input
    assert na.net_ts_gateway_obs(r, GW_CFG) is True   # 10% < warn: informational


def test_gateway_series_half_loss_at_crit(monkeypatch):
    # §11 "5/10": 50% loss sits exactly at the crit threshold (>= crit).
    outs = [PING_OK_DIRECT_ONE] * 5 + [PING_NO_REPLY] * 5
    fake, _ = _fake_runner(outs)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["replies"] == 5 and r["failures"] == 5 and r["loss_pct"] == 50.0
    assert r["ok"] is True and r["status"] == "degraded"
    assert na.net_ts_loss_obs(r) == 50.0
    assert na.net_ts_gateway_obs(r, GW_CFG) is False  # loss >= crit -> False


def test_gateway_series_jitter_and_per_attempt_rtt(monkeypatch):
    # §11: jitter = max - min of successful RTTs; every decided attempt keeps
    # its own rtt in attempts_detail (no averaged-away data).
    a = ("pong from mysw-gw (100.116.216.113:41641) "
         "via 100.116.158.118:41641 in 1.2 ms")
    b = ("pong from mysw-gw (100.116.216.113:41641) "
         "via 100.116.158.118:41641 in 50.0 ms")
    fake, _ = _fake_runner([a, b] * 5)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["min_latency_ms"] == 1.2 and r["max_latency_ms"] == 50.0
    assert r["jitter_ms"] == 48.8
    assert r["latency_ms"] == 25.6
    detail = r["attempts_detail"]
    assert [x["rtt_ms"] for x in detail] == [1.2, 50.0] * 5


def test_gateway_series_all_down(monkeypatch):
    fake, _ = _fake_runner([PING_NO_REPLY])
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["ok"] is False and r["status"] == "down"
    assert r["loss_pct"] == 100.0 and r["failures"] == 10
    assert r["latency_ms"] is None               # never 0 ms


def test_gateway_series_cli_missing_is_unknown(monkeypatch):
    monkeypatch.setattr(bot, "host_run", lambda cmd, timeout=None: "")
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["ok"] is None                       # UNKNOWN, not "down"
    assert r["loss_pct"] is None                 # not 0%, not 100%
    assert r["status"] == "unknown"
    assert r["unknown"] == 10 and r["failures"] == 0
    assert "no usable output" in (r["error"] or "")


def test_gateway_series_ssh_error_is_unknown(monkeypatch):
    monkeypatch.setattr(bot, "host_run",
                        lambda cmd, timeout=None: "❌ SSH error: refused")
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["ok"] is None and r["unknown"] == 10


def test_gateway_series_runner_exception_is_not_failure(monkeypatch):
    def boom(cmd, timeout=None):
        raise RuntimeError("host unreachable")

    monkeypatch.setattr(bot, "host_run", boom)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["ok"] is None
    assert r["failures"] == 0 and r["unknown"] == 10  # no evidence != loss
    assert "run error" in (r["error"] or "")


def test_gateway_series_insufficient_sample_is_unknown(monkeypatch):
    # 2 pongs + 8 timeouts: decided >= 5 -> honest loss, still degraded.
    # Below min(5, planned) decided the result must be UNKNOWN, not "down".
    outs = ([PING_OK_DIRECT_ONE, PING_NO_REPLY] * 2
            + ["timeout: no response from host"] * 6)
    fake, _ = _fake_runner(outs)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["failures"] == 8 and r["replies"] == 2
    assert r["ok"] is True and r["status"] == "degraded"
    assert r["loss_pct"] == 80.0

    # planned=10 but only 2 decided attempts total -> UNKNOWN
    outs2 = [PING_OK_DIRECT_ONE, PING_NO_REPLY] + [""] * 8
    fake2, _ = _fake_runner(outs2)
    monkeypatch.setattr(bot, "host_run", fake2)
    r2 = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r2["failures"] == 1 and r2["replies"] == 1 and r2["unknown"] == 8
    assert r2["ok"] is None                      # decided=2 < 5 -> UNKNOWN
    assert r2["status"] == "unknown"
    assert r2["loss_pct"] == 50.0                # shown but not acted upon


def test_gateway_series_path_switch_direct_to_derp(monkeypatch):
    outs = [PING_OK_DIRECT_ONE] * 5 + [PING_OK_DERP_ONE] * 5
    fake, _ = _fake_runner(outs)
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0}))
    assert r["path"] == "mixed"                  # path changes per attempt
    assert r["direct_count"] == 5 and r["derp_count"] == 5
    assert r["path_changes"] == 1                # switch happened once


def test_gateway_series_rejects_bad_peer_without_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(bot, "host_run",
                        lambda cmd, timeout=None: calls.append(cmd) or "")
    r = asyncio.run(bot._netc_gateway_series(
        {**GW_CFG, "peer": "bad; rm -rf /", "interval_sec": 0.0}))
    assert calls == []                           # no command ever executed
    assert r["ok"] is None
    assert r["stop_reason"] == "invalid peer"    # no silent mysw-gw fallback


def test_gateway_series_busy_guard(monkeypatch):
    calls = []
    monkeypatch.setattr(bot, "host_run",
                        lambda cmd, timeout=None: calls.append(cmd) or "")

    async def go():
        async with bot._netc_gw_series_lock:
            return await bot._netc_gateway_series({**GW_CFG, "interval_sec": 0.0})

    r = asyncio.run(go())
    assert r.get("error") == "probe already running"
    assert r["ok"] is None and r["complete"] is False
    assert calls == []


def test_gateway_series_series_timeout_stops_honestly(monkeypatch):
    clock = {"t": 0.0}
    monkeypatch.setattr(nd.time, "monotonic", lambda: clock["t"])
    calls = []

    def slow_run(cmd, timeout=None):
        calls.append(cmd)
        clock["t"] += 30.0                       # each attempt eats the budget
        return PING_OK_DIRECT_ONE

    monkeypatch.setattr(bot, "host_run", slow_run)
    r = asyncio.run(bot._netc_gateway_series(
        {**GW_CFG, "interval_sec": 0.0, "series_timeout_sec": 10.0}))
    assert r["stop_reason"] == "series_timeout"
    assert r["attempts_done"] == 1               # honest: not 10 of 10
    assert r["complete"] is False
    assert r["ok"] is None                       # incomplete -> UNKNOWN
    assert len(calls) == 1


def test_gateway_series_clamps_attempts_and_timeout(monkeypatch):
    fake, calls = _fake_runner([""])
    monkeypatch.setattr(bot, "host_run", fake)
    r = asyncio.run(bot._netc_gateway_series(
        {**GW_CFG, "attempts": 99, "timeout_sec": 999, "interval_sec": 0.0}))
    assert len(calls) == 20                      # attempts clamped to 20
    assert "--timeout 30s" in calls[0]           # per-attempt clamped to 30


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
    assert gw["attempts"] == 10              # 3.8.1 standard sample size
    assert gw["timeout_sec"] == 5.0          # per-attempt, not whole-series
    assert gw["interval_sec"] == 1.0
    assert gw["series_timeout_sec"] == 90.0
    assert gw["latency_warn_ms"] < gw["latency_crit_ms"]
    assert gw["loss_warn_pct"] <= gw["loss_crit_pct"]
    assert cfg["history"]["retention_days"] == 30


def test_config_validation_clamps_and_filters():
    cfg = network_config.validate_config({"tailscale_gateway": {
        "peer": "bad; echo pwn", "attempts": 999, "timeout_sec": -5,
        "latency_warn_ms": "abc", "enabled": "yes",
        "interval_sec": -1, "series_timeout_sec": 10 ** 6,
    }})
    gw = cfg["tailscale_gateway"]
    assert gw["peer"] == "mysw-gw"          # bad hostname -> default
    assert gw["attempts"] == 20              # clamped to upper bound
    assert gw["timeout_sec"] == 1.0          # clamped to lower bound
    assert gw["latency_warn_ms"] == 200.0    # garbage -> default
    assert gw["enabled"] is True             # non-bool -> default
    assert gw["interval_sec"] == 0.0         # clamped to lower bound
    assert gw["series_timeout_sec"] == 600.0 # clamped to upper bound


def test_config_legacy_37x_config_stays_valid():
    # A 3.7.x config on disk (timeout_sec=15 whole-command, attempts=3) must
    # load without errors and be reinterpreted for the 3.8.1 per-attempt series.
    cfg = network_config.validate_config({
        "tailscale_gateway": {"peer": "mysw-gw", "timeout_sec": 15.0,
                              "attempts": 3},
    })
    gw = cfg["tailscale_gateway"]
    assert gw["timeout_sec"] == 15.0
    assert gw["attempts"] == 3
    assert gw["interval_sec"] == 1.0          # new key filled by default
    assert gw["series_timeout_sec"] == 90.0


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