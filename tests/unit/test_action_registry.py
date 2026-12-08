"""Unit tests for action_registry (3.9.0 §4/§13).

The registry is the ONLY path to container/service control in 3.9.0:
default deny, one-time tokens, user binding, TTL, lock, cooldown.
"""
import json

import pytest

import action_registry as ar
from action_registry import ActionDenied, ActionRegistry, load_allowlist


@pytest.fixture()
def reg():
    return ActionRegistry(allowlist={
        "containers": {"samba": ["start", "stop", "restart"],
                       "uptime-kuma": ["start"]},
        "services": {"mysw-dashboard": ["start", "stop"]},
    })


class TestLoadAllowlist:
    def test_missing_file_is_empty(self, tmp_path):
        assert load_allowlist(str(tmp_path / "nope.json")) == {"containers": {}, "services": {}}

    def test_corrupt_json_is_empty(self, tmp_path):
        p = tmp_path / "a.json"
        p.write_text("{not json", encoding="utf-8")
        assert load_allowlist(str(p)) == {"containers": {}, "services": {}}

    def test_valid_file_filters_unknown_actions(self, tmp_path):
        p = tmp_path / "a.json"
        p.write_text(json.dumps({
            "containers": {"samba": ["stop", "exec", "rm"], "x": []},
            "services": {"u": ["start", "shell"]},
        }), encoding="utf-8")
        al = load_allowlist(str(p))
        assert al["containers"] == {"samba": ["stop"]}
        assert al["services"] == {"u": ["start"]}

    def test_wrong_shape_is_empty(self, tmp_path):
        p = tmp_path / "a.json"
        p.write_text("[1,2,3]", encoding="utf-8")
        assert load_allowlist(str(p)) == {"containers": {}, "services": {}}


class TestIsAllowed:
    def test_default_deny_everything(self):
        reg = ActionRegistry()
        assert not reg.is_allowed("samba", "container.stop")
        assert not reg.is_allowed("mysw-dashboard", "service.start")

    def test_allowlisted_action(self, reg):
        assert reg.is_allowed("samba", "container.stop")
        assert not reg.is_allowed("samba", "container.start") is False
        assert reg.is_allowed("uptime-kuma", "container.start")
        assert not reg.is_allowed("uptime-kuma", "container.stop")

    def test_mybot_never_manageable(self):
        reg = ActionRegistry(allowlist={"containers": {"mybot": ["start", "stop", "restart"]}})
        for a in ("container.start", "container.stop", "container.restart"):
            assert not reg.is_allowed("mybot", a)

    def test_unknown_action_denied(self, reg):
        assert not reg.is_allowed("samba", "container.exec")
        assert not reg.is_allowed("samba", "shell")

    def test_service_kind_uses_services_section(self, reg):
        assert reg.is_allowed("mysw-dashboard", "service.stop")
        assert not reg.is_allowed("mysw-dashboard", "container.stop")


class TestRequestConfirm:
    def test_request_returns_token_and_confirm_consumes(self, reg):
        tok = reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        spec = reg.confirm(user_id=7, token=tok, now=1010)
        assert spec["target"] == "samba"
        assert spec["action"] == "container.stop"
        with pytest.raises(ActionDenied):
            reg.confirm(user_id=7, token=tok, now=1011)  # one-time

    def test_wrong_user_cannot_confirm(self, reg):
        tok = reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        with pytest.raises(ActionDenied) as ei:
            reg.confirm(user_id=8, token=tok, now=1001)
        assert ei.value.reason == "wrong_user"

    def test_expired_token_denied(self, reg):
        tok = reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        with pytest.raises(ActionDenied) as ei:
            reg.confirm(user_id=7, token=tok, now=1000 + ar.TOKEN_TTL_SEC + 1)
        assert ei.value.reason == "expired"

    def test_expired_token_pruned_from_pending(self, reg):
        reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        # after TTL the reservation must free up for a new request
        tok2 = reg.request(user_id=7, target="samba", action="container.stop",
                           now=1000 + ar.TOKEN_TTL_SEC + 1)
        assert tok2

    def test_denied_request_raises(self, reg):
        with pytest.raises(ActionDenied) as ei:
            reg.request(user_id=7, target="mybot", action="container.stop", now=1000)
        assert ei.value.reason == "not_allowed"
        with pytest.raises(ActionDenied):
            reg.request(user_id=7, target="unknown-c", action="container.stop", now=1000)

    def test_one_pending_per_target(self, reg):
        reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        with pytest.raises(ActionDenied) as ei:
            reg.request(user_id=7, target="samba", action="container.restart", now=1001)
        assert ei.value.reason == "busy"

    def test_release_frees_target(self, reg):
        reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        reg.release("samba")
        tok = reg.request(user_id=7, target="samba", action="container.stop", now=1001)
        assert tok


class TestCooldown:
    def test_cooldown_blocks_after_executed(self, reg):
        reg.release("samba", executed=True, now=1000)
        with pytest.raises(ActionDenied) as ei:
            reg.request(user_id=7, target="samba", action="container.stop",
                        now=1000 + ar.COOLDOWN_SEC - 1)
        assert ei.value.reason == "cooldown"
        tok = reg.request(user_id=7, target="samba", action="container.stop",
                          now=1000 + ar.COOLDOWN_SEC)
        assert tok

    def test_cooldown_is_per_target(self, reg):
        reg.release("samba", executed=True, now=1000)
        # uptime-kuma has its own clock
        assert reg.request(user_id=7, target="uptime-kuma",
                           action="container.start", now=1000)

    def test_remaining_cooldown(self, reg):
        reg.release("samba", executed=True, now=1000)
        assert reg.remainingCooldown("samba", now=1010) == pytest.approx(ar.COOLDOWN_SEC - 10)
        assert reg.remainingCooldown("samba", now=1000 + ar.COOLDOWN_SEC + 5) == 0.0
        assert reg.remainingCooldown("fresh", now=1000) == 0.0


class TestSnapshot:
    def test_snapshot_does_not_leak_mutability(self, reg):
        reg.request(user_id=7, target="samba", action="container.stop", now=1000)
        snap = reg.snapshot()
        snap["allowlist"]["containers"]["samba"].append("hack")
        # internal allowlist must be untouched by mutating the snapshot copy
        assert "hack" not in reg.snapshot()["allowlist"]["containers"]["samba"]
        assert snap["pending"] == {"samba": snap["pending"]["samba"]}