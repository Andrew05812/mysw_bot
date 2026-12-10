"""Unit tests for access_center (этап 5.3).

Покрывает: валидацию аргументов до SSH, разбор JSON обёртки swbot-ops,
паттерн подтверждения AccGuard (один в один семантика action_registry),
PendingTargets, разбор табличного вывода swcert, RECOVERED-логику событий
и рендер экранов. сеть/docker/telegram не трогаем (subprocess мокается).
"""
import json
import subprocess
import time

import pytest

import access_center as ac


# ---- валидация аргументов ---------------------------------------------------

class TestValidation:
    def test_serial_accepts_digits(self):
        assert ac.check_serial(100005) == "100005"
        assert ac.check_serial("1") == "1"

    @pytest.mark.parametrize("bad", ["", "1x", "1 2", "-1", "1;rm", "1" * 13,
                                     "$(id)", "`id`", "a/b"])
    def test_serial_rejects_anything_else(self, bad):
        with pytest.raises(ac.BadArgument):
            ac.check_serial(bad)

    @pytest.mark.parametrize("good", ["win-e2e-test", "mysw_gw", "dev.1", "a"])
    def test_device_accepts_safe_ids(self, good):
        assert ac.check_device(good) == good

    @pytest.mark.parametrize("bad", ["", "has space", "semi;colon", "dev|pipe",
                                     "a" * 65, "back`tick", "$(x)", "q\"q", "a/b"])
    def test_device_rejects_unsafe_ids(self, bad):
        with pytest.raises(ac.BadArgument):
            ac.check_device(bad)


# ---- VpsOps ------------------------------------------------------------------

class _FakeCompleted:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


@pytest.fixture()
def ops(tmp_path, monkeypatch):
    key = tmp_path / "swbot_ops"
    key.write_text("dummy")
    o = ac.VpsOps("vps.example", "adelf", str(key), ssh_bin="/usr/bin/ssh")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return _FakeCompleted(stdout='{"ok": true, "rc": 0, "text": "x"}')

    monkeypatch.setattr(subprocess, "run", fake_run)
    return o, calls


class TestVpsOps:
    def test_argv_isolation_flags(self, ops):
        o, calls = ops
        o.status()
        argv, kwargs = calls[0]
        assert argv[0] == "/usr/bin/ssh"
        assert "-T" in argv
        i = argv.index("-o")
        opts = [argv[j + 1] for j in range(len(argv)) if argv[j] == "-o"]
        assert "BatchMode=yes" in opts
        assert "IdentitiesOnly=yes" in opts
        # ФА-3: host key проверяется закреплённому файлу; =no и /dev/null запрещены
        assert "StrictHostKeyChecking=yes" in opts
        assert "StrictHostKeyChecking=no" not in opts
        assert "UserKnownHostsFile=/dev/null" not in opts
        assert "UserKnownHostsFile=" + ac.KNOWN_HOSTS_PATH in opts
        assert argv[-2] == "adelf@vps.example"
        assert argv[-1] == "swbot-ops status"
        assert kwargs["timeout"] == 25

    def test_status_json_parsed(self, ops):
        o, _ = ops
        res = o.status()
        assert res["ok"] is True and res["rc"] == 0

    def test_missing_key_short_circuits(self, tmp_path, monkeypatch):
        o = ac.VpsOps("h", "adelf", str(tmp_path / "nope"))
        called = []
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: called.append(1))
        res = o.status()
        assert res["ok"] is False and res["error"] == "transport:key-missing"
        assert not called

    def test_bad_json_is_transport_error(self, ops, monkeypatch):
        o, _ = ops
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _FakeCompleted(
                                stdout="Connection refused", returncode=255))
        res = o.status()
        assert res["ok"] is False and res["error"] == "transport:bad-json"

    def test_timeout_is_transport_error(self, ops, monkeypatch):
        o, _ = ops

        def boom(*a, **k):
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)

        monkeypatch.setattr(subprocess, "run", boom)
        res = o.status()
        assert res["ok"] is False and res["error"] == "transport:timeout"

    def test_serial_validated_before_ssh(self, ops):
        o, calls = ops
        with pytest.raises(ac.BadArgument):
            o.revoke("1; rm -rf /")
        with pytest.raises(ac.BadArgument):
            o.verify("12" * 7)
        assert calls == []  # ни одного SSH-вызова

    def test_device_shlex_quoted(self, ops):
        o, calls = ops
        o.revoke_device("dev-1_x.y")
        argv = calls[0][0]
        assert argv[-1] == "swbot-ops revoke-device dev-1_x.y"

    def test_list_status_filter_validated(self, ops):
        o, calls = ops
        o.list_certs(status="Revoked")
        assert calls[0][0][-1] == "swbot-ops list --status Revoked"
        with pytest.raises(ac.BadArgument):
            o.list_certs(status="Bogus")
        assert len(calls) == 1

    def test_events_since_bounded(self, ops):
        o, calls = ops
        o.events(42)
        assert calls[0][0][-1] == "swbot-ops events --since 42"
        with pytest.raises(ac.BadArgument):
            o.events(-1)


# ---- AccGuard (семантика action_registry) ------------------------------------

class TestAccGuard:
    def test_request_confirm_release(self):
        g = ac.AccGuard()
        tok = g.request(7, "serial:100005", "cert.revoke", now=1000.0)
        spec = g.confirm(7, tok, now=1005.0)
        assert spec["target"] == "serial:100005"
        assert spec["action"] == "cert.revoke"
        # одноразовость
        with pytest.raises(ac.ActionDenied) as ei:
            g.confirm(7, tok, now=1006.0)
        assert ei.value.reason == "unknown_token"

    def test_wrong_user_denied(self):
        g = ac.AccGuard()
        tok = g.request(7, "serial:1", "cert.revoke", now=1000.0)
        with pytest.raises(ac.ActionDenied) as ei:
            g.confirm(8, tok, now=1001.0)
        assert ei.value.reason == "wrong_user"
        # токен потреблён даже при wrong_user — повтор невозможен
        with pytest.raises(ac.ActionDenied) as ei2:
            g.confirm(7, tok, now=1002.0)
        assert ei2.value.reason == "unknown_token"

    def test_expired_ttl(self):
        g = ac.AccGuard()
        tok = g.request(7, "serial:1", "cert.revoke", now=1000.0)
        with pytest.raises(ac.ActionDenied) as ei:
            g.confirm(7, tok, now=1000.0 + ac.ACC_TOKEN_TTL_SEC + 1)
        assert ei.value.reason == "expired"

    def test_cooldown_after_executed(self):
        g = ac.AccGuard()
        tok = g.request(7, "serial:9", "cert.revoke", now=1000.0)
        g.confirm(7, tok, now=1001.0)
        g.release("serial:9", executed=True, now=1001.0)
        with pytest.raises(ac.ActionDenied) as ei:
            g.request(7, "serial:9", "cert.revoke", now=1030.0)
        assert ei.value.reason == "cooldown"
        # после cooldown — снова можно
        g.request(7, "serial:9", "cert.revoke", now=1062.0)

    def test_busy_one_pending_per_target(self):
        g = ac.AccGuard()
        g.request(7, "serial:5", "cert.revoke", now=1000.0)
        with pytest.raises(ac.ActionDenied) as ei:
            g.request(7, "serial:5", "cert.revoke", now=1001.0)
        assert ei.value.reason == "busy"

    def test_unknown_action_denied(self):
        g = ac.AccGuard()
        with pytest.raises(ac.ActionDenied) as ei:
            g.request(7, "serial:5", "container.stop", now=1000.0)
        assert ei.value.reason == "not_allowed"

    def test_device_action(self):
        g = ac.AccGuard()
        tok = g.request(7, "dev:win-e2e", "cert.revoke_device", now=1000.0)
        spec = g.confirm(7, tok, now=1002.0)
        assert spec["action"] == "cert.revoke_device"


# ---- PendingTargets ----------------------------------------------------------

class TestPendingTargets:
    def test_issue_resolve(self):
        p = ac.PendingTargets()
        tok = p.issue("win-e2e-test")
        assert p.resolve(tok) == "win-e2e-test"

    def test_unknown_token(self):
        p = ac.PendingTargets()
        assert p.resolve("deadbeef") is None

    def test_ttl_expiry(self, monkeypatch):
        p = ac.PendingTargets()
        tok = p.issue("dev1")
        base = time.time()
        monkeypatch.setattr(ac.time, "time", lambda: base + p.TTL_SEC + 1)
        assert p.resolve(tok) is None

    def test_bounded(self):
        p = ac.PendingTargets()
        for i in range(p.MAX_ENTRIES + 50):
            p.issue("dev%d" % i)
        assert len(p._map) <= p.MAX_ENTRIES


# ---- разбор вывода swcert ----------------------------------------------------

SAMPLE_LIST = """SERIAL  DEVICE           NAME     STATUS   ISSUED               VALID_BEFORE         PLATFORM
100001  mysw-gw          mysw-gw  Revoked  2026-12-09T20:07:41  2026-12-10T20:07:41  linux-x86_64
100005  win-e2e-test     ADELF    Revoked  2026-12-10T01:02:01  2026-12-10T02:02:00  windows-amd64
100006  new dev          my name  Active   2026-12-10T02:00:00  forever              linux-x86_64
5 certificate(s)"""


class TestParsing:
    def test_parse_list_rows(self):
        rows = ac.parse_list_rows(SAMPLE_LIST)
        assert rows == [(100001, "mysw-gw"), (100005, "win-e2e-test"),
                        (100006, "new")]

    def test_parse_list_rows_empty_and_garbage(self):
        assert ac.parse_list_rows("") == []
        assert ac.parse_list_rows("garbage\n\nnot a row") == []

    def test_parse_verify(self):
        text = ("serial:          100005\n"
                "in VPS KRL:      yes\n"
                "in GMKtec KRL:   UNKNOWN (GMKtec unreachable -> PENDING)\n"
                "verdict:         MISMATCH\n")
        v = ac.parse_verify(text)
        assert v["verdict"] == "MISMATCH"
        assert v["in_vps"] == "yes"
        assert v["in_gmk"] == "PENDING"

    def test_md_escape(self):
        assert ac.md_escape("a*b_c`d[e]f") == "a\\*b\\_c\\`d\\[e\\]f"


# ---- состояние уведомлений (cursor + RECOVERED) -------------------------------

class TestEventState:
    def test_load_save_roundtrip(self, tmp_path):
        p = str(tmp_path / "st.json")
        assert ac.load_state(p) == {"cursor": 0, "last_level": None}
        ac.save_state(p, {"cursor": 42, "last_level": "CRIT"})
        assert ac.load_state(p) == {"cursor": 42, "last_level": "CRIT"}

    def test_load_corrupt_file(self, tmp_path):
        p = tmp_path / "st.json"
        p.write_text("{not json", encoding="utf-8")
        assert ac.load_state(str(p)) == {"cursor": 0, "last_level": None}

    def test_event_text_levels(self):
        state = {"cursor": 0, "last_level": None}
        t = ac.event_text({"id": 1, "level": "CRIT", "source": "swcert-monitor",
                           "text": "проблема"}, state)
        assert t.startswith("🔴 swcert-monitor")
        assert "проблема" in t

    def test_event_text_recovered(self):
        state = {"cursor": 0, "last_level": "CRIT"}
        t = ac.event_text({"id": 2, "level": "OK", "source": "swcert-monitor",
                           "text": "все проверки OK"}, state)
        assert "RECOVERED" in t
        assert t.startswith("✅")

    def test_event_text_ok_without_alert_is_plain(self):
        state = {"cursor": 0, "last_level": "OK"}
        t = ac.event_text({"id": 3, "level": "OK", "source": "swcert-monitor",
                           "text": "все проверки OK"}, state)
        assert "RECOVERED" not in t

    def test_event_text_empty_is_none(self):
        assert ac.event_text({"id": 4, "level": "OK", "text": "  "},
                             {"last_level": None}) is None
        assert ac.event_text("garbage", {}) is None

    def test_event_text_escapes_markdown(self):
        t = ac.event_text({"id": 5, "level": "WARN", "source": "swcert-monitor",
                           "text": "renew_hook broken"}, {"last_level": None})
        assert "renew\\_hook" in t


# ---- экраны ------------------------------------------------------------------

class TestScreens:
    def test_status_screen_ok(self):
        payload = {"ok": True, "rc": 0, "status": {
            "portal": {"healthy": True, "http": 200},
            "monitor": {"level": "OK", "remaining_hours": 153.2,
                        "not_after": "2026-12-16T07:10:50Z",
                        "checked_at": "2026-12-10T01:56:49Z"},
            "registry": {"total": 5, "active": 0, "revoked": 5, "expired": 0},
            "krl": {"vps_revoked_count": 5, "vps_age_sec": 120},
        }}
        text, rows = ac.status_screen(payload)
        assert "Портал: ✅" in text
        assert "153.2" in text
        assert any(c == "acc:list" for r in rows for _, c in r)

    def test_status_screen_transport_error(self):
        text, rows = ac.status_screen(None, error="transport:timeout")
        assert "❌" in text
        assert rows == [[("◀️ Назад", "acc:root")]]

    def test_list_screen_buttons_within_64b(self):
        text, rows = ac.list_screen(SAMPLE_LIST,
                                    serials=ac.parse_list_rows(SAMPLE_LIST))
        for r in rows:
            for _, c in r:
                assert len(c.encode("utf-8")) <= 64

    def test_show_screen_device_button(self):
        text, rows = ac.show_screen("100005", "device_id: win-e2e-test",
                                    dtok="aabbccdd", device="win-e2e-test")
        flat = [c for r in rows for _, c in r]
        assert "acc:revreq:100005" in flat
        assert "acc:devreq:aabbccdd" in flat
        assert len("acc:devreq:aabbccdd".encode()) <= 64

    def test_confirm_screen_token(self):
        text, rows = ac.confirm_screen("100005", "win-e2e-test", "TOK123")
        flat = [c for r in rows for _, c in r]
        assert "acc:revconf:TOK123" in flat
        assert len("acc:revconf:TOK123".encode()) <= 64

    def test_result_screen_revoked(self):
        text, rows = ac.result_screen("serial", "100005",
                                      {"ok": True, "rc": 0, "text": "done"})
        assert "REVOKED" in text

    def test_result_screen_pending(self):
        text, rows = ac.result_screen("serial", "100005",
                                      {"ok": True, "rc": 2, "text": "PENDING"})
        assert "PENDING" in text
        flat = [c for r in rows for _, c in r]
        assert "acc:verify:100005" in flat

    def test_result_screen_failure(self):
        text, rows = ac.result_screen("serial", "100005",
                                      {"ok": False, "rc": None,
                                       "error": "transport:x"})
        assert "❌" in text

    def test_deny_answers(self):
        assert ac.deny_answer("expired").startswith("⛔")
        assert "истекло" in ac.deny_answer("expired")
        # неизвестная причина тоже по-русски, без утечки деталей
        msg = ac.deny_answer("weird_internal_code")
        assert msg.startswith("⛔") and "отклонено" in msg