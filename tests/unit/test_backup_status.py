"""Unit tests for backup_status (Stage E / E2 - backup-manager status).

Pure module: no telegram, no host IO. Constraints under test:
  * honest state: absence/error -> UNKNOWN/ERROR, never a fresh-looking OK;
  * no internal paths or secrets in the rendered output;
  * fixed command constant - user input is never concatenated;
  * message size is bounded for Telegram (<= 4096).
"""
import json
import os

import backup_status


def _payload(**over):
    base = {
        "ok": True,
        "backup_root": "/home/adelf/backups",
        "free_bytes": 890225487872,
        "free_human": "829.1 GiB",
        "count": 22,
        "total_bytes": 8900000000,
        "latest": {"id": "20261213T012428Z-weekly", "kind": "weekly",
                   "status": "ok", "bytes": 400000000,
                   "deep_verified": True,
                   "path": "/home/adelf/backups/weekly/20261213T012428Z"},
        "kinds": {
            "daily": {"count": 14, "latest": {"id": "20261213T002128Z-daily"}},
            "weekly": {"count": 7, "latest": {"id": "20261213T012428Z-weekly"}},
            "monthly": {"count": 1, "latest": {"id": "20261201T022254Z-monthly"}},
        },
        "retention": {"daily": 14, "weekly": 8, "monthly": 12},
        "incomplete": [],
        "health": {
            "ok": True, "status": "OK", "count": 22, "incomplete": 0,
            "latest": "20261213T012428Z-weekly",
            "latest_success": "20261213T012428Z-weekly",
            "backup_age_hours": 13.14, "verified": True,
            "deep_verified": True, "storage_mode": "local",
            "stale": False, "threshold_hours": 26.0, "reasons": [],
            "offsite": False, "checked_epoch": 1797172410,
        },
        "offsite": False,
        "secrets": {"enabled": True, "passphrase_present": True},
    }
    base.update(over)
    return base


def _out(payload):
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


class TestHealthy:
    def test_ok_status_renders_ok(self):
        res = backup_status.parse_status_output(_out(_payload()))
        assert res["state"] == "OK"
        text = backup_status.render_status(res)
        assert "OK" in text
        assert "22" in text
        assert "829.1 GiB" in text
        # id последнего набора форматируется, путь не показывается
        assert "13.12 01:24Z (weekly)" in text

    def test_deep_verified_false_is_shown(self):
        p = _payload()
        p["health"]["deep_verified"] = False
        res = backup_status.parse_status_output(_out(p))
        assert res["state"] == "OK"
        text = backup_status.render_status(res)
        assert "deep_verified" in text
        assert "нет" in text.lower()

    def test_incomplete_sets_reported(self):
        p = _payload()
        p["incomplete"] = [{"id": "20261212T032000Z-daily", "kind": "daily",
                            "path": "/home/adelf/backups/daily/x"}]
        p["health"]["incomplete"] = 1
        p["health"]["status"] = "INCOMPLETE"
        res = backup_status.parse_status_output(_out(p))
        assert res["state"] == "ERROR"
        text = backup_status.render_status(res)
        assert "Неполные" in text
        assert "/home/adelf" not in text


class TestFailureClasses:
    def test_timeout_is_unknown(self):
        res = backup_status.parse_status_output("⏰ SSH timeout")
        assert res["state"] == "UNKNOWN"
        assert res["payload"] is None
        text = backup_status.render_status(res)
        assert "тайм" in text.lower()

    def test_ssh_transport_error_is_unknown(self):
        res = backup_status.parse_status_output("❌ SSH error: [Errno 250] boom")
        assert res["state"] == "UNKNOWN"
        assert res["payload"] is None

    def test_cli_missing_is_unknown(self):
        raw = ("bash: line 1: /home/adelf/projects/infrastructure/platform/"
               "backup-manager/backup-manager: No such file or directory")
        res = backup_status.parse_status_output(raw)
        assert res["state"] == "UNKNOWN"
        assert "не найден" in backup_status.render_status(res)

    def test_permission_denied_is_unknown(self):
        raw = "bash: line 1: /path/backup-manager: Permission denied"
        res = backup_status.parse_status_output(raw)
        assert res["state"] == "UNKNOWN"
        assert "прав" in backup_status.render_status(res)

    def test_nonzero_exit_ok_false_is_error(self):
        raw = json.dumps({"ok": False,
                          "error": "RuntimeError: config parse failed"})
        res = backup_status.parse_status_output(raw)
        assert res["state"] == "ERROR"
        assert res["payload"] is None
        assert "config parse failed" in backup_status.render_status(res)

    def test_malformed_json_is_unknown(self):
        res = backup_status.parse_status_output("not json at all {{{")
        assert res["state"] == "UNKNOWN"
        assert res["payload"] is None

    def test_empty_output_is_unknown(self):
        assert backup_status.parse_status_output("")["state"] == "UNKNOWN"
        assert backup_status.parse_status_output("   ")["state"] == "UNKNOWN"

    def test_stale_maps_to_warning(self):
        p = _payload()
        p["health"]["status"] = "STALE"
        p["health"]["stale"] = True
        res = backup_status.parse_status_output(_out(p))
        assert res["state"] == "WARNING"
        assert "устарел" in backup_status.render_status(res).lower()

    def test_missing_and_failed_map_to_error(self):
        for st in ("MISSING", "FAILED"):
            p = _payload()
            p["health"]["status"] = st
            assert backup_status.parse_status_output(_out(p))["state"] == "ERROR"

    def test_missing_optional_fields_ok(self):
        minimal = {"ok": True, "count": 0, "health": {"status": "OK"}}
        res = backup_status.parse_status_output(_out(minimal))
        assert res["state"] == "OK"
        assert "н/д" in backup_status.render_status(res)

    def test_missing_health_is_unknown(self):
        p = _payload()
        del p["health"]
        res = backup_status.parse_status_output(_out(p))
        assert res["state"] == "UNKNOWN"


class TestSecurityAndSize:
    def test_no_paths_or_secrets_in_render(self):
        res = backup_status.parse_status_output(_out(_payload()))
        text = backup_status.render_status(res).lower()
        for forbidden in ("/home/adelf", "backup_root", "passphrase",
                          "token", "/backups", "secrets"):
            assert forbidden not in text

    def test_health_reasons_not_rendered_raw(self):
        p = _payload()
        p["health"]["status"] = "WARNING"
        p["health"]["reasons"] = ["missing /home/adelf/backups/daily/x"]
        res = backup_status.parse_status_output(_out(p))
        assert res["state"] == "WARNING"
        assert "/home/adelf" not in backup_status.render_status(res)

    def test_render_size_bound(self):
        p = _payload()
        p["incomplete"] = [{"id": "x%d" % i, "path": "/y" * 100}
                           for i in range(500)]
        p["health"]["reasons"] = ["r" * 200] * 50
        res = backup_status.parse_status_output(_out(p))
        assert len(backup_status.render_status(res)) <= 3500

    def test_command_is_fixed_constant(self):
        cmd = backup_status.status_command()
        assert cmd == backup_status.BM_STATUS_CMD
        assert "%s" not in cmd and "{" not in cmd and "$" not in cmd
        assert cmd.endswith(" status")

    def test_bot_integration_source(self):
        root = os.path.join(os.path.dirname(__file__), "..", "..")
        with open(os.path.join(root, "bot.py"), encoding="utf-8") as f:
            src = f.read()
        assert 'callback_data="backup_manager_status"' in src
        assert "backup_status.status_command()" in src
        assert "backup_status.BM_TIMEOUT_SEC" in src
        idx = src.find('d == "backup_manager_status"')
        assert idx != -1
        branch = src[idx:idx + 1600]
        # admin check прямо в обработчике (требование §4)
        assert "user_is_admin" in branch
        # read-only: никаких деструктивных действий из этого экрана
        for bad in ("delete", "prune", "restore", "run_now", "backup_run"):
            assert bad not in branch.lower()
