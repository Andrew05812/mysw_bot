"""Unit tests for storage_ui (3.9.0 §6 - Storage & Backup Center).

Pure module: no host access. The spec constraints under test:
  * directory usage only over the fixed allowlist (no unbounded FS scans);
  * NOT_CONFIGURED instead of invented data;
  * garbage host output never becomes a fake 0.
"""
import storage_ui


class TestAllowlist:
    def test_exact_roots_allowed(self):
        for root in storage_ui.DIR_USAGE_ALLOWLIST:
            assert storage_ui.is_allowlisted(root)

    def test_children_allowed(self):
        assert storage_ui.is_allowlisted("/home/adelf/projects/bots")

    def test_outside_rejected(self):
        for p in ("/", "/etc", "/home/adelf", "/home/adelf/projectsX",
                  "/var/lib/docker", ""):
            assert not storage_ui.is_allowlisted(p)

    def test_traversal_rejected(self):
        assert not storage_ui.is_allowlisted("/home/adelf/projects/../..")

    def test_relative_rejected(self):
        assert not storage_ui.is_allowlisted("etc/passwd")

    def test_dir_usage_cmd_empty_for_all_rejected(self):
        assert storage_ui.dir_usage_cmd(["/etc", "etc"]) == ""


class TestDuParsing:
    def test_parses_du_lines(self):
        text = "1024\t/home/adelf/projects/bots\n2048\t/home/adelf/backups\n"
        rows = storage_ui.parse_du_output(text)
        assert rows == [{"path": "/home/adelf/projects/bots", "bytes": 1024},
                        {"path": "/home/adelf/backups", "bytes": 2048}]

    def test_garbage_skipped_not_zero(self):
        assert storage_ui.parse_du_output("du: skipped\n\nnot-a-line") == []
        assert storage_ui.parse_du_output(None) == []

    def test_render_no_data_is_honest(self):
        text = storage_ui.render_dir_usage([])
        assert "Нет данных" in text and "0 Б" not in text

    def test_render_error_state(self):
        text = storage_ui.render_dir_usage([], error="timeout")
        assert "timeout" in text

    def test_render_capped_at_20(self):
        entries = [{"path": f"/p/{i}", "bytes": i} for i in range(30)]
        text = storage_ui.render_dir_usage(entries)
        assert "и ещё 10" in text


class TestInventory:
    def test_not_configured_without_root(self):
        assert storage_ui.inventory_status("")["status"] == "NOT_CONFIGURED"
        assert storage_ui.inventory_status(None)["status"] == "NOT_CONFIGURED"
        assert storage_ui.inventory_status("relative/path")["status"] == "NOT_CONFIGURED"

    def test_missing_root(self):
        assert storage_ui.inventory_status("/home/adelf/backups", False)["status"] == "MISSING_ROOT"

    def test_unknown_when_probe_failed(self):
        assert storage_ui.inventory_status("/home/adelf/backups", None)["status"] == "UNKNOWN"

    def test_render_not_configured(self):
        text = storage_ui.render_backup_inventory(
            storage_ui.inventory_status("", None), [])
        assert "NOT_CONFIGURED" in text

    def test_parse_inventory_rows(self):
        text = "2048|1700000500|b.tar.gz\n1024|1700000000|a.tar.gz\n"
        rows = storage_ui.parse_inventory_output(text)
        assert rows[0]["name"] == "b.tar.gz" and rows[0]["ts"] == 1700000500
        assert rows[0]["bytes"] == 2048

    def test_parse_inventory_garbage(self):
        assert storage_ui.parse_inventory_output("junk\n1|x|name\n|1|y") == []

    def test_render_lists_rows_newest_first(self):
        rows = [{"name": "b.tar.gz", "bytes": 2048, "ts": 1700000500},
                {"name": "a.tar.gz", "bytes": 1024, "ts": 1700000000}]
        text = storage_ui.render_backup_inventory(
            {"status": "OK", "root": "/home/adelf/backups"}, rows, now_ts=1700003600)
        assert "b.tar.gz" in text and "a.tar.gz" in text
        assert text.index("b.tar.gz") < text.index("a.tar.gz")
        assert "51м" in text  # age of the newest archive (3100s)

    def test_render_empty_root(self):
        text = storage_ui.render_backup_inventory(
            {"status": "OK", "root": "/r"}, [])
        assert "EMPTY" in text

    def test_inventory_cmd_rejects_bad_root(self):
        assert storage_ui.inventory_cmd("") == ""
        assert storage_ui.inventory_cmd("/r/../etc") == ""


class TestFmtBytes:
    def test_none_is_nd(self):
        assert storage_ui.fmt_bytes(None) == "н/д"

    def test_garbage_is_nd(self):
        assert storage_ui.fmt_bytes("abc") == "н/д"

    def test_units(self):
        assert storage_ui.fmt_bytes(512) == "512 Б"
        assert storage_ui.fmt_bytes(2048) == "2.0 КБ"
        assert storage_ui.fmt_bytes(5 * 1024 ** 3) == "5.0 ГБ"