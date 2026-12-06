"""Apps registry tests (mysw_bot 3.6.0 §6). Pure data + rendering, no IO."""
import apps_registry as ar


class TestRegistryData:
    def test_ids_unique(self):
        ids = [a["id"] for a in ar.APPS]
        assert len(ids) == len(set(ids))

    def test_categories_valid(self):
        valid = {c for c, _ in ar.CATEGORIES}
        for a in ar.APPS:
            assert a["cat"] in valid

    def test_kinds_valid(self):
        for a in ar.APPS:
            assert a["kind"] in ("docker", "docker_prefix", "systemd")

    def test_only_tgvideo_has_manage(self):
        managed = [a["id"] for a in ar.APPS if a.get("manage")]
        assert managed == ["tgvideo"]

    def test_tgvideo_target_is_real_unit(self):
        a = ar.APP_BY_ID["tgvideo"]
        assert a["target"] == "tg-video.service"

    def test_no_third_party_manage_callbacks(self):
        # Third-party projects must stay read-only (spec §6/§14).
        for a in ar.APPS:
            if a["id"] != "tgvideo":
                assert a.get("manage") is None


class TestStatusIcon:
    def test_running_active_green(self):
        assert ar.status_icon("running") == "🟢"
        assert ar.status_icon("active") == "🟢"

    def test_stopped_red(self):
        for s in ("exited", "inactive", "failed", "dead"):
            assert ar.status_icon(s) == "🔴"

    def test_unknown_neutral(self):
        assert ar.status_icon(None) == "⚪️"
        assert ar.status_icon("") == "⚪️"
        assert ar.status_icon("mixed") == "🟡"


class TestTargets:
    def test_systemd_units(self):
        units = ar.systemd_units()
        assert "xray" in units and "tg-video.service" in units
        assert all(u.endswith(".service") or u in ("xray", "cloudflared", "tailscaled", "mysw-dashboard") for u in units)

    def test_docker_targets(self):
        exact, prefixes = ar.docker_targets()
        assert "mybot" in exact and "uptime-kuma" in exact
        assert prefixes == ["railwaywizzard-"]


class TestRendering:
    def test_list_text_groups_categories(self):
        text = ar.apps_list_text({"tgvideo": "active", "mybot": "running"})
        assert "Медиа" in text and "Сеть" in text
        assert "🟢 🎬 TG-VIDEO" in text
        assert "⚪️" in text  # app without status

    def test_card_text_fields(self):
        app = ar.APP_BY_ID["uptimekuma"]
        text = ar.app_card_text(app, "running")
        assert "Uptime Kuma" in text
        assert "`uptime-kuma`" in text
        assert "🟢" in text and "running" in text
        assert "read-only" in text.lower() or "Read-only" in text

    def test_card_text_no_status(self):
        text = ar.app_card_text(ar.APP_BY_ID["xray"], None)
        assert "н/д" in text and "⚪️" in text

    def test_kb_rows(self):
        rows = ar.apps_kb_rows()
        flat = [cb for row in rows for _, cb in row]
        assert "app_tgvideo" in flat
        assert "appinfo_samba" in flat
        assert flat[-1] == "apps_back"
        assert len(flat) == len(ar.APPS) + 1