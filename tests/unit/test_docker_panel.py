"""Docker panel tests: main-menu button, container list/detail, and the
containers / cinfo_ / logs_ / opsreq_ / opsconf_ / opscancel_ callbacks.

No real Telegram, Docker daemon or SSH: bot.docker_client is replaced with
fakes that mirror the docker SDK surface used by bot.py (containers.list,
containers.get, container.stop/start/restart/logs, image.tags, image.short_id).

3.9.0 §4/§13: the old ID-prefix stop_/start_/restart_ handlers are gone.
Control is default-deny: buttons appear only for allowlisted targets (keyed
by NAME), every action goes through request -> one-time confirm -> verified
execution -> audit.
"""
import asyncio

import bot


# ---- fakes mirroring the docker SDK surface used by bot.py ----

class FakeImage:
    def __init__(self, tags, short_id="sha256:abcdef123456"):
        self.tags = tags
        self.short_id = short_id


class FakeContainer:
    def __init__(self, cid, name, status="running", tags=None, labels=None,
                 logs_data=b"line1\nline2\n"):
        self.id = cid
        self.name = name
        self.status = status
        self.labels = labels or {}
        self.image = FakeImage(tags if tags is not None else [f"{name}:test"])
        self.attrs = {"Created": "2026-12-01T10:00:00", "NetworkSettings": {"Ports": {}}}
        self._logs = logs_data
        self.actions = []

    def logs(self, tail=None):
        return self._logs

    def stop(self):
        self.actions.append("stop")
        self.status = "exited"

    def start(self):
        self.actions.append("start")
        self.status = "running"

    def restart(self):
        self.actions.append("restart")


class FakeContainersNS:
    def __init__(self, containers):
        self._all = containers

    def list(self, all=False):  # noqa: A002 - SDK signature
        return list(self._all)

    def get(self, cid):
        # docker SDK get() accepts both an id prefix and a full name; 3.9.0
        # ops flow keys targets by NAME.
        for c in self._all:
            if c.id.startswith(cid) or c.name == cid or c.name.lstrip("/") == cid:
                return c
        raise KeyError(f"No such container: {cid}")


class FakeClient:
    def __init__(self, containers):
        self.containers = FakeContainersNS(containers)


# ---- telegram stubs (same shape as tests/handlers/test_handlers.py) ----

class StubUser:
    def __init__(self, uid):
        self.id = uid


class StubMessage:
    def __init__(self, text=""):
        self.text = text
        self.sent_text = None

    async def reply_text(self, text, **kw):
        self.sent_text = text
        return StubMessage(text)


class StubBotAPI:
    def __init__(self):
        self.sent = []

    async def send_message(self, chat_id, text, **kw):
        self.sent.append(text)
        return StubMessage(text)


class StubCallback:
    def __init__(self, uid, data):
        self.data = data
        self.from_user = StubUser(uid)
        self.answers = []
        self.edits = []
        self.last_markup = None

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))
        return True

    async def edit_message_text(self, text, **kw):
        self.edits.append(text)
        self.last_markup = kw.get("reply_markup")
        return True


class StubUpdate:
    def __init__(self, uid, text="", callback_data=None):
        self.effective_user = StubUser(uid)
        self.effective_chat = StubUser(uid)
        self.message = StubMessage(text)
        self.callback_query = None
        if callback_data is not None:
            self.callback_query = StubCallback(uid, callback_data)


class StubContext:
    def __init__(self):
        self.user_data = {}
        self.bot = StubBotAPI()


def run(coro):
    return asyncio.run(coro)


def _iso(monkeypatch, client, admin=(1,)):
    """3.8.0: real SecurityStore in a temp DB; admin ids get live sessions."""
    import os
    import tempfile
    import time

    import security_store
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_dpanel_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password(bot.ACCESS_PASSWORD)
    for uid in admin:
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set(admin))
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    monkeypatch.setattr(bot, "docker_client", client)
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()


def _ops(monkeypatch, containers=None, services=None):
    """Give the live registry an explicit allowlist for this test (default:
    empty = read-only everywhere, per 3.9.0 §4)."""
    import action_registry
    reg = action_registry.ActionRegistry(
        allowlist={"containers": containers or {}, "services": services or {}})
    monkeypatch.setattr(bot, "_ACTION_REGISTRY", reg)
    monkeypatch.setattr(bot, "_ops_allowlist_mtime", None)
    return reg


def _callbacks(keyboard):
    return {btn.callback_data for row in keyboard for btn in row}


def _token_from(q):
    """Extract the opsconf_ token from the confirm prompt's keyboard."""
    assert q.last_markup is not None, "confirm prompt had no keyboard"
    for row in q.last_markup.inline_keyboard:
        for btn in row:
            if btn.callback_data.startswith("opsconf_"):
                return btn.callback_data[len("opsconf_"):]
    raise AssertionError("no opsconf button in confirm prompt")


# ---- unit: rendering helpers ----

def test_get_containers_text_renders_list_and_buttons(monkeypatch):
    c1 = FakeContainer("aaa111222233", "alpha", "running")
    c2 = FakeContainer("bbb222333344", "beta", "exited")
    _iso(monkeypatch, FakeClient([c1, c2]))
    text, kb = bot.get_containers_text()
    assert "alpha" in text and "beta" in text
    assert "Запущено: 1" in text and "Остановлено: 1" in text
    cbs = _callbacks(kb)
    assert "cinfo_aaa111222233" in cbs and "cinfo_bbb222333344" in cbs
    assert "containers" in cbs  # refresh


def test_get_containers_text_empty(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    text, kb = bot.get_containers_text()
    assert "Контейнеров нет" in text
    assert kb == []


def test_get_containers_text_api_error(monkeypatch):
    class BrokenClient:
        class containers:  # noqa: N801
            @staticmethod
            def list(all=False):  # noqa: A002
                raise RuntimeError("proxy refused")
    _iso(monkeypatch, BrokenClient())
    text, kb = bot.get_containers_text()
    assert text.startswith("❌") and kb == []


def test_get_containers_text_docker_unavailable(monkeypatch):
    _iso(monkeypatch, None)
    text, kb = bot.get_containers_text()
    assert "недоступен" in text


def test_get_containers_text_untagged_image_falls_back_to_short_id(monkeypatch):
    c = FakeContainer("ccc333444455", "gamma", tags=[])
    # docker-py Image.short_id has no "sha256:" prefix (digest[:12]).
    c.image.short_id = "0123456789abcdef0123"
    _iso(monkeypatch, FakeClient([c]))
    text, _ = bot.get_containers_text()
    assert "0123456789ab" in text  # short_id[:12] of the digest


def test_get_container_detail_running_default_deny_no_control(monkeypatch):
    """3.9.0 §4: without an allowlist entry there are NO control buttons."""
    c = FakeContainer("ddd444555566", "delta", "running")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch)  # empty allowlist
    text, kb = bot.get_container_detail("ddd444555566")
    assert "delta" in text
    cbs = _callbacks(kb)
    assert {"logs_ddd444555566", "containers"} == cbs
    assert not any(cb.startswith("opsreq_") for cb in cbs)


def test_get_container_detail_running_allowlisted_shows_opsreq(monkeypatch):
    c = FakeContainer("ddd444555566", "delta", "running")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"delta": ["start", "stop", "restart"]})
    _, kb = bot.get_container_detail("ddd444555566")
    cbs = _callbacks(kb)
    assert {"opsreq_c|stop|delta", "opsreq_c|restart|delta",
            "logs_ddd444555566", "containers"} <= cbs


def test_get_container_detail_stopped_allowlisted_start_only(monkeypatch):
    c = FakeContainer("eee555666677", "eps", "exited")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"eps": ["start"]})
    _, kb = bot.get_container_detail("eee555666677")
    cbs = _callbacks(kb)
    assert "opsreq_c|start|eps" in cbs
    assert not any(cb.startswith("opsreq_c|stop") or cb.startswith("opsreq_c|restart")
                   for cb in cbs)


def test_get_container_detail_mybot_never_controlled(monkeypatch):
    """§4: mybot cannot be managed through its own interface, even if the
    allowlist file lists it (FORBIDDEN_TARGETS in the registry)."""
    c = FakeContainer("999000111222", "mybot", "running")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"mybot": ["start", "stop", "restart"]})
    _, kb = bot.get_container_detail("999000111222")
    cbs = _callbacks(kb)
    assert not any(cb.startswith("opsreq_") for cb in cbs)


def test_get_container_detail_missing_returns_error_with_back(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    text, kb = bot.get_container_detail("nosuchid")
    assert text.startswith("❌")
    assert _callbacks(kb) == {"containers"}


# ---- callback dispatcher ----

def test_callback_docker_denies_non_admin(monkeypatch):
    _iso(monkeypatch, FakeClient([]), admin={1})
    upd = StubUpdate(2, callback_data="containers")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.answers and q.answers[0] == ("Нет доступа.", True)
    assert q.edits == []


def test_callback_containers_renders_list(monkeypatch):
    c = FakeContainer("fff666777788", "zeta")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="containers")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.edits and "zeta" in q.edits[0]


def test_callback_refresh_containers_same_path(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    upd = StubUpdate(1, callback_data="refresh_containers")
    run(bot.callback(upd, StubContext()))
    assert upd.callback_query.edits and "Контейнеров нет" in upd.callback_query.edits[0]


def test_callback_cinfo_shows_detail(monkeypatch):
    c = FakeContainer("111222333444", "iota")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="cinfo_111222333444")
    run(bot.callback(upd, StubContext()))
    assert upd.callback_query.edits and "iota" in upd.callback_query.edits[0]


# ---- 3.9.0 ops flow: opsreq_ -> opsconf_ / opscancel_ ----

def test_callback_opsreq_default_deny(monkeypatch):
    c = FakeContainer("222333444555", "kappa")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch)  # nothing allowlisted
    upd = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert any(t == "Действие не разрешено." for t, _ in q.answers)
    assert q.edits == []
    assert c.actions == []


def test_callback_opsreq_malformed_rejected(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    _ops(monkeypatch)
    for bad in ("opsreq_c|stop", "opsreq_x|stop|kappa", "opsreq_c|exec|kappa",
                "opsreq_s|restart|mysw-dashboard"):
        upd = StubUpdate(1, callback_data=bad)
        run(bot.callback(upd, StubContext()))
        assert any(t == "Некорректный запрос." for t, _ in upd.callback_query.answers), bad


def test_callback_opsreq_then_confirm_executes_verifies_and_audits(monkeypatch):
    c = FakeContainer("222333444555", "kappa")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"kappa": ["start", "stop", "restart"]})
    audits = []
    monkeypatch.setattr(bot, "append_audit",
                        lambda uid, action, status="ok", details="":
                        audits.append((action, status, details)))
    upd = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.edits and "Подтвердите" in q.edits[0]
    assert c.actions == []  # nothing ran before explicit confirmation
    token = _token_from(q)

    upd2 = StubUpdate(1, callback_data=f"opsconf_{token}")
    run(bot.callback(upd2, StubContext()))
    q2 = upd2.callback_query
    assert c.actions == ["stop"]
    assert q2.edits and "результат проверен" in q2.edits[0]
    assert audits and audits[0][0] == "ops:container.stop"
    assert audits[0][1] == "ok"
    assert "kappa" in audits[0][2] and "verified=ok" in audits[0][2]

    # verified execution started the cooldown: an immediate re-request is
    # refused with a wait message, not executed
    upd3 = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd3, StubContext()))
    assert any("Подождите" in (t or "") for t, _ in upd3.callback_query.answers)
    assert q.edits  # prompt unchanged


def test_callback_opsconf_wrong_user_rejected(monkeypatch):
    c = FakeContainer("222333444555", "kappa")
    # user 2 must be authenticated (session) so the flow reaches the registry,
    # where the token issued to user 1 must be refused
    _iso(monkeypatch, FakeClient([c]), admin=(1, 2))
    _ops(monkeypatch, containers={"kappa": ["stop"]})
    upd = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd, StubContext()))
    token = _token_from(upd.callback_query)
    upd2 = StubUpdate(2, callback_data=f"opsconf_{token}")
    run(bot.callback(upd2, StubContext()))
    q2 = upd2.callback_query
    assert any("wrong_user" in (t or "") for t, _ in q2.answers)
    assert q2.edits == []
    assert c.actions == []


def test_callback_opscancel_frees_target(monkeypatch):
    c = FakeContainer("222333444555", "kappa")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"kappa": ["stop"]})
    upd = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd, StubContext()))
    upd2 = StubUpdate(1, callback_data="opscancel|c|kappa")
    run(bot.callback(upd2, StubContext()))
    assert upd2.callback_query.edits and "отменено" in upd2.callback_query.edits[0]
    assert c.actions == []
    # a fresh request after cancel must not hit "busy"
    upd3 = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd3, StubContext()))
    assert upd3.callback_query.edits and "Подтвердите" in upd3.callback_query.edits[0]


def test_callback_opsreq_service_restart_rejected(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    _ops(monkeypatch, services={"mysw-dashboard": ["start", "stop"]})
    upd = StubUpdate(1, callback_data="opsreq_s|restart|mysw-dashboard")
    run(bot.callback(upd, StubContext()))
    assert any(t == "Некорректный запрос." for t, _ in upd.callback_query.answers)


def test_callback_opsreq_service_bad_unit_name_rejected(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    _ops(monkeypatch, services={"mysw-dashboard": ["stop"]})
    for bad in ("opsreq_s|stop|foo;reboot", "opsreq_s|stop|a$(x)",
                "opsreq_s|stop|", "opsreq_c|stop|"):
        upd = StubUpdate(1, callback_data=bad)
        run(bot.callback(upd, StubContext()))
        answers = [t for t, _ in upd.callback_query.answers if t]
        assert answers and answers[0] == "Некорректная цель.", bad


def test_callback_opsconf_service_uses_fixed_command_and_verifies(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    _ops(monkeypatch, services={"mysw-dashboard": ["start", "stop"]})
    cmds = []

    def fake_host_run(cmd, timeout=10):
        cmds.append(cmd)
        if "is-active" in cmd:
            return "inactive"  # verification: unit is down after stop
        return ""

    monkeypatch.setattr(bot, "host_run", fake_host_run)
    audits = []
    monkeypatch.setattr(bot, "append_audit",
                        lambda uid, action, status="ok", details="":
                        audits.append((action, status)))
    upd = StubUpdate(1, callback_data="opsreq_s|stop|mysw-dashboard")
    run(bot.callback(upd, StubContext()))
    token = _token_from(upd.callback_query)
    upd2 = StubUpdate(1, callback_data=f"opsconf_{token}")
    run(bot.callback(upd2, StubContext()))
    q2 = upd2.callback_query
    assert "sudo -n systemctl stop mysw-dashboard" in cmds
    assert "systemctl is-active mysw-dashboard" in cmds
    assert q2.edits and "результат проверен" in q2.edits[0]
    assert audits == [("ops:service.stop", "ok")]


def test_callback_opsconf_unverified_reports_failure(monkeypatch):
    """§13: never claim success until the result is verified."""
    c = FakeContainer("222333444555", "kappa")
    _iso(monkeypatch, FakeClient([c]))
    _ops(monkeypatch, containers={"kappa": ["stop"]})

    async def bad_verify(name, action):
        return "state=running"

    monkeypatch.setattr(bot, "_ops_verify_container", bad_verify)
    audits = []
    monkeypatch.setattr(bot, "append_audit",
                        lambda uid, action, status="ok", details="":
                        audits.append(status))
    upd = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd, StubContext()))
    token = _token_from(upd.callback_query)
    upd2 = StubUpdate(1, callback_data=f"opsconf_{token}")
    run(bot.callback(upd2, StubContext()))
    q2 = upd2.callback_query
    assert q2.edits and "НЕ проверено" in q2.edits[0]
    assert audits == ["fail"]
    # failed verification must NOT start the cooldown -> immediate retry allowed
    upd3 = StubUpdate(1, callback_data="opsreq_c|stop|kappa")
    run(bot.callback(upd3, StubContext()))
    assert upd3.callback_query.edits and "Подтвердите" in upd3.callback_query.edits[0]


def test_callback_opsconf_unknown_token_rejected(monkeypatch):
    _iso(monkeypatch, FakeClient([]))
    _ops(monkeypatch)
    upd = StubUpdate(1, callback_data="opsconf_deadbeefnotatoken")
    run(bot.callback(upd, StubContext()))
    assert any("unknown_token" in (t or "") for t, _ in upd.callback_query.answers)


def test_callback_logs_renders_and_has_back_to_detail(monkeypatch):
    c = FakeContainer("444555666777", "mu", logs_data=b"boot ok\n")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="logs_444555666777")
    run(bot.callback(upd, StubContext()))
    assert upd.callback_query.edits and "boot ok" in upd.callback_query.edits[0]


def test_callback_logs_empty_placeholder(monkeypatch):
    c = FakeContainer("555666777888", "nu", logs_data=b"")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="logs_555666777888")
    run(bot.callback(upd, StubContext()))
    assert "логи пусты" in upd.callback_query.edits[0]


def test_callback_logs_long_output_truncated(monkeypatch):
    big = ("log line with some content\n" * 500).encode()
    c = FakeContainer("666777888999", "xi", logs_data=big)
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="logs_666777888999")
    run(bot.callback(upd, StubContext()))
    assert len(upd.callback_query.edits[0]) < 5000


def test_callback_logs_error_alerts(monkeypatch):
    class BrokenContainer(FakeContainer):
        def logs(self, tail=None):
            raise RuntimeError("403 proxy")
    c = BrokenContainer("777888999000", "omicron")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1, callback_data="logs_777888999000")
    run(bot.callback(upd, StubContext()))
    texts = [t for t, _ in upd.callback_query.answers if t]
    assert texts and texts[0].startswith("❌")


# ---- docker_handler (button "📦 Docker" in main menu) ----

def test_docker_handler_denies_non_admin(monkeypatch):
    _iso(monkeypatch, FakeClient([]), admin={1})
    upd = StubUpdate(2)
    run(bot.docker_handler(upd, StubContext()))
    assert upd.message.sent_text is not None
    assert "Контейнер" not in upd.message.sent_text


def test_docker_handler_renders_for_admin(monkeypatch):
    c = FakeContainer("888999000111", "pi")
    _iso(monkeypatch, FakeClient([c]))
    upd = StubUpdate(1)
    run(bot.docker_handler(upd, StubContext()))
    assert upd.message.sent_text is not None
    assert "pi" in upd.message.sent_text


def test_docker_button_registered_in_main_menu(monkeypatch):
    """The 📦 Docker button must exist and route to docker_handler."""
    _iso(monkeypatch, FakeClient([]), admin={1})
    import inspect
    src = inspect.getsource(bot)
    assert '"📦 Docker"' in src or "'📦 Docker'" in src
    assert "docker_handler" in src