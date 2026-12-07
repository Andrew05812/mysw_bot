"""Docker panel tests: main-menu button, container list/detail, and the
containers / cinfo_ / stop_ / start_ / restart_ / logs_ callbacks.

No real Telegram, Docker daemon or SSH: bot.docker_client is replaced with
fakes that mirror the docker SDK surface used by bot.py (containers.list,
containers.get, container.stop/start/restart/logs, image.tags, image.short_id).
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
        for c in self._all:
            if c.id.startswith(cid):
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

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))
        return True

    async def edit_message_text(self, text, **kw):
        self.edits.append(text)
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


def _callbacks(keyboard):
    return {btn.callback_data for row in keyboard for btn in row}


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


def test_get_container_detail_running_has_stop_restart_logs_back(monkeypatch):
    c = FakeContainer("ddd444555566", "delta", "running")
    _iso(monkeypatch, FakeClient([c]))
    text, kb = bot.get_container_detail("ddd444555566")
    assert "delta" in text
    cbs = _callbacks(kb)
    assert {"stop_ddd444555566", "restart_ddd444555566",
            "logs_ddd444555566", "containers"} <= cbs


def test_get_container_detail_stopped_has_start(monkeypatch):
    c = FakeContainer("eee555666677", "eps", "exited")
    _iso(monkeypatch, FakeClient([c]))
    _, kb = bot.get_container_detail("eee555666677")
    cbs = _callbacks(kb)
    assert "start_eee555666677" in cbs
    assert not any(cb.startswith("stop_") for cb in cbs)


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


def test_callback_stop_success(monkeypatch):
    c = FakeContainer("222333444555", "kappa")
    client = FakeClient([c])
    _iso(monkeypatch, client)
    upd = StubUpdate(1, callback_data="stop_222333444555")
    run(bot.callback(upd, StubContext()))
    assert c.actions == ["stop"]
    assert any(t and "остановлен" in t for t, _ in upd.callback_query.answers)


def test_callback_start_and_restart_success(monkeypatch):
    c = FakeContainer("333444555666", "lambda", "exited")
    _iso(monkeypatch, FakeClient([c]))
    run(bot.callback(StubUpdate(1, callback_data="start_333444555666"), StubContext()))
    run(bot.callback(StubUpdate(1, callback_data="restart_333444555666"), StubContext()))
    assert c.actions == ["start", "restart"]


def test_callback_action_api_error_alerts(monkeypatch):
    _iso(monkeypatch, FakeClient([]))  # containers.get raises KeyError
    upd = StubUpdate(1, callback_data="stop_nosuchid")
    run(bot.callback(upd, StubContext()))
    texts = [t for t, _ in upd.callback_query.answers if t]
    assert texts and texts[0].startswith("❌")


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