"""Handler tests with Telegram-like stubs (no real Telegram, no SSH/Docker)."""
import asyncio
import os
import tempfile
import time

import bot
import security_store


class StubUser:
    def __init__(self, uid):
        self.id = uid


class StubMessage:
    def __init__(self, text=""):
        self.text = text
        self.deleted = False
        self.sent_text = None
        self.edits = []

    async def delete(self):
        self.deleted = True
        return True

    async def reply_text(self, text, **kw):
        self.sent_text = text
        return StubMessage(text)

    async def edit_text(self, text, **kw):
        self.edits.append(text)
        self.text = text
        return self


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


def _iso(monkeypatch, auth=(), admin=(), sessions=None):
    """3.8.0: install a real SecurityStore in a temp DB. Admin access = live
    session; AUTHENTICATED_USERS/_AUTH_* in-memory globals are gone."""
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_handlers_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password(bot.ACCESS_PASSWORD)
    for uid in set(auth) | set(sessions or {}):
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set(admin))
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    return store


def test_start_requires_password_for_any_account(monkeypatch):
    """3.8.0 §3: /start grants nothing; every account is asked for the password."""
    _iso(monkeypatch, admin={1})
    upd = StubUpdate(2)
    ctx = StubContext()
    run(bot.start(upd, ctx))
    assert upd.message.sent_text is not None
    assert ctx.user_data.get("awaiting_password") is True
    assert bot.user_is_admin(2) is False


def test_start_asks_password_for_admin_without_session(monkeypatch):
    _iso(monkeypatch, admin={1})
    ctx = StubContext()
    run(bot.start(StubUpdate(1), ctx))
    assert ctx.user_data.get("awaiting_password") is True


def test_tgvideo_handler_denies_non_admin(monkeypatch):
    _iso(monkeypatch)
    ctx = StubContext()
    upd = StubUpdate(2)
    run(bot.tgvideo_handler(upd, ctx))
    assert ctx.bot.sent == []
    assert upd.message.sent_text is not None


def test_tgvideo_handler_allows_admin(monkeypatch):
    _iso(monkeypatch, auth={120}, admin={120})
    ctx = StubContext()
    run(bot.tgvideo_handler(StubUpdate(120), ctx))
    assert len(ctx.bot.sent) == 1


def test_terminal_handler_denies_non_admin(monkeypatch):
    _iso(monkeypatch)
    ctx = StubContext()
    run(bot.terminal_handler(StubUpdate(2), ctx))
    assert ctx.user_data.get("shell_mode") is not True


def test_run_shell_denies_non_admin(monkeypatch):
    _iso(monkeypatch)
    called = []
    monkeypatch.setattr(bot, "run_shell_command", lambda *a, **k: (called.append(1) or ("OK", "x")))
    run(bot.run_shell(StubUpdate(2), StubContext(), "uptime"))
    assert called == []


def test_run_shell_executes_for_admin(monkeypatch):
    _iso(monkeypatch, auth={1}, admin={1})
    called = []
    monkeypatch.setattr(bot, "run_shell_command", lambda c, timeout=30: (called.append(c) or ("OK", "out")))
    ctx = StubContext()
    run(bot.run_shell(StubUpdate(1), ctx, "uptime"))
    assert called == ["uptime"]
    assert ctx.user_data.get("risk_pending") is None


def test_run_shell_routes_dangerous_to_confirmation(monkeypatch):
    _iso(monkeypatch, auth={1}, admin={1})
    called = []
    monkeypatch.setattr(bot, "run_shell_command", lambda *a, **k: (called.append(1) or ("OK", "x")))
    ctx = StubContext()
    run(bot.run_shell(StubUpdate(1), ctx, "rm -rf /"))
    assert called == []
    assert ctx.user_data["risk_pending"]["action"] == "shell_dangerous"


def test_callback_denies_non_admin(monkeypatch):
    _iso(monkeypatch)
    upd = StubUpdate(2, callback_data="app_tgvideo")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert q.answers and q.answers[0][1] is True
    assert q.edits == []


def test_tgv_source_pause_callbacks_deny_non_admin(monkeypatch):
    """B-8: the new per-source pause/resume callbacks respect the admin guard."""
    _iso(monkeypatch)
    for data in ("tgv_srp_-1001234567890", "tgv_srr_-1001234567890"):
        upd = StubUpdate(2, callback_data=data)
        run(bot.callback(upd, StubContext()))
        q = upd.callback_query
        assert q.answers and q.answers[0][1] is True
        assert q.edits == []


def test_tgv_pause_duration_flow(monkeypatch):
    """P2 3.5.5: pause-with-duration flow (source -> menu -> choose -> confirm -> resume)."""
    import time as _t
    _iso(monkeypatch, auth={1}, admin={1})
    monkeypatch.setattr(bot, "tgv_source_name", lambda sid: "Test Channel")
    calls = []
    monkeypatch.setattr(
        bot, "tgv_source_set_paused",
        lambda sid, paused, until=None: (calls.append((sid, paused, until)) or True))
    monkeypatch.setattr(
        bot, "tgv_sources_data",
        lambda: ("LIST-TEXT", [{"id": 123, "title": "Test Channel", "done": 0,
                                "inq": 0, "paused": True, "resume_at": None}]))

    # Step 1: tap "pause" for a source -> duration menu (no pause applied yet)
    upd = StubUpdate(1, callback_data="tgv_srp_123")
    run(bot.callback(upd, StubContext()))
    edits = upd.callback_query.edits
    assert any("Выберите продолжительность" in e for e in edits)
    assert any("Test Channel" in e for e in edits)
    assert calls == []

    # Step 2: choose 24h -> pause applied with until ~ now+24h, confirm + refreshed list
    before = _t.time()
    upd2 = StubUpdate(1, callback_data="tgv_spd_123_24h")
    run(bot.callback(upd2, StubContext()))
    assert len(calls) == 1
    sid, paused, until = calls[0]
    assert sid == 123 and paused is True
    assert until is not None
    assert 23 * 3600 < (until - before) < 25 * 3600
    edits2 = upd2.callback_query.edits
    assert any("Пауза установлена до" in e for e in edits2)
    assert any("LIST-TEXT" in e for e in edits2)  # list refreshed after the action

    # Step 3: resume (idempotent path) -> tgv_source_set_paused(sid, False)
    upd3 = StubUpdate(1, callback_data="tgv_srr_123")
    run(bot.callback(upd3, StubContext()))
    assert calls[-1][:2] == (123, False)


def test_tgv_pause_invalid_callback_rejected(monkeypatch):
    """P2 3.5.5: a malformed tgv_spd_ payload must not raise / must not pause."""
    _iso(monkeypatch, auth={1}, admin={1})
    calls = []
    monkeypatch.setattr(
        bot, "tgv_source_set_paused",
        lambda sid, paused, until=None: (calls.append(1) or True))
    monkeypatch.setattr(bot, "tgv_source_name", lambda sid: "x")
    upd = StubUpdate(1, callback_data="tgv_spd_abc_99x")  # bad id + bad code
    run(bot.callback(upd, StubContext()))
    assert calls == []  # no pause attempted
    assert upd.callback_query.answers and upd.callback_query.answers[-1][1] is True


def test_handle_text_correct_password_creates_session(monkeypatch):
    store = _iso(monkeypatch)
    ctx = StubContext()
    ctx.user_data["awaiting_password"] = True
    bot._AUTH_CHALLENGES[55] = time.monotonic() + 120
    run(bot.handle_text(StubUpdate(55, text=bot.ACCESS_PASSWORD), ctx))
    assert store.user_is_authenticated(55, time.time()) is True
    assert ctx.user_data["awaiting_password"] is False


def test_handle_text_wrong_password_blocks_after_limit(monkeypatch):
    store = _iso(monkeypatch)
    ctx = StubContext()
    ctx.user_data["awaiting_password"] = True
    limit = store.get_settings()["max_attempts"]
    for _ in range(limit):
        bot._AUTH_CHALLENGES[66] = time.monotonic() + 120
        run(bot.handle_text(StubUpdate(66, text="definitely-wrong"), ctx))
    blocked, _retry = store.check_block(66, time.time())
    assert blocked is True
    assert store.user_is_authenticated(66, time.time()) is False


def test_handle_text_blocked_short_circuits(monkeypatch):
    store = _iso(monkeypatch)
    for _ in range(store.get_settings()["max_attempts"]):
        store.register_failure(77, time.time())
    ctx = StubContext()
    ctx.user_data["awaiting_password"] = True
    bot._AUTH_CHALLENGES[77] = time.monotonic() + 120
    run(bot.handle_text(StubUpdate(77, text=bot.ACCESS_PASSWORD), ctx))
    assert store.user_is_authenticated(77, time.time()) is False


def test_logout_handler_clears_state(monkeypatch):
    store = _iso(monkeypatch, auth={88})
    ctx = StubContext()
    ctx.user_data = {"k": 1}
    bot._AUTH_CHALLENGES[88] = time.monotonic() + 120
    run(bot.logout_handler(StubUpdate(88), ctx))
    assert store.user_is_authenticated(88, time.time()) is False
    assert ctx.user_data == {}


def test_fs_blocked_paths():
    for p in ["/proc", "/proc/1", "/sys", "/dev", "/run", "/run/lock"]:
        assert bot.fs_is_blocked_path(p) is True, p
    for p in ["/home", "/tmp", "/process", "/runtime", "/"]:
        assert bot.fs_is_blocked_path(p) is False, p


# --- P3 3.5.5: полный список источников (пагинация/сортировка/фильтр) ---

def test_tgv_sfl_full_list(monkeypatch):
    _iso(monkeypatch, auth={1}, admin={1})
    data = [
        {"id": 1, "title": "Alpha", "done": 10, "inq": 1, "paused": False, "resume_at": None},
        {"id": 2, "title": "Beta", "done": 5, "inq": 0, "paused": True, "resume_at": None},
    ]
    monkeypatch.setattr(bot, "tgv_sources_all", lambda: data)
    upd = StubUpdate(1, callback_data="tgv_sfl")
    run(bot.callback(upd, StubContext()))
    edits = upd.callback_query.edits
    assert any("Все источники" in e for e in edits)
    assert any("Alpha" in e and "Beta" in e for e in edits)


def test_tgv_sf_pagination_page2(monkeypatch):
    _iso(monkeypatch, auth={1}, admin={1})
    big = [{"id": i, "title": f"S{i:02d}", "done": i, "inq": 0, "paused": False, "resume_at": None}
           for i in range(1, 26)]  # 25 источников -> 3 страницы
    monkeypatch.setattr(bot, "tgv_sources_all", lambda: big)
    upd = StubUpdate(1, callback_data="tgv_sf_a_all_2")
    run(bot.callback(upd, StubContext()))
    e2 = [e for e in upd.callback_query.edits if "стр. 2/3" in e]
    assert e2
    assert "S15" in e2[0] and "S06" in e2[0] and "S25" not in e2[0]  # стр. 2 = S15..S06


def test_tgv_sf_invalid_params_fallback_to_default(monkeypatch):
    _iso(monkeypatch, auth={1}, admin={1})
    data = [{"id": 1, "title": "Alpha", "done": 1, "inq": 0, "paused": False, "resume_at": None}]
    monkeypatch.setattr(bot, "tgv_sources_all", lambda: data)
    upd = StubUpdate(1, callback_data="tgv_sf_zzz_zzz_abc")  # некорректные параметры
    run(bot.callback(upd, StubContext()))
    edits = upd.callback_query.edits
    assert any("Все источники" in e and "стр. 1/1" in e for e in edits)  # fallback a/all/1
