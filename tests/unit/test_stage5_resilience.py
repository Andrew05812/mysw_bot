"""Этап 5 (подэтап B): устойчивость callback-ответов, логов и диспетчера.

Покрывает исправление «зависаний» бота после внедрения центра доступа (§5.B):
- _safe_answer: не блокирует обработчик, если q.answer() идёт дольше 10-секундного
  TTL запроса; глотает BadRequest «Query is too old»; ограничивает число
  одновременных задач; не падает на не-coroutine answer();
- _rate_limited_log: троттлинг логов по ключу (антифлуд, §7 ТЗ);
- global_error_handler: классификация ошибок PTB без traceback-шквала;
- outbox_dispatch_once: параллельная доставка получателей одного события
  (семафор); падение одного получателя не мешает остальным;
- acc_handler: статус считается первым, ОДИН round-trip к Telegram при быстом
  VPS; плейсхолдер только при медленном статусе; экран ошибки при сбое канала;
- write_heartbeat: поле last_rtt_ms (наблюдаемость деградации транспорта).
"""
import asyncio
import json
import os
import tempfile
import time

import bot
import security_store


def run(coro):
    return asyncio.run(coro)


# ---- doubles (Telegram-like, no network) ------------------------------------

class FastQuery:
    def __init__(self):
        self.answers = []

    async def answer(self, text=None, show_alert=False):
        self.answers.append((text, show_alert))
        return True


class SlowQuery:
    def __init__(self, delay):
        self.delay = delay
        self.started = 0

    async def answer(self, text=None, show_alert=False):
        self.started += 1
        await asyncio.sleep(self.delay)
        return True


class BoomQuery:
    async def answer(self, text=None, show_alert=False):
        raise RuntimeError("boom")


class SyncBadQuery:
    def answer(self, text=None, show_alert=False):
        raise ValueError("nope")


class SyncNoneQuery:
    def answer(self, text=None, show_alert=False):
        return None


class BadRequest(Exception):
    pass


class Conflict(Exception):
    pass


class _ErrCtx:
    def __init__(self, exc):
        self.error = exc


class _CountingBot:
    """Telegram-подобный бот, замеряющий одновременность send_message."""

    def __init__(self, fail_on=()):
        self.sent = []
        self.fail_on = set(fail_on)
        self.current = 0
        self.max_current = 0

    async def send_message(self, chat_id, text, **kw):
        self.current += 1
        self.max_current = max(self.max_current, self.current)
        try:
            await asyncio.sleep(0.02)
            if chat_id in self.fail_on:
                raise RuntimeError("boom chat_id=%s" % chat_id)
            self.sent.append(chat_id)
        finally:
            self.current -= 1


class _OutCtx:
    def __init__(self, bot_obj):
        self.bot = bot_obj
        self.user_data = {}


class _AccStubMsg:
    def __init__(self, text=""):
        self.text = text
        self.edits = []

    async def edit_text(self, text, **kw):
        self.edits.append(text)
        return self


class _AccMsg:
    def __init__(self):
        self.replies = []
        self.last = None

    async def reply_text(self, text, **kw):
        self.replies.append(text)
        self.last = _AccStubMsg(text)
        return self.last


class _AccUpdate:
    def __init__(self, uid):
        self.effective_user = type("U", (), {"id": uid})()
        self.message = _AccMsg()


class _FakeAccOps:
    def __init__(self, res=None, delay=0.0, exc=None):
        self.res = res if res is not None else {"ok": True}
        self.delay = delay
        self.exc = exc
        self.calls = 0

    def status(self):
        self.calls += 1
        if self.delay:
            time.sleep(self.delay)
        if self.exc:
            raise self.exc
        return self.res


# ---- helpers -----------------------------------------------------------------

def _iso(monkeypatch, auth=(), admin=()):
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_resil_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password(bot.ACCESS_PASSWORD)
    for uid in set(auth) | set(admin):
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set(admin))
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    bot._RATE_LIMITED_LOG_TS.clear()
    bot._ANSWER_TASKS.clear()
    return store


def _out_store(monkeypatch):
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_outpar_"), "security.db")
    store = security_store.SecurityStore(path)
    store.bootstrap_env_password(bot.ACCESS_PASSWORD)
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    bot._RATE_LIMITED_LOG_TS.clear()
    bot._ANSWER_TASKS.clear()
    return store


def _acc_iso(monkeypatch, ops):
    _iso(monkeypatch, auth={1}, admin={1})
    monkeypatch.setattr(bot, "_acc_ops", lambda: ops)
    monkeypatch.setattr(bot.access_center, "status_screen",
                        lambda res: ("STATUS-OK", []))
    monkeypatch.setattr(bot.access_center, "error_screen",
                        lambda err: ("STATUS-ERR:%s" % err, []))
    monkeypatch.setattr(bot.access_center, "not_configured_screen",
                        lambda: ("NOT-CONFIGURED", []))


# ---- _safe_answer -------------------------------------------------------------

def test_safe_answer_fast_records_and_cleans_up():
    async def _t():
        q = FastQuery()
        await bot._safe_answer(q, "ok", show_alert=True)
        await asyncio.sleep(0)  # done-callback'и
        assert q.answers == [("ok", True)]
        assert not bot._ANSWER_TASKS
    run(_t())


def test_safe_answer_gives_up_after_grace_and_task_completes():
    """Деградированный транспорт: обработчик перестаёт ждать через timeout,
    но фоновая задача завершается и удаляется из реестра (без утечки)."""
    async def _t():
        q = SlowQuery(0.2)
        t0 = time.monotonic()
        await bot._safe_answer(q, "x", timeout=0.05)
        assert time.monotonic() - t0 < 0.5
        assert len(bot._ANSWER_TASKS) == 1
        await asyncio.sleep(0.3)  # фоновая задача завершилась
        await asyncio.sleep(0)
        assert q.started == 1
        assert not bot._ANSWER_TASKS
    run(_t())


def test_safe_answer_swallows_errors_with_throttled_log(capsys):
    """BadRequest «Query is too old» из answer() не убивает обработчик и не
    топит лог (не чаще одного раза в 300 с на ключ)."""
    async def _t():
        q = BoomQuery()
        await bot._safe_answer(q, "x")  # не должно бросить
        await asyncio.sleep(0)

    run(_t())
    out = capsys.readouterr().out
    assert "answer failed: RuntimeError" in out
    run(_t())
    out2 = capsys.readouterr().out
    assert "answer failed" not in out2  # троттлинг
    bot._RATE_LIMITED_LOG_TS.clear()


def test_safe_answer_cap_on_pending_tasks():
    """Не более _ANSWER_MAX_PENDING одновременных задач: при заполненном
    реестре _safe_answer возвращается сразу и новую задачу не создаёт."""
    async def _t():
        class NeverQuery:
            async def answer(self, *a, **k):
                await asyncio.sleep(3600)

        q = NeverQuery()
        filler = [asyncio.ensure_future(q.answer())
                  for _ in range(bot._ANSWER_MAX_PENDING)]
        bot._ANSWER_TASKS.update(filler)  # реестр занят — капа нет
        try:
            t0 = time.monotonic()
            await bot._safe_answer(q, "x", timeout=5)
            assert time.monotonic() - t0 < 0.5
        finally:
            for f in filler:
                f.cancel()
                bot._ANSWER_TASKS.discard(f)
            await asyncio.gather(*filler, return_exceptions=True)
    run(_t())
    assert not bot._ANSWER_TASKS


def test_safe_answer_non_coroutine_answer_ignored():
    """answer(), который бросает при вызове или возвращает не coroutine,
    не создаёт задачу и не роняет обработчик."""
    run(bot._safe_answer(SyncBadQuery(), "x"))
    run(bot._safe_answer(SyncNoneQuery(), "x"))
    assert not bot._ANSWER_TASKS


# ---- _rate_limited_log ---------------------------------------------------------

def test_rate_limited_log_throttles_per_key(capsys):
    bot._RATE_LIMITED_LOG_TS.clear()
    bot._rate_limited_log("k1", "msg-1", interval=60.0)
    bot._rate_limited_log("k1", "msg-1-again", interval=60.0)
    bot._rate_limited_log("k2", "msg-2", interval=60.0)
    out = capsys.readouterr().out
    assert out.count("msg-1") == 1
    assert "msg-1-again" not in out
    assert "msg-2" in out
    bot._RATE_LIMITED_LOG_TS.clear()


def test_rate_limited_log_first_call_prints_on_fresh_boot(monkeypatch, capsys):
    """Регрессия к красному CI (после 60f1ee9): на свеже загруженной машине
    time.monotonic() мал (CLOCK_MONOTONIC = uptime). Со старым дефолтом
    get(key, 0.0) при monotonic() < interval ПЕРВЫЙ вызов лога ошибочно
    считался «уже троттленым» и в stdout ничего не попадало. Первый вызов
    для ключа обязан печататься всегда; последующие в интервале — троттлятся."""
    bot._RATE_LIMITED_LOG_TS.clear()
    fake_now = [12.0]  # машина загружена 12 секунд назад
    monkeypatch.setattr(bot.time, "monotonic", lambda: fake_now[0])
    try:
        bot._rate_limited_log("fresh_boot", "first-printed", interval=300.0)
        assert "first-printed" in capsys.readouterr().out
        # В пределах интервала антифлуд по-прежнему работает.
        fake_now[0] = 40.0
        bot._rate_limited_log("fresh_boot", "second-suppressed", interval=300.0)
        assert "second-suppressed" not in capsys.readouterr().out
        # После истечения интервала сообщение снова печатается.
        fake_now[0] = 400.0
        bot._rate_limited_log("fresh_boot", "after-interval", interval=300.0)
        assert "after-interval" in capsys.readouterr().out
    finally:
        bot._RATE_LIMITED_LOG_TS.clear()


# ---- global_error_handler ------------------------------------------------------

def test_global_error_handler_classifies_and_throttles(capsys):
    bot._RATE_LIMITED_LOG_TS.clear()
    # Просроченный callback-запрос: печатается один раз (троттлинг 300 с).
    run(bot.global_error_handler(None, _ErrCtx(BadRequest("Query is too old: id 1"))))
    run(bot.global_error_handler(None, _ErrCtx(BadRequest("Query is too old: id 1"))))
    out = capsys.readouterr().out
    assert out.count("просроченный callback-запрос") == 1
    # Прочий BadRequest — отдельный ключ, печатается.
    run(bot.global_error_handler(None, _ErrCtx(BadRequest("Bad Request: chat not found"))))
    out = capsys.readouterr().out
    assert "[errors] BadRequest: Bad Request: chat not found" in out
    # Conflict — виден, но не спа-мит.
    run(bot.global_error_handler(None, _ErrCtx(Conflict("terminated"))))
    run(bot.global_error_handler(None, _ErrCtx(Conflict("terminated"))))
    out = capsys.readouterr().out
    assert out.count("второй consumer") == 1
    # Прочие ошибки — по классу имени, без секртов в тексте.
    run(bot.global_error_handler(None, _ErrCtx(RuntimeError("boom"))))
    out = capsys.readouterr().out
    assert "необработанное исключение RuntimeError: boom" in out
    bot._RATE_LIMITED_LOG_TS.clear()


def test_global_error_handler_ignores_missing_error(capsys):
    """context.error отсутствует — обработчик молча выходит, без лога."""
    run(bot.global_error_handler(None, _ErrCtx(None)))
    assert capsys.readouterr().out == ""


# ---- outbox: параллельная доставка ---------------------------------------------

def test_outbox_delivers_recipients_in_parallel(monkeypatch):
    """Этап 5.B: доставки одного события идут параллельно (семафор), падение
    одного получателя не мешает остальным, все результаты записаны."""
    store = _out_store(monkeypatch)
    for uid in (1, 2, 3):
        store.create_session(uid, time.time())
    store.outbox_enqueue("manual_test", {"text": "t", "callback_data": "status"},
                         "key-par-1", [1, 2, 3])
    b = _CountingBot(fail_on=(2,))
    sent, failed = run(bot.outbox_dispatch_once(_OutCtx(b)))
    assert (sent, failed) == (2, 1)
    assert b.max_current >= 2  # параллельно, а не последовательно
    assert sorted(b.sent) == [1, 3]
    states = {d["user_id"]: d["state"] for d in store.outbox_deliveries(1)}
    assert states[1] == "SENT" and states[3] == "SENT"
    assert states[2] != "SENT"  # сбой записан (под повтор/разбор)


# ---- acc_handler: один round-trip ------------------------------------------------

def test_acc_handler_fast_status_single_round_trip(monkeypatch):
    """Обычный VPS (< ACC_PLACEHOLDER_AFTER): без плейсхолдера, один ответ
    с готовым статусом — один round-trip к Telegram."""
    ops = _FakeAccOps(res={"ok": True})
    _acc_iso(monkeypatch, ops)
    upd = _AccUpdate(1)
    run(bot.acc_handler(upd, None))
    assert ops.calls == 1
    assert len(upd.message.replies) == 1
    assert "STATUS-OK" in upd.message.replies[0]


def test_acc_handler_slow_status_sends_placeholder_then_edits(monkeypatch):
    """Медленный/недоступный VPS: сначала плейсхолдер, затем правка результатом
    (без второго отдельного сообщения)."""
    ops = _FakeAccOps(res={"ok": True}, delay=0.4)
    _acc_iso(monkeypatch, ops)
    monkeypatch.setattr(bot, "ACC_PLACEHOLDER_AFTER", 0.05)
    upd = _AccUpdate(1)
    run(bot.acc_handler(upd, None))
    assert ops.calls == 1
    assert len(upd.message.replies) == 1
    assert "Проверяю центр доступа" in upd.message.replies[0]
    assert upd.message.last is not None
    assert any("STATUS-OK" in e for e in upd.message.last.edits)


def test_acc_handler_ops_exception_shows_error_screen(monkeypatch):
    """Сбой SSH-канала VPS не роняет обработчик: экран ошибки transport:*."""
    ops = _FakeAccOps(exc=RuntimeError("channel down"))
    _acc_iso(monkeypatch, ops)
    upd = _AccUpdate(1)
    run(bot.acc_handler(upd, None))
    assert "STATUS-ERR:transport:exception" in upd.message.replies[-1]


def test_acc_handler_not_configured(monkeypatch):
    """SWBOT_OPS_HOST не задан: экран «не настроено», без обращений к ops."""
    _acc_iso(monkeypatch, None)
    upd = _AccUpdate(1)
    run(bot.acc_handler(upd, None))
    assert upd.message.replies == ["NOT-CONFIGURED"]


def test_acc_handler_denies_non_admin(monkeypatch):
    _acc_iso(monkeypatch, _FakeAccOps())
    upd = _AccUpdate(99)  # без сессии
    run(bot.acc_handler(upd, None))
    assert upd.message.replies == ["⛔ Доступ запрещен."]


# ---- наблюдаемость: heartbeat с RTT -------------------------------------------------

def test_heartbeat_includes_last_rtt_ms(tmp_path, monkeypatch):
    hb = str(tmp_path / "polling_heartbeat.json")
    monkeypatch.setattr(bot, "HEARTBEAT_FILE", hb)
    bot._poll_state["last_rtt_ms"] = 19400
    bot.write_heartbeat(True, "test")
    with open(hb, encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["last_rtt_ms"] == 19400
    assert data["polling"] is True
    bot._poll_state.pop("last_rtt_ms", None)