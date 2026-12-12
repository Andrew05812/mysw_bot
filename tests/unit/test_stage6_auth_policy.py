"""Этап B (ФТЗ §3.2/§3.3/§3.4) — авторизационно-чувствительные уведомления
и политика «Всегда оставаться в системе».

Покрытия:
- §3.2: после выхода из системы (отзыв сессий) аккаунт перестаёт получать
  новые тревоги; выход между постановкой в очередь и доставкой даёт
  permanent dead-letter с категорией CAT_AUTH (без шторма повторов);
  ручной re-queue из DLQ не воскрешает доставку неавторизованному;
  повторный вход восстанавливает уведомления согласно настройкам;
  несколько устройств одного аккаунта (§3.2 сценарий 12) — сессии
  сосуществуют независимо, отзыв одной не гасит остальные, выход гасит все.
- §3.3: личный переключатель политики в Центре безопасности (состояние
  видно на экране и в подписи кнопки); сессия с включённой политикой
  переживает перезапуск хранилища и живёт дольше стандартного максимума.
- Этап C: вход Mini App — HTTPS (Tailscale Funnel), не workers.dev.
"""
import asyncio
import os
import tempfile
import time

import bot
import security_store
import security_ui


# ---- doubles (Telegram-like, no network) ------------------------------------

class StubUser:
    def __init__(self, uid):
        self.id = uid


class StubMessage:
    def __init__(self, text=""):
        self.text = text
        self.deleted = False
        self.sent_text = None

    async def delete(self):
        self.deleted = True
        return True

    async def reply_text(self, text, **kw):
        self.sent_text = text
        return self


class StubCallback:
    def __init__(self, uid, data):
        self.data = data
        self.from_user = StubUser(uid)
        self.message = StubMessage()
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
        self.bot = None


class _Bot:
    """Telegram-подобный бот: записывает chat_id успешных отправок."""

    def __init__(self, fail_on=()):
        self.sent = []
        self.fail_on = set(fail_on)

    async def send_message(self, chat_id, text, **kw):
        if chat_id in self.fail_on:
            raise RuntimeError("boom chat_id=%s" % chat_id)
        self.sent.append(chat_id)
        return True


class _Ctx:
    def __init__(self, bot_obj):
        self.bot = bot_obj
        self.user_data = {}


def run(coro):
    return asyncio.run(coro)


def _store():
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_stage6_"), "security.db")
    return security_store.SecurityStore(path, jitter=lambda n: 0.0)


def _iso(monkeypatch, store, sessions=()):
    for uid in sessions:
        store.create_session(uid, time.time())
    monkeypatch.setattr(bot, "_security_store", store)
    monkeypatch.setattr(bot, "ADMIN_IDS", set())
    monkeypatch.setattr(bot, "append_audit", lambda *a, **k: None)
    bot._RATE_HITS.clear()
    bot._SEEN_UPDATES.clear()
    bot._AUTH_CHALLENGES.clear()
    bot._RATE_LIMITED_LOG_TS.clear()
    bot._ANSWER_TASKS.clear()
    return store


# ---- §3.2: выход из системы прекращает уведомления ---------------------------

def test_logout_stops_new_alerts(monkeypatch):
    store = _iso(monkeypatch, _store(), sessions=(1, 2))
    b1 = _Bot()
    sent, failed = run(bot.send_alerts(_Ctx(b1), ["first"]))
    assert (sent, failed) == (2, 0)
    assert sorted(b1.sent) == [1, 2]

    store.revoke_all_sessions(2)  # выход из системы на втором аккаунте
    b2 = _Bot()
    sent, failed = run(bot.send_alerts(_Ctx(b2), ["second"]))
    assert (sent, failed) == (1, 0)
    assert b2.sent == [1]  # вышедший аккаунт ничего не получает


def test_logout_between_enqueue_and_delivery_dead_letters(monkeypatch):
    """Выход между постановкой в очередь и доставкой: событие сохраняется,
    доставка неавторизованному — permanent dead-letter (CAT_AUTH), история
    доставок не затирается (§3.2/§3.4)."""
    store = _iso(monkeypatch, _store(), sessions=(1, 2))
    eid = store.outbox_enqueue(
        "alerts-race", {"text": "race", "callback_data": "status"},
        "key-logout-race", [1, 2])
    assert eid == 1
    store.revoke_all_sessions(2)

    b = _Bot()
    sent, failed = run(bot.outbox_dispatch_once(_Ctx(b)))
    assert (sent, failed) == (1, 1)
    assert b.sent == [1]

    dels = {d["user_id"]: d for d in store.outbox_deliveries(eid)}
    assert len(dels) == 2
    assert dels[1]["state"] == "SENT"
    assert dels[2]["state"] == "DEAD_LETTER"
    assert dels[2]["last_error"] == "recipient not authorized"
    assert dels[2]["error_category"] == security_store.CAT_AUTH
    # событие не удалено: статус пересчитан в RETRY (один SENT + один DEAD)
    ev = next(e for e in store.outbox_list() if e["id"] == eid)
    assert ev["state"] == "RETRY"


def test_dlq_retry_does_not_deliver_to_logged_out(monkeypatch):
    """Ручной re-queue из DLQ не воскрешает доставку вышедшему аккаунту:
    повторный проход снова dead-letter'ит получателя без сессии (§3.2/§3.4)."""
    store = _iso(monkeypatch, _store(), sessions=(1, 2))
    eid = store.outbox_enqueue(
        "alerts-dlq", {"text": "dlq", "callback_data": "status"},
        "key-logout-race-2", [1, 2])
    store.revoke_all_sessions(2)
    b1 = _Bot()
    run(bot.outbox_dispatch_once(_Ctx(b1)))
    assert b1.sent == [1]

    assert store.outbox_retry_dead(eid) == 1

    b2 = _Bot()
    sent, failed = run(bot.outbox_dispatch_once(_Ctx(b2)))
    assert b2.sent == []
    assert (sent, failed) == (0, 1)
    states = {d["user_id"]: d["state"] for d in store.outbox_deliveries(eid)}
    assert states == {1: "SENT", 2: "DEAD_LETTER"}


def test_relogin_restores_notifications(monkeypatch):
    store = _iso(monkeypatch, _store(), sessions=(1, 2))
    store.revoke_all_sessions(2)
    assert store.notify_recipients() == [1]

    store.create_session(2, time.time())  # повторный вход
    assert sorted(store.notify_recipients()) == [1, 2]

    b = _Bot()
    sent, failed = run(bot.send_alerts(_Ctx(b), ["after-relogin"]))
    assert (sent, failed) == (2, 0)
    assert sorted(b.sent) == [1, 2]


def test_multi_device_sessions_coexist():
    """Несколько устройств одного аккаунта (§3.2, сценарий 12): сессии
    сосуществуют независимо; отзыв одной не лишает доступа к остальным;
    выход из системы гасит все; повторный вход восстанавливает авторизацию
    и право на уведомления согласно настройкам."""
    store = _store()
    now = time.time()
    sid_a = store.create_session(1, now)
    sid_b = store.create_session(1, now + 3600)  # второе устройство через час

    act = store.list_sessions(1, active_only=True, now=now + 7200)
    assert {s["id"] for s in act} == {sid_a, sid_b}

    # Активна последняя сессия; отзыв её не лишает доступа к первой.
    got = store.get_active_session(1, now + 7200)
    assert got and got["id"] == sid_b
    assert store.revoke_session(sid_b, actor_id=1) is True
    got = store.get_active_session(1, now + 7200)
    assert got and got["id"] == sid_a
    assert store.user_is_authenticated(1, now + 7200) is True

    # Выход из системы гасит все сессии аккаунта; уведомления прекращаются.
    store.revoke_all_sessions(1, actor_id=1)
    assert store.get_active_session(1, now + 7200) is None
    assert store.user_is_authenticated(1, now + 7200) is False
    assert store.notify_recipients(now + 7200) == []

    # Повторный вход восстанавливает авторизацию и получателя уведомлений.
    store.create_session(1, now + 7300)
    assert store.user_is_authenticated(1, now + 7300) is True
    assert store.notify_recipients(now + 7300) == [1]


# ---- §3.3: «Всегда оставаться в системе» -------------------------------------

def test_mypersist_callback_toggles_state(monkeypatch):
    store = _iso(monkeypatch, _store(), sessions=(1,))
    assert store.get_auth_policy(1) is False

    upd = StubUpdate(1, callback_data="sec:mypersist")
    run(bot.callback(upd, StubContext()))
    q = upd.callback_query
    assert store.get_auth_policy(1) is True
    assert any(t and "Всегда оставаться в системе" in t
               for t, _ in q.answers)
    # ФА-4 (§3.2): честная формулировка — скользящий срок назван в alert.
    assert any(t and "30 дней" in t for t, _ in q.answers)
    assert q.edits  # экран перерисован с обновлённым состоянием

    upd2 = StubUpdate(1, callback_data="sec:mypersist")
    run(bot.callback(upd2, StubContext()))
    assert store.get_auth_policy(1) is False


def test_root_screen_shows_policy_state():
    # Старый вызов без uid — экран байт-в-байт как раньше (без переключателя).
    store = _store()
    text, rows = security_ui.root(store)
    cbs = [cb for row in rows for (_, cb) in row]
    assert "sec:mypersist" not in cbs
    assert "mypersist" not in text
    assert "Всегда оставаться в системе" not in text

    text, rows = security_ui.root(store, 1)
    cbs = [cb for row in rows for (_, cb) in row]
    assert "sec:mypersist" in cbs
    assert "🔒 ВЫКЛ" in text
    assert all(len(cb.encode("utf-8")) <= 64 for cb in cbs)

    store.set_auth_policy(1, True, actor_id=1)
    text, rows = security_ui.root(store, 1)
    assert "🔓 ВКЛ" in text
    assert "30 дней" in text  # ФА-4: скользящий срок назван в формулировке
    labels = [label for row in rows for (label, cb) in row
              if cb == "sec:mypersist"]
    assert labels and "ВКЛ 🔓" in labels[0]


def test_persistent_session_survives_store_reinit():
    """Политика переживает перезапуск хранилища: сессия с включённой
    политикой живёт дольше стандартного максимума (7 дней) и её владелец
    остаётся получателем уведомлений (§3.3)."""
    path = os.path.join(tempfile.mkdtemp(prefix="mybot_stage6_persist_"),
                        "security.db")
    s1 = security_store.SecurityStore(path, jitter=lambda n: 0.0)
    s1.set_auth_policy(1, True, actor_id=1)
    now = time.time()
    s1.create_session(1, now)
    s1.close()

    s2 = security_store.SecurityStore(path, jitter=lambda n: 0.0)
    try:
        later = now + 8 * 86400  # сверх стандартного session_max_age (7 дней)
        assert s2.user_is_authenticated(1, later) is True
        assert s2.notify_recipients(later) == [1]
    finally:
        s2.close()


# ---- Этап C: вход Mini App по HTTPS -------------------------------------------

def test_miniapp_entry_is_https_funnel():
    """Точка входа Mini App — Tailscale Funnel (HTTPS, валидный сертификат),
    а не workers.dev (Worker B глобально недоступен: HTTP 525)."""
    url = bot.TGV_PUBLIC_URL
    assert url.startswith("https://")
    assert "workers.dev" not in url
    assert url.rstrip("/").endswith("ts.net")


def test_miniapp_fallback_url_validation():
    """Plan A (12.12.2026): fallback-URL валидируется как HTTPS;
    пустое/невалидное значение -> пустая строка (кнопка скрыта)."""
    assert bot._is_https_url("https://84.54.56.81:8443/") is True
    assert bot._is_https_url("http://84.54.56.81:8443/") is False
    assert bot._is_https_url("https://") is False
    assert bot._is_https_url("not a url") is False