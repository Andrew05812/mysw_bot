"""Plan A (12.12.2026) — вторая точка входа mymp4 «🌐 Открыть (RU)».

Поведение (требование владельца):
- без TGV_RU_PUBLIC_URL (пусто/не задано) — только старая Funnel-кнопка;
- с корректным HTTPS URL — две кнопки, каждая со своим WebAppInfo;
- невалидное значение (http://, мусор, «https://» без хоста, пробелы) —
  дополнительная кнопка отсутствует (не падение в runtime);
- существующий TGV_PUBLIC_URL не изменился и не зависит от env;
- повторный вызов клавиатуры не создаёт дубликаты;
- остальные элементы меню не изменились.
"""
import bot


def _web_app_rows(kb):
    rows = []
    for row in kb:
        for btn in row:
            if btn.web_app is not None:
                rows.append((btn.text, btn.web_app.url))
    return rows


def _set(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("TGV_RU_PUBLIC_URL", raising=False)
    else:
        monkeypatch.setenv("TGV_RU_PUBLIC_URL", value)


def test_main_funnel_button_unchanged_without_ru(monkeypatch):
    _set(monkeypatch, None)
    kb = bot.tgv_menu_kb()
    rows = _web_app_rows(kb)
    assert rows == [("🚀 Открыть Mini App", bot.TGV_PUBLIC_URL)]
    assert bot.TGV_PUBLIC_URL == "https://mysw.taildbba3c.ts.net/"
    assert "workers.dev" not in bot.TGV_PUBLIC_URL


def test_empty_env_hides_ru_button(monkeypatch):
    _set(monkeypatch, "")
    assert _web_app_rows(bot.tgv_menu_kb()) == [
        ("🚀 Открыть Mini App", bot.TGV_PUBLIC_URL)]


def test_two_buttons_with_valid_url(monkeypatch):
    _set(monkeypatch, "https://84.54.56.81:8443/")
    kb = bot.tgv_menu_kb()
    rows = _web_app_rows(kb)
    assert rows == [
        ("🚀 Открыть Mini App", "https://mysw.taildbba3c.ts.net/"),
        ("🌐 Открыть (RU)", "https://84.54.56.81:8443/"),
    ]
    # RU-кнопка — отдельный ряд (не перегружает мобильный экран)
    ru_rows = [r for r in kb if any(b.web_app and b.text == "🌐 Открыть (RU)"
                                    for b in r)]
    assert len(ru_rows) == 1 and len(ru_rows[0]) == 1


def test_invalid_urls_hide_ru_button(monkeypatch):
    for bad in ("http://84.54.56.81:8443/", "not a url", "https://",
                "https://84.54.56.81:8443/ extra", "ftp://x.y/z", "  "):
        _set(monkeypatch, bad)
        assert _web_app_rows(bot.tgv_menu_kb()) == [
            ("🚀 Открыть Mini App", bot.TGV_PUBLIC_URL)], repr(bad)
    # пробелы по краям нормализуются — URL остаётся валидным
    _set(monkeypatch, " https://84.54.56.81:8443/ \n")
    assert _web_app_rows(bot.tgv_menu_kb())[1] == (
        "🌐 Открыть (RU)", "https://84.54.56.81:8443/")


def test_main_url_not_env_dependent(monkeypatch):
    _set(monkeypatch, "https://84.54.56.81:8443/")
    kb = bot.tgv_menu_kb()
    rows = _web_app_rows(kb)
    assert rows[0] == ("🚀 Открыть Mini App", "https://mysw.taildbba3c.ts.net/")


def test_no_duplicates_on_repeated_calls(monkeypatch):
    _set(monkeypatch, "https://84.54.56.81:8443/")
    for _ in range(3):
        kb = bot.tgv_menu_kb()
        rows = _web_app_rows(kb)
        assert len(rows) == len({(t, u) for t, u in rows}) == 2
        # полный состав рядов стабилен
        assert len(kb) == 11  # 10 штатных + 1 RU


def test_rest_of_menu_unchanged(monkeypatch):
    _set(monkeypatch, "https://84.54.56.81:8443/")
    kb = bot.tgv_menu_kb()
    texts = [b.text for row in kb for b in row]
    for expected in ("📊 Статус", "📂 Источники", "🗂 Категории", "📜 Журнал",
                     "⏳ Очередь", "📋 История", "📊 Мониторинг",
                     "💾 Резервные копии", "🔌 MTProxy",
                     "🛠 Управление службой", "🔄 Обновить"):
        assert expected in texts, expected
    # порядок первых двух рядов сохранён
    assert kb[0][0].text == "📊 Статус"
    assert kb[1][0].text == "🚀 Открыть Mini App"


def test_tgv_ru_url_helper(monkeypatch):
    _set(monkeypatch, None)
    assert bot.tgv_ru_url() == ""
    _set(monkeypatch, "https://84.54.56.81:8443/")
    assert bot.tgv_ru_url() == "https://84.54.56.81:8443/"
    _set(monkeypatch, " http://x.y/ ")
    assert bot.tgv_ru_url() == ""
