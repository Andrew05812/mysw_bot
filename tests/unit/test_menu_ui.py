"""Section menu layout tests (mysw_bot 3.6.0 §7). Pure, no telegram/IO."""
import menu_ui

# Every text button of the pre-3.6.0 flat main menu must still exist exactly
# once across the sections, so existing handlers keep working.
OLD_MENU_BUTTONS = [
    "📊 Статус", "📊 Обзор", "🖥 Система", "📦 Docker", "📋 Процессы",
    "💻 Терминал", "🌐 Сеть", "⚙️ Сервисы", "🧾 Логи сервисов", "🧯 UFW",
    "🧰 Обновления", "🗄 Бэкапы", "🩺 Автопочинка", "⏰ Планировщик",
    "🩻 Диагностика", "🧾 Аудит", "🧩 Плагины", "📱 Приложения",
    "🚀 Обновить бота", "📁 Файлы", "🔐 Выйти из аккаунта", "😴 Suspend",
    "🔄 Перезагрузить", "📖 Помощь",
]


class TestSections:
    def test_no_duplicate_buttons(self):
        assert len(menu_ui.ALL_BUTTONS) == len(set(menu_ui.ALL_BUTTONS))

    def test_all_old_buttons_preserved(self):
        missing = [b for b in OLD_MENU_BUTTONS if b not in menu_ui.ALL_BUTTONS]
        assert missing == []

    def test_new_alerts_button_present(self):
        assert "🚨 Алерты" in menu_ui.ALL_BUTTONS

    def test_section_titles_unique(self):
        assert len(menu_ui.SECTION_TITLES) == len(menu_ui.SECTIONS)

    def test_back_text_not_a_section_button(self):
        assert menu_ui.BACK_TEXT not in menu_ui.ALL_BUTTONS


class TestRows:
    def test_main_rows_cover_all_sections(self):
        flat = [t for row in menu_ui.main_rows() for t in row]
        assert flat == [s["title"] for s in menu_ui.SECTIONS.values()]

    def test_section_rows_end_with_back(self):
        for key in menu_ui.SECTIONS:
            rows = menu_ui.section_rows(key)
            assert rows[-1] == [menu_ui.BACK_TEXT]

    def test_section_rows_contain_all_buttons(self):
        for key, sec in menu_ui.SECTIONS.items():
            flat = [t for row in menu_ui.section_rows(key)[:-1] for t in row]
            assert flat == sec["buttons"]