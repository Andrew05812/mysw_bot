"""Section-based main menu for mysw_bot 3.6.0 (spec §7).

Pure module: layout data only. Every button text from the old flat main menu
is preserved exactly once across the sections, so all existing text handlers
keep working unchanged. New: "🚨 Алерты" and the "◀️ Главное меню" back text.
"""
from __future__ import annotations

SECTIONS = {
    "server": {
        "title": "🖥 Сервер",
        "buttons": ["📊 Обзор", "📊 Статус", "🖥 Система",
                    "📦 Docker", "📋 Процессы", "🌐 Сеть",
                    "🌐 Net Center"],
    },
    "manage": {
        "title": "⚙️ Управление",
        "buttons": ["⚙️ Сервисы", "🧾 Логи сервисов", "🧯 UFW",
                    "🧰 Обновления", "📁 Файлы", "💻 Терминал",
                    "🔐 Безопасность", "🔐 Доступ и сертификаты"],
    },
    "auto": {
        "title": "🤖 Автоматизация",
        "buttons": ["🗄 Бэкапы", "🩺 Автопочинка", "⏰ Планировщик",
                    "🚨 Алерты", "🧩 Плагины", "🩻 Диагностика", "🧾 Аудит"],
    },
    "bot": {
        "title": "🚀 Бот",
        "buttons": ["📱 Приложения", "🚀 Обновить бота", "🔄 Перезагрузить",
                    "😴 Suspend", "🔐 Выйти из аккаунта", "📖 Помощь"],
    },
}

BACK_TEXT = "◀️ Главное меню"

SECTION_TITLES = {s["title"]: key for key, s in SECTIONS.items()}

ALL_BUTTONS = [b for s in SECTIONS.values() for b in s["buttons"]]


def main_rows(cols: int = 2):
    """Main menu rows: section titles, `cols` per row."""
    titles = [s["title"] for s in SECTIONS.values()]
    return [titles[i:i + cols] for i in range(0, len(titles), cols)]


def section_rows(key: str, cols: int = 3):
    """Section screen rows: its buttons + a single back row."""
    buttons = SECTIONS[key]["buttons"]
    rows = [buttons[i:i + cols] for i in range(0, len(buttons), cols)]
    rows.append([BACK_TEXT])
    return rows