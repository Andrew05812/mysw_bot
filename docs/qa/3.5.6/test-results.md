# 3.5.6 — Результаты тестов (mysw_bot)

## Production (mysw)
- `tg-video.service`: **active**; `/healthz` → `telegram_connected: true`.
- mybot контейнер: restarts=**0**, heartbeat `last_error: null, failures: 0`.
- В контейнере: `TGV_PAUSE_DURATIONS` (×3), `tgv_sources_all` — присутствуют.
- `bot.py` контейнера == `origin/main` (md5 `b18eb93d60eed7ff570bef280b66c500`).

## P1 (реальная логика бота, scratch source)
- 5 сроков паузы (1/6/12/24ч, ∞) → `resume_at` корректно (∞ = NULL). ✅
- Resume → удаление строки, активен. ✅
- Re-pause → `paused_at` сохранён, `resume_at` обновлён. ✅
- `reason='mysw_bot'`; readback через `tgv_sources_all` отражает паузу. ✅
- Реальный рендер клавиатуры `tgv_menu` (срок паузы) в реальный чат. ✅
- Cleanup: production-состояние БД восстановлено (6 источников, 0 пауз). ✅

## Честная классификация
- Реальная бизнес-логика (production-код) на scratch — ✅.
- Реальный рендер клавиатуры — ✅.
- Ручные нажатия в живом Telegram-клиенте — **нет** (автономный прогон).
