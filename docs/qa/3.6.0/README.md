# mysw_bot 3.6.0 — Personal Server Control Center (состояние)

Обновлено: 2026-12-06 20:40 МСК

## Состав релиза (этапы A–F)

| Этап | Что | Коммит |
|---|---|---|
| A | Инвентаризация production vs GitHub | — |
| B | История метрик: SQLite WAL (`metrics_store.py`), коллектор в `monitor`, интервал 300s, prune ~раз в час | 0f6a7f9 |
| C | Alert Engine (`alert_engine.py`): 10 правил, hysteresis, confirm, cooldown, maintenance mode, инциденты | 2fbbb1b |
| D | Server Overview (`overview_ui.py`): сводная панель, статусы UNKNOWN при отсутствии данных, история 1h/24h/7d, sparkline, экран инцидентов | 8fe4bc9 |
| E | Apps registry (`apps_registry.py`, 10 реальных сервисов, read-only для сторонних), секционное меню (`menu_ui.py`, 4 секции, все 24 старые кнопки сохранены), Alert Center UI (`alerts_ui.py`: maintenance toggle, per-rule enable/disable) | c265008 |
| F | Fix Dockerfile: `COPY *.py ./` вместо одного bot.py (иначе ModuleNotFoundError в production smoke) | 8ceb2cc |

## Новые модули (чистые, без telegram/docker I/O)

- `metrics_store.py` — хранилище Samples (WAL), record/series/stats/outages/prune.
- `alert_engine.py` — правила cpu/ram/temp/disk/internet/telegram_api/docker_api/backup_staleness/service_down/container_exit; конфиг `data/alert_config.json`, состояние `data/alert_state.json`.
- `overview_ui.py`, `alerts_ui.py`, `menu_ui.py`, `apps_registry.py` — рендеринг и реестр.

## Конфигурация alerts

`data/alert_config.json`: `{"maintenance": false, "rules": {"<rid>": {...overrides}}}`.
Override правила — только изменённые поля; `{"enabled": false}` выключает правило.
Правка через бота: 🚀 Бот → 🚨 Алерты (кнопки правил и maintenance).

## Тесты

251 unit-тест, все изолированы (fake env, мок docker, temp data dir — `tests/conftest.py`).
Прогон: `.venv/bin/python -m pytest -q -p no:cacheprovider`.

## Production

- Deploy через `mybot-deploy.service` (systemd, build из origin/main + smoke + авто-rollback).
- Задеплоено: 8ceb2cc (2026-12-06 20:24 МСК). Rollback-контейнеры: `docker ps -a --filter name=mybot-rollback`.
- Инцидент при первом deploy c265008: Dockerfile копировал только bot.py → авто-rollback сработал штатно, production не пострадал; исправлено в 8ceb2cc.

## Rollback

```bash
# остановка текущего и запуск последнего rollback-контейнера
docker stop mybot && docker rename mybot mybot-broken
docker run -d --name mybot <rollback-image>   # либо deploy_rollback MCP
```