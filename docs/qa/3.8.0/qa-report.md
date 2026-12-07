# QA-отчёт 3.8.0

## Тесты (локально, Windows, venv Python 3.11)

```
PYTHONIOENCODING=utf-8 .venv/Scripts/python -m pytest -q -p no:cacheprovider
529 passed in ~57s
```

Прогон полный, перед финальными коммитами. Ноль failures, ноль skips
вне помеченных интеграционных.

## Новые/расширенные наборы 3.8.0

| Набор | Покрытие |
|---|---|
| `tests/unit/test_security_store.py` | схема, scrypt set/verify, блокировки/лимиты, сессии, outbox claim/record/backoff/DLQ, prune, quarantine |
| `tests/unit/test_auth.py` | поток /start→пароль, challenge TTL, fail-closed, смена пароля, audit-записи без секрета |
| `tests/unit/test_admin_security.py` | user_is_admin, deny не-админов на sec:* операциях, запрет блокировки своего аккаунта |
| `tests/unit/test_outbox_dispatch.py` | save-first, дедуп, stale SENDING reclaim, CAT_CHAT→DLQ, retry DLQ |
| `tests/unit/test_alert_integration.py` | правило→outbox→доставка; нет получателей → skip |
| `tests/unit/test_security_ui.py` | экраны, bounds adjust, пагинация истории |
| `tests/unit/test_docker_panel.py` | адаптация docker-панели под новую auth-модель |
| `tests/ua/*` (crawl-harness) | сквозные UI-сценарии 3.8.0: вход паролем, Security Center, отказ не-админу |
| `tests/handlers/test_handlers.py` | обработчики: секции, колбэки, edge-cases |

## CI (GitHub Actions, Andrew05812/mysw_bot)

Каждый push → workflow test. Статусы на момент отчёта:
- 9b9584e, f3e2277, abc7130, 1e2c54c, 5fd9883, e561fa7, c6bffb4 — success
  (последний run 47876875002 для c6bffb4).
- Docs-коммит — см. `final-report.md` (статус после push).

## Ручные проверки (до деплоя)

- Секрет-скан новых файлов (grep паттернов токенов/ключей) — чисто.
- `docker build` на сервере — успешно (образ mybot:e561fa7d4410 собран;
  спуск на PermissionError исправлен `--chmod=644`).
- Импорт `bot` в собранном образе — OK (smoke1 проходил после фикса).
- Фаза Telegram (smoke2) — блокируется внешним фактором (недоступность
  Telegram API с сети сервера); см. `known-limitations.md` и
  `production-validation.md`.

## Статистика правок релиза

- Новые модули: `security_store.py`, `security_ui.py`.
- Изменены: `bot.py`, `menu_ui.py`, `network_collector.py` (snapshot
  сверка), `network_diagnostics.py` (фазы — с 3.7.1), `Dockerfile`,
  `.gitignore`, тесты.
- Коммитов: 7 (6 code/test + 1 docs — этот).