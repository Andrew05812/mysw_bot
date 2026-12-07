# Миграции и схема БД 3.8.0 (§5)

## Решение: без второй БД

Security-таблицы создаются в существующем `/app/data/metrics.db` (том
`/home/adelf/.local/share/mybot/data`), рядом с metrics-таблицами 3.6.0.
`SecurityStore` открывает свой connection к тому же файлу (WAL, busy_timeout);
схемы не конфликтуют — таблицы раздельные.

## Механизм миграции

Идемпотентный bootstrap при первом открытии store'а:
`_ensure_schema()` → `CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT
EXISTS` для всех 10 таблиц. Отдельной версии-схемы нет (осознанно:
добавление таблиц обратимо и не требует down-migrations до stable).

Повреждённый/нечитаемый файл БД → `_quarantine_and_init()`: файл
перемещается в quarantine, создаётся новый (данные метрик не теряются
в production, т.к. БД создаётся заново и заполняется).

## Таблицы (10)

| Таблица | Назначение | Индексы |
|---|---|---|
| `security_settings` | key/value настройки лимитов | PK key |
| `password_credentials` | scrypt-хеш (единственная строка id=1 CHECK) | PK id |
| `auth_attempts` | история попыток входа | (user_id,ts), (ts) |
| `auth_guards` | fail_streak, blocked_until per user | PK user_id |
| `auth_sessions` | сессии: expires_at, idle_timeout, revoked | (user_id) |
| `authorized_accounts` | кто входил, logins, blocked | PK user_id |
| `notification_preferences` | notify_enabled per user | PK user_id |
| `security_audit_log` | аудит действий | (ts), (user_id,ts) |
| `notification_outbox` | очередь событий: state, idempotency_key UNIQUE | (state,next_attempt) |
| `notification_deliveries` | доставка per recipient, UNIQUE(outbox_id,user_id) | (state,updated_at) |

Полный DDL — `security_store.py::_SCHEMA` (строки ~85–180).

## Совместимость

- Старые metrics-таблицы (3.6.0: метрики, incidents, network analytics)
  не изменяются.
- Миграция forward-only: новые таблицы просто добавляются при старте
  3.8.0; откат на образ 3.7.x игнорирует лишние таблицы (они не мешают).
- Rollback-сценарий деплоя не трогает данные: старый контейнер читает тот
  же metrics.db; новые security-таблицы для него — невидимый extra.

## Очистка (prune)

`SecurityStore.prune(now)`:
- истёкшие/отозванные сессии старше retention;
- `auth_attempts` и `security_audit_log` старше `history_retention_days`;
- SENT-доставки outbox старше сервиса (по `updated_at`);
- DEAD_LETTER **не удаляется автоматически** (ждёт ручного retry/решения).

## Проверка в production

После деплоя 3.8.0 (пост-проверка #6 в `production-validation.md`):
`sqlite3 mode=ro` через `docker exec python3` — все 10 таблиц присутствуют
в `/app/data/metrics.db`, счётчики нулевые до первого входа.