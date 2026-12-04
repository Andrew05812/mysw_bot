# 3.5.4 · P4 наблюдаемость Telegram polling (mysw_bot)

## Проблема (до)

`restart_polling()` логировал «polling restored» **сразу** после `start_polling(...)`,
но PTB вызывает его немедленно даже при недоступной сети (retry идёт фоновым
`ApplicationTaskHandler` с `bootstrap_retries=-1`). То есть:
- Ложные «восстановлено» во время реального сбоя.
- Watchdog **перезапускал** polling каждую минуту на фоновом, долгоживущем сбое
  (churn), хотя PTB уже сам ретраит — процесс и без того восстанавливается.
- Нет видимого события «опрос стал недоступен» и таймлайна до восстановления.
- Heartbeat мог быть «зелёным», пока фоновый retry всё ещё крутился.

Изменение **не** меняет механизм polling и не увеличивает частоту рестартов; оно делает
состояние **честно наблюдаемым**.

## Что изменено (`bot.py`)

| Место | Было | Стало |
|---|---|---|
| `_poll_state` | `down_at, last_success` | + `unavailable_since, last_retry_log, last_success, last_error` |
| `poll_watchdog` | по аларму → сразу `restart_polling` | по аларму → **наблюдение** + rate-limited лог; рестарт только если task нежив и API доступен |
| `restart_polling` | `start_polling`; сразу «restored» | `start_polling` → **верификация `get_me()`** (с `network_timeout`); «restored» только при реальном `get_me` |
| События | `polling_restart_started/scheduled/ok/failed` | + `polling_unavailable`, `polling_retrying`, `polling_recovered`, `polling_watchdog_restart` |
| `write_heartbeat` | `last_poll_success` (мог быть stale) | + `last_success, last_error, unavailable_seconds` — честное состояние |

**Rate-limit**: `POLL_RETRY_LOG_INTERVAL=300`. `polling_unavailable` — один раз при
наступлении; `polling_retrying` — не чаще раза в 5 мин; восстановление — сразу.
Нет спама на каждую попытку.

**Ключевое решение**: если polling-task жив (PTB ретраит сам), watchdog **не
перезапускает** процесс — только фиксирует состояние. Это убирает churn.

## Примеры логов (из синтетических тестов, `tests/ua/test_resilience.py`)

Сбоя (task жив, API недоступен) — наблюдение, без рестарта:
```
polling_unavailable since=1796436970 (API unreachable, task alive; PTB background retry)
polling_retrying down_seconds=310 last_error=...
polling_recovered after ~60s of unavailability; get_me ok
```
Честный рестарт (task нежив):
```
polling_watchdog_restart task=alive restart_count=1
polling_restart_started reason=...
polling_restored ... verified via get_me
```

## Тесты

- **`test_resilience.py`: 16/16** (5 новых):
  - `test_watchdog_does_not_restart_on_transient_outage` (нет churn)
  - `test_watchdog_recoveries_after_outage` (таймлайн восстановления)
  - `test_watchdog_rate_limits_retry_logs` (не чаще 5 мин)
  - `test_watchdog_restart_requires_api_reachability` (не рестартит мёртвый API)
  - `test_watchdog_restart_verified_via_getme` (restored только после реального get_me)
- **Полный прогон mysw_bot: 97/97** (0 regressions).

## Ограничения

- Проверено **в isolation** (fake updater/app/tg, синтетические сбои) — **не** на живом
  Telegram-клиенте и **не** на production-боте (production не тронут). В production
  сработает в следующий реальный сбой: теперь это будет видно в логах как
  `polling_unavailable → polling_retrying → polling_recovered` с таймлайном.
