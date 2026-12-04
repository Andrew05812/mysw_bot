# 3.5.4 · Результаты тестов (mysw_bot)

## Сводка (все зелёные, 0 regressions)

| Набор | Среда | Команда | Результат |
|---|---|---|---|
| Resilience / polling (P4) | Windows, isolation | `python -m pytest tests/ua/test_resilience.py -q` | **16/16** |
| Полный прогон mysw_bot | Windows | `python -m pytest tests/ -q` | **97/97** |

## Новые тесты (P4)

В `tests/ua/test_resilience.py` добавлено 5 тестов для новой наблюдаемости polling:

1. `test_watchdog_does_not_restart_on_transient_outage` — сбой, task жив → **нет**
   рестарта (нет churn), лог `polling_unavailable`.
2. `test_watchdog_recoveries_after_outage` — после восстановления → `polling_recovered`
   с таймлайном.
3. `test_watchdog_rate_limits_retry_logs` — retry-логи не чаще 1 раза в 5 мин.
4. `test_watchdog_restart_requires_api_reachability` — task нежив, API недоступен →
   рестарт **не** вызывается.
5. `test_watchdog_restart_verified_via_getme` — «restored» только после реального `get_me`.

## Ограничения

- Проверено **в isolation** (fake updater/app/tg, синтетические сбои) — **не** на живом
  Telegram и **не** на production-боте. В production сработает при следующем реальном
  сбое (см. `polling-observability.md`).
