# Доставка алертов 3.7.1 — аудит netc_alerts_job (§6)

Аудит по 12 пунктам. Легенда: ✅ подтверждено кодом, 🔧 исправлено в этом релизе,
📝 задокументировано как известное ограничение (не чинилось намеренно).

| # | Пункт | Итог |
|---|---|---|
| 1 | Единственная регистрация job при старте | ✅ `run_repeating(netc_alerts_job, interval=300, first=150)` — одно место в bot.py |
| 2 | Отсутствие двойного запуска | 🔧 добавлен `asyncio.Lock` guard: тик, длящийся дольше интервала, не накапливается — следующий тик пропускается с логом |
| 3 | Блокировка event loop | ✅ все блокирующие вызовы (snapshot, tailscale ping, probes, config load) через `asyncio.to_thread` |
| 4 | Изоляция ошибок проверок | 🔧 `gather(..., return_exceptions=True)` + `_netc_none_on_error`: исключение одной проверки деградирует только её до None (UNKNOWN), тик не умирает |
| 5 | Состояние сохраняется каждый цикл | ✅ `save_json_file(ALERT_STATE_FILE, engine.state)` каждый тик, до отправки уведомлений |
| 6 | Интервал 300 с | ✅ |
| 7 | Восстановление после рестарта | ✅ `get_alert_engine()` лениво грузит `ALERT_CONFIG_FILE` + `ALERT_STATE_FILE`; cooldown/инциденты переживают рестарт |
| 8 | Cooldown/hysteresis | ✅ AlertEngine: confirm=2, cooldown_sec=1800, recovery-подтверждение |
| 9 | Отсутствие лишних повторов | ✅ cooldown в движке + guard из п.2 |
| 10 | Потеря инцидентов при ошибке отправки | 📝 см. ниже |
| 11 | Пустой список получателей | ✅ `send_alerts`: `sorted(alert_recipients())`, per-recipient try/except, счётчики (sent, failed); пустой список -> no-op, job продолжает работу; ID получателей и тексты исключений не логируются |
| 12 | Утечки ресурсов | ✅ ThreadPoolExecutor bounded (max_workers=4); DNS/HTTPS-сокеты закрываются в `finally`; новый фазовый `https_probe` закрывает сокет на всех путях (покрыто тестами) |

## Пункт 10 — известное ограничение (задокументировано, НЕ исправлялось кодом)

Поведение при ошибке отправки уведомления Telegram:

1. Состояние движка (`engine.state`) сохраняется ДО попытки отправки —
   инцидент не теряется: он останется в `ALERT_STATE_FILE` и переживёт рестарт.
2. Но текст уведомления, не доставленный этому получателю, не повторяется:
   cooldown (1800 с) не даст движку сгенерировать новое событие по тому же
   инциденту в ближайший цикл.
3. Последствие: при временной недоступности Telegram получатель может пропустить
   одно сообщение по инциденту; сам инцидент при этом виден в Alert Center / UI.

Это сознательный компромисс: альтернативы (очередь доставки с retry, вторая БД
для outbox) увеличивали бы сложность и нарушали ограничение «не создавать
вторую БД». Для personal-инфраструктуры потеря одного сообщения при активном
видимом инциденте приемлема. Если потребуется — отдельная задача 3.7.2
(outbox в alert_state, без второй БД).

## Поток тика (после исправлений)

```
netc_alerts_job (lock guard)
  └─ _netc_alerts_tick
       ├─ gather(to_thread snapshot, to_thread tailscale_safe,
       │         to_thread gateway_ping, return_exceptions=True)
       ├─ exceptions -> None (UNKNOWN) per-check
       ├─ dns_info (try/except -> servers=[])
       ├─ to_thread run_probes_batch
       ├─ evaluate_connectivity (если snapshot получен)
       ├─ observations(..., gw_summary, gw_cfg)
       ├─ counters -> _netc_alert_counters_prev
       ├─ engine.evaluate по каждому observation
       ├─ save_json_file(ALERT_STATE_FILE, state)   <- каждый цикл
       ├─ format_alert_event + engine.notify
       └─ send_alerts(callback_data="netc:menu")     <- только allowlist
```