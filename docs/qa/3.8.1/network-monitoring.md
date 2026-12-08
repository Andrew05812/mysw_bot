# mysw_bot 3.8.1 — Network Monitoring Architecture

## Поток данных

```
netc_alerts_job (каждые 300 c, first=150 c)
  ├─ _netc_snapshot()            (asyncio.to_thread)
  ├─ _netc_tailscale_safe()      (asyncio.to_thread)
  ├─ _netc_gateway_series()      ← Gateway Reliability Probe (§4)
  │    ├─ lock: одна серия за раз (busy → UNKNOWN)
  │    └─ 10 × [timeout N tailscale ping -c 1 --timeout Ms mysw-gw]
  ├─ _netc_save_gateway_summary() → NetworkStore.record_gateway_series()
  │    └─ metrics.db: net_probe_series + net_probe_attempts
  ├─ DNS probes + phase probes   (существующие, без изменений)
  └─ alert_engine.evaluate(...)  ← net_ts_loss и прочие правила (§8)
```

## Хранилище

Один файл: `/home/adelf/.local/share/mybot/data/metrics.db` (WAL).

| Таблица | Назначение |
|---|---|
| `net_probe_series` | одна серия probe: ts, peer, attempts/done, replies, failures, unknown, latency avg/min/max, jitter, loss_pct, path, direct/derp, complete, stop_reason |
| `net_probe_attempts` | per-attempt: series_id, attempt_no, ts, ok (TRUE/FALSE/NULL), rtt_ms (NULL при неуспехе), error, path |

Прочие таблицы metrics.db (samples, security, auth, notification) не
затронуты миграцией 3.8.1.

## Правила семантики (анти-ложные срабатывания)

1. **UNKNOWN ≠ 0 и ≠ CRITICAL.** Нет данных → `None` в движке алертов;
   состояние инцидента не меняется.
2. **Loss считается только по decided-попыткам.** Если tailscale ping вернул
   неинтерпретируемый вывод — попытка UNKNOWN, в знаменателе loss не участвует.
3. **Недостаточная выборка** (decided < min(5, planned)) — статус UNKNOWN,
   «0% потерь» не заявляется.
4. **Одна плохая попытка из 10** (loss=10% < warn=20%) не алертит даже
   при повторении.
5. **confirm=2**: алерт только после двух последовательных подтверждений
  порога; cooldown 1800 c против спама.
6. **Recovery**-уведомление при loss ≤ recover (5%).
7. **Отказ одного target** (DNS/TCP/HTTPS-проба) — отдельное правило
   `net_probe_failures`, не ломает остальные разделы Network Center.

## Конфигурация (`network_config.json` в data/, опционально)

`tailscale_gateway`: peer (default `mysw-gw`), attempts (10, clamp 2–20),
per_attempt_timeout_sec (5, clamp 1–30), interval_sec, series_timeout_sec,
loss_warn_pct (20), loss_crit_pct (50).
`history`: retention_days (30).
В production файл отсутствует → действуют defaults из кода.

## Безопасность

- команда собирается из списка аргументов (без shell), peer проходит regex;
- параметры clamp'ятся до безопасных диапазонов;
- вывод tailscale CLI — недоверенные данные: парсится построчно, ошибки
  сохраняются как текст попытки, не интерпретируются как команды;
- секреты в логи не пишутся.