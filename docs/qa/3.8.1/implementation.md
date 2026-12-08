# mysw_bot 3.8.1 — Implementation

Статус: **VERIFIED** (реализация развёрнута в production, SHA `8364549`).
Дата: 2026-12-08. Предыдущий production: `c5bc5cc1d87a`.

## 1. Gateway Reliability Probe (§4)

Модуль `network_diagnostics.py`:

- `GatewayAttempt(no, ts, ok, rtt_ms, error, path)` — per-attempt данные.
  `ok` — три-valued: `True` / `False` / `None` (UNKNOWN, например тайм-аут
  процесса или некорректный вывод CLI). RTT неуспешной/неизвестной попытки
  никогда не подменяется нулём — хранится `NULL`.
- `run_gateway_ping_series(peer, gw_cfg, run_cmd, sleep)`:
  - peer ревалидируется regex `_GW_PEER_RE` (защита от инъекции аргументов);
  - clamp параметров: `attempts` 2–20 (default **10**),
    `per_attempt_timeout_sec` 1–30, `interval_sec` 0–10,
    `series_timeout_sec` 10–600;
  - команда на попытку: `timeout {wall}s tailscale ping -c 1 --timeout {N}s {peer}`
    (параметры сверены со справкой tailscale 1.104.7, установленной на хосте;
    `-c 1` нужен чтобы CLI не уходил в early-stop режим);
  - исключение `run_cmd` → попытка `ok=None, error="run error: {тип}"`;
  - честный `stop_reason`, если серия прервана по wall-clock;
  - blocking-ввод-вывод вынесен в `asyncio.to_thread` (bot.py).
- `summarize_gateway_series(...)`:
  - loss считается **только по decided-попыткам** (ok True/False);
  - `min_decided = min(5, planned)`: если decided-попыток меньше —
    `ok=None`, статус `incomplete`/`unknown` (**отсутствие результата ≠ 0% потерь**);
  - `latency_ms` = среднее по успешным, `jitter_ms` = max−min успешных RTT,
    ключ количества успешных — `replies`;
  - `complete = (done == planned) and stop_reason is None`.

Защита от параллельного запуска (bot.py `_netc_gw_series_lock`): повторный
запуск во время активной серии возвращает UNKNOWN busy-summary без второй
серии `tailscale ping`; segura отмена — серия всегда ограничена wall-clock.

Расписание: один запуск на тик `netc_alerts_job` (`run_repeating`,
interval=300 c, first=150 c) — интервал сбора **не изменён** (300 c).

## 2. История в SQLite (§5)

Новый модуль `network_store.py` (`NetworkStore`):

- хранит историю в **существующем** `metrics.db`
  (`/home/adelf/.local/share/mybot/data/metrics.db`);
- миграция **аддитивная**: `CREATE TABLE IF NOT EXISTS net_probe_series` и
  `net_probe_attempts`; существующие таблицы (samples, security_*, auth_*,
  notification_* и пр.) не изменяются и не удаляются;
- транзакции, WAL, индексы по `(peer, ts)` и `series_id`;
- новое sqlite-соединение на операцию (timeout 5.0) — потокобезопасно;
- `record_gateway_series(summary)` → series_id или `None` (best-effort,
  ошибка записи не роняет бота);
- `history_stats(target, ts_from, ts_to)`, `downsampled(target, from, to,
  column, max_points)` — колонка только из whitelist (защита от SQL-инъекции,
  инъекция в peer — просто данные через bound-параметры);
- `prune(now, batch_size=500, retention_days=30)` — удаление малыми
  пачками, без VACUUM; retention настраиваемый (default 30 дней);
  **старая история метрик (до 3.8.1) не удаляется**;
- повреждённая net-схема отключает только net-операции (`_schema_ok=False`,
  no-op), **без quarantine** общего metrics.db.

Запись: `_netc_save_gateway_summary` после каждого тика; busy-сводки
(без `attempts_detail`) не сохраняются. Retention-prune — раз в ~12 сохранений
(≈1 час).

## 3. Network History UI (§6) и диагностика по участкам (§7)

`network_ui.py` + callback-обработчики в `bot.py`:

- кнопки периода: `hist1` (1 час), `hist24` (24 часа), `hist7` (7 дней),
  `hist30` (30 дней);
- экран: количество измерений, успешные/неуспешные, средняя потеря,
  avg/max задержка, максимальные потери, Direct/DERP-распределение,
  текущее состояние Gateway, время последней проверки, sparkline
  (downsampled-точки);
- **честное «нет данных»**: при пустом окне выводится явное сообщение,
  фиктивные точки не рисуются; пустые бакеты sparkline опускаются;
- diag-сводка по участкам: Local Gateway / External Internet /
  Tailscale Gateway / HTTPS Health (phase probes) + вероятная локализация
  проблемы. Точная причина не объявляется, если данные позволяют только
  вероятностный вывод.

## 4. Alert Engine (§8)

Переиспользован существующий `alert_engine.py` (hysteresis, confirmation
samples, cooldown, maintenance mode, incident history, recovery-уведомления).
Второй независимый механизм не создавался.

Новое числовое правило `net_ts_loss` в `DEFAULT_ALERT_CONFIG`:
`warn=20.0, crit=50.0, recover=5.0, confirm=2, cooldown_sec=1800`.

- `network_alerts.net_ts_loss_obs(gw_summary)`: не-dict / `complete != True`
  / loss не число → `None` (UNKNOWN, состояние инцидента не меняется);
- пороги warn/crit/recover синхронизируются из `network_config`
  (`tailscale_gateway.loss_warn_pct/loss_crit_pct`) на каждом alerts-тике —
  единый источник истины;
- guarantee по §8: 1 тайм-аут из 10 (loss=10.0 < warn) никогда не открывает
  инцидент; один timeout ≠ отдельный инцидент (confirm=2); UNKNOWN ≠ CRITICAL;
  отказ одного target не ломает Network Center.

## 5. Надёжность и безопасность (§10, §12)

- защита от повторного входа collector'а: lock + skip-if-running тик;
- все subprocess — список аргументов без shell, peer ревалидируется,
  параметры clamp'ятся; произвольные shell-команды через Telegram
  недоступны;
- тайм-ауты subprocess: per-attempt + wall-clock серии;
- секреты не пишутся в логи; вывод CLI и сети — недоверенные данные;
- блокирующий I/O только в `asyncio.to_thread`;
- модель авторизации не изменялась (§13).

## Затронутые файлы

| Файл | Изменения |
|---|---|
| `network_diagnostics.py` | series runner, GatewayAttempt, summarize |
| `network_store.py` | **новый** — SQLite-история |
| `network_alerts.py` | `net_ts_loss_obs` |
| `alert_engine.py` | правило `net_ts_loss` |
| `network_ui.py` | History-экраны, diag-сводка, sparkline |
| `network_config.py` | attempts=10 default, clamp, пересмотр старых конфиг-полей |
| `bot.py` | wiring: lock, save, hist-колбэки, синхронизация порогов |
| `tests/unit/test_network_store.py` | **новый** |
| `tests/unit/test_network_alerts.py` | тесты net_ts_loss |

Коммиты: `37abdc9`, `9beac72`, `8364549` (main). CI green на `8364549`.