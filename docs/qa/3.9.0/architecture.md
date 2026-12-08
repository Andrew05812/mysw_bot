# 3.9.0 Architecture — решения (Этап 2)

Принцип: не восемь систем, а надстройки над существующими механизмами
(metrics_store, alert_engine, security_store, scheduler, outbox, hosts SSH).

## A1. Единая модель статусов — `infra_model.py` (новый модуль)

- Статусы: `NORMAL / WARNING / CRITICAL / UNKNOWN / MAINTENANCE`.
  UNKNOWN (нет данных) != NORMAL, != CRITICAL. Никогда не подменяем
  отсутствующее значение нулём.
- `MetricPoint(source, metric, value, unit, ts, status, error)` — единый
  формат измерения; `classify(value, rule)` переиспользует пороги
  DEFAULT_ALERT_CONFIG.
- Любое измерение несёт `ts` последнего успешного сбора; UI показывает
  возраст («данные 12 мин назад»), устаревшее != свежее.

## A2. Metrics storage — аддитивные таблицы в существующем metrics.db

Таблица `samples` (8 метрик) НЕ изменяется — старая история цела.
Добавляются (аддитивная миграция, WAL, индексы):

1. `infra_samples(ts, metric, value, unit, labels, error)` — EAV для всех
   НОВЫХ серверных метрик: per-core cpu (labels=core0..15), inode,
   per-mountpoint disk, freq, temperature sources, load, boot markers.
   Пустое/недоступное = строка отсутствует или error != NULL (не ноль).
2. `container_metrics(ts, container, metric, value)` — CPU/RAM/uptime/
   restart_count/health для инвентаря Docker (ретенция короче, 7 дней).
3. `incidents(id, rule, source, category, severity, first_ts, last_ts,
   status, resolved_ts, detail_json)` — персистентность Incident Center.

Retention: единый пакетный prune (LIMIT-батчи, без VACUUM, вне пиков);
security-события живут в security_store со своей политикой и НЕ удаляются
этим prune.

## A3. Сбор — один SSH-вызов на тик (интервал 300 c НЕ меняем)

`host_collect_system_metrics` расширяется обратным слоем совместимости:
старые ключи остаются, добавляются per-core/inode/mounts/boot_id/freq/
temps. Всё одним heredoc python3+psutil на хосте (pause-free). Новые
метрики пишутся в infra_samples тем же job-ом (metrics_collect_job),
container_metrics — тем же job-ом через SDK stats (один pass, cheap).

## A4. Docker & Services — `action_registry.py` (новый модуль)

- ACTION registry (allowlist, не произвольный ввод): `container.start|
  stop|restart`, `service.start|stop` (только зарегистрированные и
  individually-разрешённые). Каждая запись: allowlist targets (имя/regex),
  confirm_required, cooldown_sec, dangerous flag, verify-функция.
- Поток: выбор → `pending[action_token]` (TTL 120 c, одноразовый,
  привязан к user_id) → экран подтверждения → execute → **verify
  результата** (SDK state re-check) → audit в security_audit_log → ответ.
- Двойное нажатие/просроченный/параллельный callback: токен удаляется при
  первом использовании; asyncio.Lock на имя цели; cooldown per target.
- mybot сам: stop/restart запрещены (самосохранность), только status.
- Сторонние (samba, uptimekuma, railwaywizzard, xray, tailscale,
  cloudflared, tg-*) — read-only по умолчанию; управление только если
  явно добавлены в registry.
- Логи: tail N строк через existing `redact_sensitive_data`, без env,
  без токенов.

## A5. Incident Center — `incident_store.py` поверх alert_engine

- alert_engine.evaluate() дополнен хуком: каждое alert/recovery событие
  пишется в таблицу `incidents` (persist). Recovery меняет статус
  существующего инцидента (не создаёт параллельный). Ack = отдельный
  статус, НЕ recovery. Timeline (first/last/event log в detail_json)
  переживает рестарт.
- Correlation: только детерминированные связки (один rule+source в окне),
  без недоказанных выводов о первопричине.

## A6. Bot Health — `bot_health.py` (новый модуль)

- Реестр jobs (имя, интервал, last_run, last_result, misses, errors) —
  обёртка registrar при run_repeating.
- Event-loop lag: job каждые 30 c сравнивает монотонное время (малый lag
  job, отдельный от измеряемого).
- SQLite: size, WAL, latency записи (раз в тик), integrity — редко
  (раз в сутки).
- Outbox: counts через существующий security_store.outbox_counts().
- Самодиагностика НЕ зависит от проверяемого механизма (lag job не
  использует очередь того же типа, что измеряется).

## A7. Network DNS-диагностика — расширение network_diagnostics

- `dns_probe(server, domain, family, timeout)`: UDP/53 и TCP/53 явно,
  точный тип ошибки (timeout / refused / formerr / family-unsupported).
- IPv6 family probe: если сокет family не поддерживается — честный
  `error="address_family_unsupported"`, а не generic fail (исторический
  кейс fd7a:115c:a1e0::53).
- Сравнение: системный resolver vs прямой запрос (several domains),
  open TCP/53 НЕ считается доказательством исправного DNS.

## A8. Backup Center — `backup_inventory.py`

- Inventory: `backup-manager status` (JSON, уже существует — 21 набор,
  verified) + /home/adelf/backups (bot backups) + tg-video-backup.
  Не настроено → явный NOT_CONFIGURED.
- Monitoring: свежесть по kind (daily/weekly), ошибки, размер.
- Verification: sha256 (уже) + isolated restore: `tar -xz` в
  mkdtemp /var/tmp (или /tmp), выборочная проверка файла, cleanup.
  Запрещено трогать production-данные.
- Management: только существующие операции (run_now, verify_last); prune
  только retention-политикой backup-manager (штатный механизм).

## A9. Settings Center — security_store.settings (префикс `ops.`)

- Интервалы не редактируются freely (базовый 300 c защищён: мин 120 c,
  warn в UI); retention/thresholds/confirm samples/cooldowns/allowlists —
  через set_setting + reload_alert_config pattern; валидация диапазонов
  (существующий validate-стиль network_config); повреждённая запись →
  defaults + audit warn.

## A10. UX

- Главное меню: Overview (существующий render_overview расширен
  инцидентами + bot health + время обновления), новые разделы строятся
  на InlineKeyboardMarkup с fallback «Кнопка устарела» (уже есть).
- Пустые состояния везде: явное «нет данных», не пустой экран.