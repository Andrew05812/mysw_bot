# mysw_bot 3.8.1 «Network Monitoring Reliability» — Final Report

Дата: 2026-12-08. Production: `mybot:83645491abf9` (до этого
`mybot:c5bc5cc1d87a`).

## Реализация

- **§4 Gateway Reliability Probe**: 10 попыток (настраиваемо 2–20),
  per-attempt данные, три-valued ok (TRUE/FALSE/NULL), RTT неуспешных
  попыток = NULL (не 0), lock от параллельного запуска, wall-clock
  отмена, параметры `tailscale ping` сверены со справкой tailscale
  1.104.7 (`-c 1` против early-stop). Файлы: network_diagnostics.py,
  network_config.py, bot.py.
- **§5 SQLite-история**: существующий metrics.db, аддитивная миграция
  (net_probe_series + net_probe_attempts), WAL, транзакции, индексы,
  retention 30 дней (настраиваемо), батчи по 500 без VACUUM, старая
  история не удаляется. Новый файл: network_store.py.
- **§6 Network History UI**: периоды 1ч/24ч/7д/30д, честное «нет
  данных», sparkline без фиктивных точек, полная статистика серии.
- **§7 Диагностика по участкам**: Local Gateway / External Internet /
  Tailscale Gateway / HTTPS Health + вероятная (не Exact)
  локализация.
- **§8 Alert Engine**: переиспользован существующий (hysteresis,
  confirm=2, cooldown 1800 c, maintenance, recovery). Правило
  net_ts_loss: warn=20 / crit=50 / recover=5. 1 неудача из 10 ≠
  CRITICAL; UNKNOWN ≠ CRITICAL; отказ одного target не ломает
  Network Center.
- **§10/§12**: интервал сбора 300 c сохранён; skip-if-running + lock;
  subprocess без shell, regex peer, clamp параметров, тайм-ауты;
  секреты в логи не пишутся; вывод CLI/сети — недоверенные данные.
- **§13**: модель авторизации и все существующие разделы
  (Server Overview, Metrics, Topology, Analytics, Security Center)
  не затронуты — регресс 597 passed.

## UX

- Кнопки periods/diag в Network Center; различимость WARNING/CRITICAL/
  UNKNOWN в алертах; длинные значения Telegram API обрабатываются
  существующим truncation-механизмом; пустая история — явное
  сообщение, не пустой экран.

## QA

- **597 passed, 0 failed** (полный регресс + новые тесты
  test_network_store.py, test_network_alerts.py, gateway series).
- Сценарии §11: 1/10, 2/10, 5/10, 10/10 потерь; пустая/старая/большая
  БД; ошибки записи/чтения; конкурентная запись 8×5; retention;
  повторная миграция; повреждённая запись (schema_ok=False, no-op).
- Миграция на **копии** production metrics.db: MIGRATION VERIFIED
  (12→14 таблиц, integrity ok, старые данные целы).
- Реальные сетевые сбои на production не создавались (запрет ТЗ).

## GitHub

- Ветка main, коммиты: `37abdc9`, `9beac72`, `8364549`.
- CI run 48134812203 = success на точном SHA
  `83645491abf914d74053449eb3131929808d7464`.
- Репозиторий остаётся публичным как и был (Andrew05812/mysw_bot);
  секреты не публиковались.

## Production

- Deploy через штатный mybot-deploy.service (gate не обходился),
  Result=success, 23 s.
- Развёрнут SHA `83645491abf9`, контейнер running, RestartCount=0,
  логи чистые.
- Rollback-точка: `mybot-rollback-20261208T185748Z-2579078`
  (`mybot:c5bc5cc1d87a`).
- **Первая реальная история подтверждена**: 2 серии по 10/10 попыток
  до mysw-gw, loss 0%, path direct, avg RTT ~80–91 ms, интервал ровно
  300 s, integrity_check=ok (см. production-validation.md).

## Оставшиеся задачи / риски

- Retention-prune и кнопка `hist30` станут наблюдаемыми только через
  30 дней (релиз свежий) — ожидаемо.
- Поведение при реальном сетевом сбое не проверялось намеренно (ТЗ
  запрещает); покрыто controlled-тестами.
- network_config.json в production отсутствует — defaults из кода
  (attempts=10 и т.д.); настройка только ручным созданием файла.
- Полная деталь — в known-limitations.md.

## Критерии готовности (§16)

Все 21 пункт выполнены; объявление опирается не только на unit-тесты:
миграция проверена на копии production-БД, deploy — штатным
механизмом, post-deploy — реальными сериями probe в production БД.