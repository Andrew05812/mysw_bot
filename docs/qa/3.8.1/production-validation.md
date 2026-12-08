# mysw_bot 3.8.1 — Production Validation

Дата: 2026-12-08 (UTC).

## Deployment

- механизм: штатный `/usr/local/sbin/mybot-deploy` через
  `mybot-deploy.service` (deployment gate не обходился);
- Result: success, ExecMainStatus=0, elapsed 23 s;
- развёрнутый SHA: `83645491abf914d74053449eb3131929808d7464`
  (тот же SHA, на котором CI run 48134812203 = success);
- контейнер `mybot` image `mybot:83645491abf9`, StartedAt
  2026-12-08T18:57:48Z, RestartCount=0, статус running;
- rollback-точка: `mybot-rollback-20261208T185748Z-2579078`
  (image `mybot:c5bc5cc1d87a`, Exited 0) — создана штатным скриптом;
- post-deploy: логи чистые («Бот запущен», без traceback/exception).

## Предварительные проверки до переключения

- миграция проверена на **копии** production metrics.db в контейнере
  `mybot:8364549` с `--network none`: 12→14 таблиц, новые ровно
  `net_probe_series` + `net_probe_attempts`, 11 старых data-таблиц без
  изменений counts, integrity_check=ok до/после, запись/чтение/prune
  работают. Результат: MIGRATION VERIFIED. Копия удалена после теста.
- production `network_config.json` отсутствует → действуют defaults из
  кода: attempts=10, per_attempt_timeout=5 c, warn=20, crit=50,
  retention=30 дней. Менять конфигурацию не потребовалось.

## Первая реальная история (после деплоя)

Из production metrics.db (read-only), статус на момент проверки:

| series_id | peer | planned/done | replies | failures | loss_pct | avg/min/max RTT | path | status | duration |
|---|---|---|---|---|---|---|---|---|---|
| 1 | mysw-gw | 10/10 | 10 | 0 | 0.0 | 90.7/28.0/174.0 | direct | ok | 12.4 s |
| 2 | mysw-gw | 10/10 | 10 | 0 | 0.0 | 79.9/24.0/187.0 | direct | ok | 12.4 s |

- интервал между сериями ровно 300 s (1796756431 → 1796756731) —
  расписание сбора не изменилось;
- per-attempt записи: 20 строк (2×10), rtt заполнен, error=NULL,
  path=direct;
- `PRAGMA integrity_check` = ok;
- логи контейнера: без traceback/exception/store error;
- RestartCount=0.

Вывод: Gateway Reliability Probe работает в production, история пишется
в существующий metrics.db, старые данные не затронуты.

## Ограничение проверки

- 30-дневное накопление и retention-prune в production ещё не
  наблюдались (релиз свежий); prune проверен на копии БД и unit-тестах.
- Реальные сетевые сбои не создавались (запрет ТЗ §11/§14) — поведение
  при потерях подтверждено unit-тестами с controlled data.