# mysw_bot 3.8.1 — Test Results

Дата прогона: 2026-12-08. Окружение: локальный клон
`C:\Users\Andre\work\mysw_bot`, `.venv/Scripts/python -m pytest tests/ -q`.

## Regression suite

**597 passed, 0 failed, 0 errors** — весь набор unit/integration-тестов
(включая наследие 3.6.0/3.7.0/3.8.0: metrics store, alert engine, auth,
security center, notification outbox, network diagnostics).

## Новые тесты 3.8.1

### `tests/unit/test_network_store.py` (NetworkStore)

- **пустая БД**: schema создаётся, `count()==0`, `latest()`/`history_stats()`
  возвращают None; повторная инициализация идемпотентна;
- **старая БД (legacy)**: pre-3.8.1 metrics.db получает net-таблицы и
  сохраняет свои данные (spec §5);
- **запись**: серия + attempts пишутся атомарно; UNKNOWN-попытка хранится
  как NULL, а не 0; пропуск полей безопасен; запись без attempts_detail
  возможна;
- **история**: window-агрегация, latest, downsample опускает пустые бакеты,
  whitelist колонок (`"peer; DROP TABLE x"` → пусто), injection в peer —
  bound-параметр (таблица жива);
- **retention**: удаление старого при сохранении свежего, батчи, clamp
  retention_days;
- **отказоустойчивость**: повреждённая net-схема отключает только net-операции
  без quarantine файла; ошибка записи → `None` без исключения;
- **конкурентность (§11)**: 8 потоков × 5 записей — все 40 серий на месте,
  `PRAGMA integrity_check == ok`;
- **большая БД (§11)**: 1500 серий — агрегация без патологических затрат,
  `attempts_done==15000`, downsample ≤ max_points.

### `tests/unit/test_network_alerts.py` (net_ts_loss, §8)

- incomplete-серия / не-числовой loss / отсутствие данных → `None`;
- complete-серия → float (включая 0.0 и 100.0);
- engine: loss=10.0 (1/10) никогда не открывает инцидент;
- loss=60.0 ≥ crit=50: первый образец не алертит (confirm=2), второй —
  CRITICAL; hysteresis 15.0 не спамит; 0.0 → recovery;
- loss=30.0 → WARNING после confirm=2.

### Gateway series (run_gateway_ping_series / summarize)

- выборка 10 попыток с per-attempt записью; clamp attempts 2–20;
- неуспешная попытка: rtt=NULL, error≠NULL; UNKNOWN не становится 0;
- недостаточная выборка (decided < min(5, planned)) → ok=None, incomplete;
- исключение run_cmd → ok=None "run error: {тип}";
- stop_reason при прерывании по wall-clock; complete=False;
- защита параллельного запуска (busy → UNKNOWN busy-summary).

## Проверки вне unit-тестов

- **миграция на копии production metrics.db** (docker, образ `mybot:8364549`,
  `--network none`): 12 таблиц до / 14 после; новые ровно
  `net_probe_attempts` + `net_probe_series`; 11 data-таблиц без изменения
  counts; integrity_check=ok до и после; запись/чтение/prune работают;
  тестовая серия удалена из копии. Результат: **MIGRATION VERIFIED**.
- **CI GitHub Actions**: run 48134812203, conclusion=success на точном SHA
  `83645491abf914d74053449eb3131929808d7464`.

## Ограничения тестирования (честно)

- реальные сетевые сбои на production не создавались (запрет ТЗ);
  моделируются fake targets / mock subprocess / контролируемые данные;
- проверка Telegram-UI кнопок истории — на уровне unit-рендеров;
  полное интерактивное прохождение меню в production остаётся за владельцем.