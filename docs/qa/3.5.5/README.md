# 3.5.5 QA — Bot (mysw_bot)

## Scope (бот-часть итерации 3.5.5)

- **P1** — деплой polling-наблюдаемости 3.5.4 (heartbeat `last_success`) на
  production через официальный `mybot-deploy`.
- **P2** — выбор срока паузы источника в боте (1ч/6ч/12ч/24ч/бессрочно),
  выравнивание с Mini App.
- **P3** — полный список источников (помимо топ-8): пагинация/сортировка/фильтр.

## Среды

- **Локально (dev-PC)**: `pytest` (unit + handler + UA/resilience). Polling-
  сценарии — только локально (fake transport / resilience), **без production-
  outage**.
- **Production (GMKtec K12, `mysw`)**: деплой через `/usr/local/sbin/mybot-deploy`
  (fast-forward, build, pre/post-checks, auto-rollback). Production-проверки —
  status, journal, heartbeat; TG-сессию и данные не трогал.

## P1 — деплой polling-наблюдаемости

- Механизм: `/usr/local/sbin/mybot-deploy` (репозиторий
  `/home/adelf/projects/bots/mybot`; **не** dev-репозиторий).
- Задеплоено: `4a1ff72 → b827590` (fast-forward, build, pre-checks SSH+Telegram,
  стоп старого → rename `mybot-rollback-20261204T043519Z-617940`, запуск нового,
  post-checks).
- **Подтверждено (production)**: образ `mybot:b827590b2d4b`, `status=running`,
  `restarts=0`; heartbeat `{polling:true, failures:0, last_success:<ts>,
  last_error:null}` — новое поле 3.5.4 `last_success` присутствует; heartbeat
  двигался (3 наблюдения за ~4 мин, интервал 60с).
- Rollback-контейнер сохранён. `tg-video.service` не трогался.
- Локальный polling/resilience: `tests/ua/test_resilience.py` (входит в 125/125).

## P2 — срок паузы источника в боте

- `tgv_source_set_paused(source_id, paused, until=None)`: `until=None` →
  бессрочно (`resume_at=NULL`), `until=<ts>` → временная. **Тот же SQL upsert**,
  что и `PauseStore` в Mini App: повторная пауза обновляет `resume_at`,
  `paused_at` не меняется.
- `TGV_PAUSE_DURATIONS = (1h,6h,12h,24h,♾️)` — те же сроки, что
  `_resume_ts` в Mini App (`app/api/ops.py`).
- ФLOW: «Пауза» → меню выбора срока → применить → подтверждение + refresh.
  `tgv_source_name` (JSON), `tgv_pause_duration_kb`, `tgv_pause_confirm_text`.
- Callback: `tgv_srp_{id}` (→ меню срока), `tgv_spd_{id}_{code}` (применить),
  `tgv_srr_{id}` (возобновить, идемпотентно).
- **Тесты**: `tests/unit/test_b8_source_pause.py` (+8: timed 24h, indefinite,
  совпадение сроков с Mini App, повторная пауза сохраняет paused_at, идемпотентный
  resume, форма меню, confirm-текст, имя источника). Handler (+2): полный P2-flow,
  reject некорректного callback.

## P3 — полный список источников

- `tgv_sources_all()`: **все** активные источники (имя/активность/очередь/пауза),
  один read-only запрос. SQL — **одна строка** (исправлен баг: раньше фрагменты
  формировали кортеж, а не строку — поймано SQL-верификацией на scratch DB).
- `tgv_sources_page()`: сортировка (активность/имя) + фильтр (все/активные/на
  паузе) + пагинация (**10/стр**). Не вываливает 100 источников в одно сообщение.
- Новый экран «📋 Все источники» (`tgv_sfl` / `tgv_sf_{sort}_{filt}_{page}`) +
  кнопка «📋 Все» в топ-8. Per-source пауза/resume в полном списке **перезапускает
  то же представление** (стр./сортировка/фильтр) после операции — не теряешь место
  (последнее представление по chat).
- Топ-8 сохранён как быстрый обзор (по активности за 7 дней).
- **Тесты**: `tests/unit/test_p3_sources_list.py` (15: tgv_sources_all, sort
  activity/name, filter all/act/pau, pagination 10/стр, clamp, empty, text,
  keyboard per-source actions + nav + toggles + truncation). Handler (+3):
  `tgv_sfl`, пагинация (стр. 2), fallback на некорректные параметры.

## Результаты

- `pytest` (mysw_bot): **125 passed** (97 baseline 3.5.4 → +8 P2 unit +2 P2
  handler +15 P3 unit +3 P3 handler = 125).
- `tgv_sources_all` SQL верифицирован на scratch DB: timed→paused, indef→paused,
  **expired→active** (истёкший срок = активный, как в приложении), done/queue
  счётчики корректны.

## GitHub

- Commit: `ae5db61` (P2 + P3, бот). Опубликован в `origin/main`.

## Ограничения / честное разграничение

- «Mini App → бот» (бот читает паузу, поставленную Mini App) подтверждён на
  уровне SQL (`tgv_sources_all` корректно читает timed/indef/expired); live E2E
  «бот пишет → Mini App читает» и «Mini App resume → очищается» сделан в
  `mymp4/docs/qa/3.5.5/` (общая таблица `source_pause`).
- Деплой production — подтверждён (heartbeat, status, образ). Поведение реального
  Telegram-клиента с новым меню паузы/полным списком — **не проверялось в реальном
  клиенте** (нужен реальный TG-чат админа); подтверждено на уровне handler-тестов
  + production-heartbeat.
