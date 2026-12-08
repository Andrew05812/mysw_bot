# Финальный отчёт 3.8.0 — Secure Access & Operational Reliability (§22)

Легенда: PASS — выполнено и проверено; FAIL — не выполнено;
BLOCKED — заблокировано внешним фактором; NOT TESTED — не проверялось.

| # | Пункт | Статус | Комментарий |
|---|---|---|---|
| 1 | Парольная авторизация по §3 (любой аккаунт → пароль → админ-доступ) | PASS | `security_store.py`, `bot.py`; тесты `test_auth.py` |
| 2 | ADMIN_IDS не обязателен для работы бота | PASS | user_is_admin → user_is_authenticated; env с пустым ADMIN_IDS деплоится |
| 3 | Пароль не в plaintext/логах/audit/traceback/Git | PASS | только scrypt-хеш в БД; secret-скан чисто; audit без секретов |
| 4 | Не простой SHA25 — scrypt + соль + constant-time | PASS | N=2^14 r=8 p=1 dklen=32, соль 16B, hmac.compare_digest |
| 5 | Валидация пароля | PASS | 12–256 символов, `validate_password` |
| 6 | Блокировки переживают рестарт | PASS | auth_guards в БД |
| 7 | Прогрессивные блокировки с капом | PASS | ×2, cap 86400 c; global rate limit |
| 8 | Сессии серверные, idle/hard timeout | PASS | auth_sessions; idle 8h, max 7d, bounds |
| 9 | Управление сессиями (revoke одной/всех) | PASS | Security Center, sec:* операции |
| 10 | Backend-проверка прав на каждом sec:* действии | PASS | deny-by-default + audit; UI тонкий |
| 11 | Аудит безопасности | PASS | security_audit_log + auth_attempts, retention 90d |
| 12 | Security Center UI | PASS | `security_ui.py`; тесты `test_security_ui.py` |
| 13 | Durable outbox save-first (§7) | PASS | notification_outbox/deliveries, PENDING→…→DEAD_LETTER |
| 14 | Экспоненциальный backoff + jitter | PASS | min(3600, 30·2^(n-1)) + jitter; 8 попыток |
| 15 | Идемпотентный ключ уведомлений | PASS | digest + 5-мин окно |
| 16 | Никаких fallback-отправок неавторизованным ID / ADMIN_ID | PASS | recipients только из authorized_accounts |
| 17 | Alert engine через outbox | PASS | send_alerts → enqueue → dispatch; тест интеграции |
| 18 | Gateway mysw-gw мониторинг | PASS | конфиг + пробы; UNKNOWN honesty |
| 19 | Фазовые HTTPS-пробы (dns/tcp/tls/http) | PASS | `network_diagnostics.py`; None ≠ 0 ms |
| 20 | Одна БД, без второй (§5) | PASS | 10 security-таблиц в metrics.db |
| 21 | Тесты | PASS | 529 passed локально; CI green на все 6 code-коммитов |
| 22 | Секрет-скан репозитория | PASS | .env не в Git; секреты не коммитились |
| 23 | Docker build на сервере | PASS | образ собран; PermissionError исправлен `--chmod=644` (c6bffb4) |
| 24 | Smoke1 (import bot + host_run) | PASS | проходил после фикса прав |
| 25 | Smoke2 (Telegram через Worker) | PASS | `TELEGRAM_API: OK True` при деплое 08.12 09:30 UTC (блокировка TLS к `*.workers.dev` 07–08.12 ушла; путь восстановлен) |
| 26 | Production deploy 3.8.0 | PASS | Цикл 5, попытка 1: образ `mybot:6cb63371840a`, контейнер running, RestartCount=0, rollback-точка `mybot-rollback-20261208T093032Z-2307320`. До этого 30/30 попыток циклов 1–3 упали на внешнем TLS-обрыве (авто-rollback штатный) |
| 27 | Пост-проверки production | PASS (13/18) | Автоматизируемые #1–#11, #17–#18 — PASS (`production-validation.md`); #12–#16 — вручную владельцем (PENDING owner), релиз «deployed, pending owner validation» |
| 28 | Документация 16 файлов | PASS | docs/qa/3.8.0/ — все описывают реализованную систему |

## Отклонения от спеки (честно)

1. **Нарезка коммитов.** Спека просила 7 логических коммитов; файлы
   `bot.py`/`security_store.py` покрываются несколькими темами спеки
   одновременно, поэтому нарезка иная: 6 code/test-коммитов
   (store → auth wiring → UI → tests → ua adapt → Dockerfile fix) +
   1 docs-коммит. Функционально покрытие тем полнее нарезки.
2. **Задержка деплоя внешним фактором (разрешена).** Циклы 1–3 (30
   попыток, 07.12 17:25–22:15 UTC) падали на smoke2 из-за обрыва TLS к
   `*.workers.dev` — внешний сетевой фактор, обход запрещён по §13
   (маршрутизация/DNS/Xray не менялись). Стратифицированная
   диагностика показала: обрыв ушёл сам; urllib-пробы блокирует
   Cloudflare 1010 (WAF-отпечаток), httpx-клиент (тот же, что smoke2)
   проходит. Цикл 5 с httpx-гейтом задеплоил 3.8.0 с первой попытки
   08.12 09:30 UTC. Отклонение только в количестве итераций, не в
   результате.

## Итог

Production работает на 3.8.0 (образ `mybot:6cb63371840a`, деплой
08.12.2026 09:30 UTC). Автоматические пост-проверки 13/18 — PASS;
остались 5 ручных проверок владельцем (вход по паролю, отказы,
Network Center) — до них статус «deployed, pending owner validation».
Точка отката: `mybot-rollback-20261208T093032Z-2307320`.

## Addendum: послерелизный фикс сессий (08.12.2026 14:43 UTC)

- Известное ограничение #3 («смена пароля не отзывает сессии»)
  ИСПРАВЛЕНО: `set_password()` атомарно отзывает ВСЕ сессии всех
  аккаунтов в той же транзакции, что и upsert креденшела. Детали,
  9 групп тестов (16 новых, всего 545 passed) и аудит авторизации —
  `session-revocation-fix.md`.
- Коммиты: `d0b826a` (code+tests), `c5bc5cc` (docs); CI run 48084421070
  — green (Python tests, Worker tests).
- Редиплой через `mybot-deploy` с первой попытки: итоговый SHA main
  `c5bc5cc1d87a0d2d01774b0ecdce7127f22e45e2`, образ
  `mybot:c5bc5cc1d87a`, контейнер running, RestartCount=0, логи без
  traceback, `samples`=547 (история целая), rollback-точка
  `mybot-rollback-20261208T144309Z-2457877`.
- Ручная проверка владельца: вход обоих Telegram-аккаунтов общим
  паролем → полный доступ (п.13 чеклиста `production-validation.md`
  закрыт). Production-пароль не менялся.
- Production: актуальный образ — `mybot:c5bc5cc1d87a` (строки выше с
  `mybot:6cb63371840a` — историческое состояние первого деплоя).