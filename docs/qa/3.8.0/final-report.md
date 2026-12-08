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
| 25 | Smoke2 (Telegram через Worker) | BLOCKED | TLS-handshake к `*.workers.dev` обрывается после ~15 с (SSL_ERROR_SYSCALL) + прямой TCP к Telegram IP блокируется; диагностика 08.12 — не баг кода |
| 26 | Production deploy 3.8.0 | BLOCKED | 30/30 попыток трёх retry-циклов (07.12 17:25–22:15 UTC) упали на smoke2; авто-rollback штатный каждый раз; production работает на 3.7.x. Деплой повторится автоматически при фазе доступности Worker (проверка: `/tmp/worker_probe.py` → STATUS 200) |
| 27 | Пост-проверки production | NOT TESTED | чеклист 18 пунктов готов (`production-validation.md`), выполнение после деплоя |
| 28 | Документация 16 файлов | PASS | docs/qa/3.8.0/ — все описывают реализованную систему |

## Отклонения от спеки (честно)

1. **Нарезка коммитов.** Спека просила 7 логических коммитов; файлы
   `bot.py`/`security_store.py` покрываются несколькими темами спеки
   одновременно, поэтому нарезка иная: 6 code/test-коммитов
   (store → auth wiring → UI → tests → ua adapt → Dockerfile fix) +
   1 docs-коммит. Функционально покрытие тем полнее нарезки.
2. **Деплой не выполнен** (пункты 25–27): внешний сетевой фактор —
   блокировка TCP к Telegram IP и обрыв TLS к `*.workers.dev`
   (диагностика 08.12.2026), обход запрещён по §13 (маршрутизация/
   DNS/Xray). Действия предприняты: три retry-цикла (30 попыток с
   авто-rollback), стратифицированная диагностика, документирование.

## Итог

Код, тесты, CI, документация — завершены и проверены. Production-переход
на 3.8.0 отложен по инфраструктурной причине; процедура и чеклист готовы,
деплой повторяется без изменения кода: `setsid nohup /usr/local/sbin/mybot-deploy`
или новый запуск retry-цикла в фазу доступности Telegram API.