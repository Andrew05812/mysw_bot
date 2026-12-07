# mysw_bot 3.8.0 — Secure Access & Operational Reliability

Документация релиза 3.8.0. Описывает **реализованную** систему (не желаемую);
расхождения и ограничения зафиксированы в `known-limitations.md`.

## Состав релиза

1. **Persistent password authentication** — общий пароль доступа, хешируемый
   scrypt; любой Telegram-аккаунт может запросить пароль, админ-доступ
   выдаётся только после успешной проверки (`authentication.md`).
2. **Security store** в существующем `metrics.db` (без второй БД):
   10 таблиц — учётные данные, сессии, попытки, блокировки, аудит,
   durable outbox уведомлений (`database-migrations.md`).
3. **Security Center** — раздел управления: аккаунты, сессии, настройки
   лимитов, DLQ, журнал аудита; все критические действия проверяются
   на backend'е (`security-center.md`).
4. **Durable notification outbox** — «сначала сохранение, потом отправка»,
   состояния PENDING/SENDING/SENT/RETRY/FAILED/DEAD_LETTER, exponential
   backoff + jitter, идемпотентность (`notification-delivery.md`).
5. **Сетевая диагностика** — фазовые HTTPS-пробы (DNS/TCP/TLS/HTTP),
   мониторинг Tailscale gateway `mysw-gw`, правило «UNKNOWN остаётся
   UNKNOWN» (`network-diagnostics.md`).
6. **Alert engine** — пороговые правила с фазами, cooldown и доставкой
   через outbox (`alert-engine.md`).

## Документы

| Файл | Тема |
|---|---|
| `architecture.md` | архитектура модулей 3.8.0 |
| `security-model.md` | модель безопасности и угроз |
| `authentication.md` | парольная аутентификация: поток, хеширование, лимиты |
| `security-center.md` | экраны Security Center и backend-проверки прав |
| `session-management.md` | сессии: создание, истечение, отзыв |
| `authentication-audit.md` | журнал попыток и аудита, что именно логируется |
| `notification-delivery.md` | durable outbox: состояния, ретраи, DLQ |
| `network-diagnostics.md` | пробы, фазы, gateway monitoring |
| `alert-engine.md` | правила, уровни, cooldown |
| `database-migrations.md` | схема security-таблиц в metrics.db |
| `deployment-rollback.md` | mybot-deploy, smoke-проверки, rollback |
| `qa-report.md` | тесты, CI, результаты прогонов |
| `production-validation.md` | пост-проверки production после деплоя |
| `known-limitations.md` | известные ограничения и инциденты релиза |
| `final-report.md` | итоговый отчёт (28 пунктов, честные статусы) |

## Секреты

Ни один документ не содержит паролей, хешей, токенов, ключей или
реальных пользовательских данных. Production-пароль владельца задаётся
через env `BOT_ACCESS_PASSWORD` и в Git не попадает.