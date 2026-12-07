# Архитектура 3.8.0

## Модули

```
bot.py               — точка входа, wiring auth/outbox/alerts, sec:* диспетчер
security_store.py    — durable security-хранилище (SQLite, metrics.db)
security_ui.py       — клавиатуры/экраны Security Center (чистые данные)
menu_ui.py           — главное меню (кнопка Security Center)
alert_engine.py      — пороговые правила с фазами и cooldown
network_collector.py — сбор сетевых метрик, snapshot-сверка
network_diagnostics.py — TCP/HTTPS(fазовые)/DNS пробы
network_config.py    — конфиг проб, включая tailscale_gateway (mysw-gw)
network_alerts.py    — триггеры алертов из результатов проб
metrics_store.py     — существующее metrics-хранилище (WAL)
```

## Ключевые решения

### 1. Одна БД — metrics.db (§5 спеки)

`SecurityStore` открывается поверх того же `/app/data/metrics.db`, что и
`MetricsStore` ( WAL-режим, отдельные соединения). Новая БД не создавалась.
Схемы идемпотентны (`CREATE TABLE IF NOT EXISTS`), миграция = bootstrap при
старте.

### 2. Fail-closed аутентификация

`user_is_admin(uid)` → `SecurityStore.user_is_authenticated(uid)`:
активная сессия в БД. Любая ошибка хранилища → `False`. In-memory fallback'а
нет. Состояния блокировок и сессии переживают рестарт контейнера.

### 3. Durable outbox (§7)

`send_alerts()` сначала пишет событие в `notification_outbox` (+ строки
`notification_deliveries` на получателя), потом attempting delivery.
Планировщик `outbox_dispatch_job` (каждые 30 c) подхватывает Due-события.
Состояние SENDING, оставшееся после краша, пере-кламится через
`SENDING_STALE_SECONDS=300`.

### 4. Права — только backend

UI-кнопки скрываются для не-админов, но каждая критическая операция
(смена пароля, revoke сессий, блокировка аккаунта, правка лимитов, retry
DLQ) повторно проверяет `user_is_authenticated` + членство в authorized
accounts внутри обработчика `sec:*`/`admin` в bot.py. «Скрытие кнопок не
считается защитой» — выполнено.

### 5. ADMIN_IDS не обязателен (§3)

`ADMIN_IDS` не читается кодом 3.8.0 как условие доступа. Production
запущен с пустым `ADMIN_IDS`; админ-доступ = успешная проверка пароля +
живая сессия. ID пользователей не зашиты в код.

### 6. Поток аутентификации

```
/start (любой Telegram ID)
  → store.has_password()?  нет → сообщение «пароль не задан владельцем»
  → check_block(uid)?  заблокирован → отказ с retry_after
  → глобальный rate limit (global_max_attempts / window)
  → challenge: uid → TTL(password_prompt_timeout, по умолчанию 120 c)
  → пользователь присылает пароль
      verify_password → scrypt compare (constant-time)
        успех: log_attempt(ok) + create_session + доступ админа
        провал: register_failure (streak, прогрессивная блокировка)
                + log_attempt(bad_password)
```

Пароль не сохраняется, не логируется, не попадает в `user_data` — только
сравнение. Текст ошибки не раскрает, был ли логин верен.

## Данные и персистентность

| Что | Где | Переживает рестарт |
|---|---|---|
| Хеш пароля | `password_credentials` | да |
| Сессии | `auth_sessions` | да |
| Блокировки | `auth_guards` | да |
| Очередь уведомлений | `notification_outbox` | да |
| Настройки лимитов | `security_settings` | да |
| Аудит/история попыток | `security_audit_log`, `auth_attempts` | да |

Container mount: `/home/adelf/.local/share/mybot/data → /app/data`.