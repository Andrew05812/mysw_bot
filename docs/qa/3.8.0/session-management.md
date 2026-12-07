# Сессии 3.8.0

## Модель

- Серверные сессии в `auth_sessions` (БД, переживают рестарт контейнера).
- Сессия создаётся только после успешной проверки пароля
  (`create_session` при `verify_password == True`).
- Идентификатор сессии — случайный токен (не выводится пользователю,
  используется внутри `user_is_authenticated` через user_id + freshness).

## Параметры (настраиваемы, bounds фиксированы)

| Параметр | Дефолт | Диапазон |
|---|---|---|
| `session_idle_timeout` | 28800 c (8 ч) | 300–604800 |
| `session_max_age` | 604800 c (7 дней) | 3600–2592000 |

Сессия неактивна, если `now > expires_at` (hard cap) или
`now - last_seen > idle_timeout`. `last_seen` обновляется при каждом
успешном взаимодействии (проверка `user_is_authenticated`).

## Жизненный цикл

```
verify_password ok → create_session (expires_at = now + session_max_age,
                     idle_timeout = cfg)
любое действие      → last_seen = now
проверка доступа   → активна?  да → доступ
                        нет → отказ (нужен повторный ввод пароля)
revoke_session      → revoked=1, revoked_at=now (немедленно)
revoke_all_sessions → все сессии user_id отозваны
```

## Управление (Security Center → Sessions)

- Список сессий: активные и отозванные, с временами.
- Revoke одной сессии (`sec:srev_<id>`) и всех сессий аккаунта
  (`sec:arev_<uid>`) — с аудитом.
- Отзыв мгновенный: следующая проверка читает БД, in-memory кэша нет.

## Гарантии и ограничения

- Параллельные входы с одного аккаунта допустимы (по одной активной сессии
  на user_id в реализации — `get_active_session` возвращает первую
  валидную; повторный вход обновляет/создаёт сессию).
- Смена пароля НЕ отзывает сессии автоматически — см.
  `known-limitations.md` и `authentication.md`.
- Prune (`SecurityStore.prune`) чистит истёкшие сессии и старые записи
  попыток/аудита по `history_retention_days`.