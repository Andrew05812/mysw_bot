# Фикс: отзыв сессий при смене пароля (3.8.0, закрывает known-limitations п.3)

## Проблема

`SecurityStore.set_password()` ротировал креденшел, но `auth_sessions`
оставались валидными: старый пароль уже не проходил проверку, однако все
ранее выданные сессии (включая сессию инициатора) продолжали давать полный
доступ до истечения idle/hard timeout или ручного revoke. Задокументировано
в `known-limitations.md` п.3 как «осознанное ограничение».

## Решение

Отзыв выполняется внутри `set_password()` **в той же транзакции**, что и
upsert креденшела (`security_store.py`, `_txn` contextmanager:
единственное соединение, commit/rollback на выходе):

```sql
UPDATE auth_sessions SET revoked=1, revoked_at=? WHERE revoked=0
```

Свойства:

- Атомарность: нет окна «новый пароль уже действует, старые сессии живы»
  и нет частично ротированного состояния при сбое (rollback откатывает и
  upsert, и revoke).
- Охват: все Telegram-аккаунты, не только инициатор; текущая сессия
  инициатора тоже отзывается — требуется повторный вход через /start.
- В audit пишется `password_change` с `detail=sessions_revoked=<N>` —
  только счётчик, без парольных материалов.
- `bootstrap_env_password()` вызывает `set_password()` только при первом
  старте (креденшела нет → сессий нет) — revoke является safe no-op и
  существующий production-пароль не затрагивает.
- Обходов нет: `user_is_admin()` читает store на каждый вызов
  (fail-closed, in-memory кэша авторизации не существует), `_AUTH_CHALLENGES`
  — только таймеры pending-challenge и доступа не дают.
- После перезапуска контейнера отозванные сессии не восстанавливаются:
  `revoked=1` персистентен в БД.

## Изменения в bot.py

Успешная смена пароля (Security Center, шаг "new"):

- `context.user_data.clear()` + `_AUTH_CHALLENGES.pop(uid)` — у инициатора
  не остаётся полу-активного состояния диалогов;
- ответ больше не обещает «без перезапуска» и не возвращает в главное
  меню: «✅ Пароль изменён. Все сессии отозваны — повторный вход
  необходим на всех устройствах, включая это (/start).»

## Тесты

`tests/unit/test_password_rotation.py` — 16 тестов, 9 групп по спеке:

1. смена пароля отзывает все активные сессии (`test_all_active_sessions_revoked`);
2. старые сессии не дают доступ (`test_old_sessions_grant_no_access`);
3. старый пароль не проходит (`test_old_password_invalid_new_password_valid`);
4. новый пароль проходит (там же);
5. все аккаунты должны перепройти авторизацию (`test_all_accounts_must_reauthenticate_with_new_password`, `test_revocation_covers_every_account_not_only_initiator`);
6. поведение переживает рестарт (`TestRestartPersistence` — новый SecurityStore на том же файле);
7. сбой транзакции не оставляет частичного состояния (`TestTransactionAtomicity` — симулированный обрыв между upsert и revoke, откат + повторная попытка);
8. параллельная смена пароля и проверки сессии не создают обход (`TestConcurrency` — поток-ридер против ротатора, ни одной аутентифицированной сессии после завершения);
9. пароли/хеши/соли не попадают в логи и audit (`TestNoSecretsInLogs`, caplog + audit_history).

Дополнительно: невалидный пароль не отзывает сессии; повторные ротации
сохраняют инвариант; bootstrap остаётся no-op.

Полный набор: **545 passed** (529 база 3.8.0 + 16 новых), `import bot`
без циклов, схема БД не менялась (старая БД совместима — фикс использует
существующие колонки `revoked`/`revoked_at`).

## Аудит авторизации (по запросу релиза)

- Единый backend-авторитет: `user_is_authenticated` (blocked-флаг +
  `get_active_session`), 31 call-site в bot.py, кэшей нет.
- `AUTHENTICATED_USERS` в коде не существует (упоминание только в комментарии).
- `/start` прав не выдаёт: сессия создаётся только после верного пароля
  (`log_attempt(ok)` → `create_session`), пустой `ADMIN_IDS` не блокирует.
- Перебор: прогрессивные блокировки auth_guards + global rate limit (БД,
  переживают рестарт).
- In-memory TTL челленджа — только сброс ожидания ввода, доступа не даёт.

## Production-деплой

Статус: **VERIFIED** (08.12.2026 14:43 UTC).

- Деплой через `/usr/local/sbin/mybot-deploy` (systemd `mybot-deploy.service`),
  с первой попытки после httpx-гейта (`TELEGRAM_API: OK True`).
- Итоговый SHA main: `c5bc5cc1d87a0d2d01774b0ecdce7127f22e45e2`;
  образ `mybot:c5bc5cc1d87a` = точный SHA проверенного main (code-коммит
  `d0b826a`, поверх него docs-коммит `c5bc5cc`).
- Контейнер `mybot`: running, RestartCount=0; post-checks
  `HOST_SSH: MYBOT_SSH_OK`, `TELEGRAM_API: OK`; логи 30 мин — 0
  traceback/CRITICAL, «🚀 Бот запущен!».
- Фикс в production-коде подтверждён: `security_store.py` содержит
  revoke-операцию (`sessions_revoked`), `bot.py:5912` — исправленный
  User-Agent Worker-заголовков (`mysw-telegram-bot/1.0`).
- Данные сохранены: `samples` = 547 строк (до деплоя было 485 — история
  мониторинга только растёт), `password_credentials` = 1 строка
  (production-пароль не менялся).
- Rollback-точка: `mybot-rollback-20261208T144309Z-2457877` ( exited,
  предыдущая версия a8c6a30); retention keep 3.
- Production-пароль в smoke-тестах не использовался и не менялся.
- Модель доступа подтверждена владельцем вручную: оба Telegram-аккаунта
  вошли общим паролем и получили полный доступ (до деплоя фикса).