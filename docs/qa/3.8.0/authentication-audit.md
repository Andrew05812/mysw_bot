# Журнал безопасности и аудита 3.8.0

## Две таблицы

### `auth_attempts` — история попыток входа

Пишется `log_attempt(uid, success, reason, ...)`. Поля: `ts`, `user_id`,
`username`, `display_name`, `success`, `reason`, `attempt_no`.

Возможные `reason`: `ok`, `bad_password`, `blocked`, `challenge_expired`.

**Пароль не логируется ни при каком исходе.** Пишется только результат.

### `security_audit_log` — аудит действий

Пишется `audit(action, result, user_id, detail)` / `append_audit`.

Действия 3.8.0: `password_change` (ok/fail + причина policy/wrong-current),
`sec_center` (deny — попытка не-админа), `sec_revoke_sessions`, `sec_block`,
`sec_unblock`, `sec_notify_toggle`, `sec_setting`, `sec_test_send`,
`outbox_retry_dead` (retry DLQ), смена настроек.

`detail` — только идентификаторы и результаты (например `user=123 n=2`),
никогда секреты или тексты сообщений.

## Просмотр (Security Center)

- `sec:hist_all/ok/fail_<page>` — история попыток с пагинацией.
- Экран аудита — последние записи `security_audit_log`
  (`audit_history(limit, offset)`).

## Хранение и очистка

- Индексы: `idx_sec_audit_ts`, `idx_sec_audit_user(user_id, ts)`,
  `idx_auth_attempts_user(user_id, ts)`, `idx_auth_attempts_ts`.
- Retention: `history_retention_days` (дефолт 90, диапазон 7–365);
  `prune()` удаляет более старые записи attempts и audit.

## Что намеренно НЕ попадает в журнал

- Текст введённого пароля (ни успешного, ни ошибочного).
- Текст уведомлений и payload'ы outbox в журнале аудита.
- Исключения при доставке — только имя класса ошибки
  (`type(e).__name__`), без traceback с ID получателей.
- Соль/хеш пароля — только в `password_credentials`, не в аудите.

## Проверки

- Unit-тесты: записи создаются/фильтруются пагинацией; reason-коды;
  audit не содержит пароль после set/change/verify (secret-scan
  assertions в `tests/unit/test_security_store.py`,
  `tests/unit/test_auth.py`).