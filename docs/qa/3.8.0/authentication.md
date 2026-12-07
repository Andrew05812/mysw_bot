# Аутентификация 3.8.0

## Поток (§3 спеки)

Любой Telegram-аккаунт:

```
/start → «Введите пароль доступа» → пароль → verify → сессия → полный доступ
```

- ID пользователей не в коде; `ADMIN_IDS` не обязателен (production: пусто).
- `/start` сам по себе доступ НЕ выдаёт.
- Если пароль ещё не задан: бот работает, но отказывает в админ-доступе и
  один раз предупреждает владельца (env-пароль bootstrap'ится при старте).

## Валидация пароля (`validate_password`)

- Минимум 12 символов (`PASSWORD_MIN_LEN`), максимум 256.
- Проверяется при установке/смене; нарушение → отказ с причиной, в audit
  пишется `password_change fail policy` (без текста пароля).

## Хеширование

- **scrypt** (не SHA25): N=2^14, r=8, p=1, dklen=32, `salt_len`=16 байт
  индивидуальной соли наcredential, maxmem 256 MB.
- Параметры версионируются: хранятся в `password_credentials.params`
  (JSON), так что смена параметров не ломает старые хеши.
- Сравнение — constant-time (`hmac.compare_digest` в `verify_password`).
- Единственная запись credentials: `id=1 CHECK`. `set_password` ротирует
  хеш; `bootstrap_env_password` работает **только если таблица пуста**.

## Лимиты и блокировки (настраиваемы в Security Center, bounds фиксированы)

| Параметр | Дефолт | Диапазон |
|---|---|---|
| `max_attempts` | 5 | 3–20 |
| `block_seconds` (база) | 900 | 60–86400 |
| `block_factor` | 2.0 | 1.0–5.0 |
| `password_prompt_timeout` | 120 c | 30–600 |
| `global_max_attempts` / `global_window_seconds` | 30 / 60 | 5–200 / 10–3600 |

Прогрессивная блокировка: каждая неудача сверх `max_attempts` умножает
базовую блокировку на `block_factor`; кап `BLOCK_CAP_SECONDS`=86400 c.
Состояние (`auth_guards.fail_streak`, `blocked_until`) — в БД, переживает
рестарт. Успешный вход сбрасывает streak.

## Челлендж пароля

- In-memory TTL: uid → monotonic deadline (`password_prompt_timeout`);
  after expiry попытка пишется как `challenge_expired`. In-memory — OK:
  истечение челленджа не даёт доступа, а не отзывает его.
- Текст пароля не сохраняется: только результат (`ok` / `bad_password` /
  `blocked` / `challenge_expired`) в `auth_attempts`.

## Изменение пароля

Security Center → Change password (только аутентифицированный админ):
1. запрос текущего пароля → `verify_password` (иначе `password_change fail wrong current password`);
2. новый пароль → `validate_password` (policy) → не совпадает со старым →
   `set_password` (новая соль, ротация хеша) → audit `password_change ok`.

Старые сессии при смене пароля **не** отзываются автоматически —
отзыв вручную через Security Center → Sessions → Revoke all. Это
задокументированное поведение (см. `known-limitations.md`).

## Поведение при ошибках хранилища

Любое исключение SecurityStore в пути проверки → отказ (`False`).
Fail-closed; деградации в «пустите всех» не существует.