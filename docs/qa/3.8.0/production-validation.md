# Production-валидация 3.8.0 (§18, 18 пост-проверок)

## Статус деплоя

**BLOCKED (внешний фактор).** Деплой 3.8.0 через
`/usr/local/sbin/mybot-deploy` заблокирован интермиттентной
недостижимостью Telegram API с сети сервера:

- `api.telegram.org:443` → `errno 101 Network is unreachable`
  (повторно проверено 07.12.2026 17:30–17:40 UTC).
- Фазы «recovered/unavailable» циклами ~48 мин (наблюдение релиза).
- Цикл 1 (`/tmp/mybot-deploy-retry.sh`, 10 попыток × 180 c,
  лог `/tmp/mybot-deploy-retry.log`): 10/10 упали на smoke2
  (`TimedOut`), исход «ALL ATTEMPTS FAILED» 07.12.2026 17:59 UTC.
  Каждый падение — со штатным авто-rollback («Rollback container
  restored»); production-контейнер 3.7.x работал непрерывно.
- Цикл 2 (`/tmp/mybot-deploy-retry2.sh`, 12 попыток × 600 c ≈ 2.2 ч,
  лог `/tmp/mybot-deploy-retry2.log`) запущен после цикла 1 и
  покрывает несколько полных фаз ~48 мин. Маркеры исхода:
  «DEPLOY OK on attempt N» / «ALL ATTEMPTS FAILED».
  После успеха — выполнять чеклист ниже.
- Маршрутизацию/DNS/MTU/Tailscale не меняли (запрет §13). Действие по
  спеке: задокументировать и дождаться фазы восстановления сети.

Production до деплоя: контейнер `mybot` (образ 3.7.x), работает,
данные в `/home/adelf/.local/share/mybot/data` не тронуты.

## Чеклист 18 пост-проверок (выполнить после успешного деплоя)

| # | Проверка | Метод | Статус |
|---|---|---|---|
| 1 | деплой-скрипт завершён с «DEPLOY OK» | лог | PENDING |
| 2 | контейнер `mybot` running | `docker ps` | PENDING |
| 3 | рестарт-счётчик ≈ 0 после старта | `docker inspect` | PENDING |
| 4 | образ = `mybot:<commit>` | `docker ps`/inspect | PENDING |
| 5 | логи старта без traceback | `docker logs --tail 100` | PENDING |
| 6 | 10 security-таблиц в metrics.db | `docker exec python3` sqlite3 `mode=ro` | PENDING |
| 7 | `password_credentials` — 1 строка, scrypt-params | тот же вызов | PENDING |
| 8 | пароль не просочился в логи | grep по `docker logs` (паттерны BOT_ACCESS_PASSWORD/пароль) | PENDING |
| 9 | `import bot` в работающем контейнере | `docker exec python3 -c "import bot"` | PENDING |
| 10 | outbox: таблицы созданы, счётчик 0 | sqlite3 mode=ro | PENDING |
| 11 | ADMIN_IDS пуст — бот НЕ падает | логи старта | PENDING |
| 12 | `/start` без пароля → отказ в админ-действиях | вручную владельцем | PENDING |
| 13 | вход по паролю владельца → доступ | вручную владельцем (пароль НЕ меняется в smoke) | PENDING |
| 14 | неверный пароль → отказ + auth_attempts | вручную + sqlite3 ro | PENDING |
| 15 | не-админ получает отказ на sec:* | вручную (второй аккаунт, если есть) | PENDING |
| 16 | Network Center: gateway mysw-gw статус честный | UI/проверка | PENDING |
| 17 | данные 3.7.x переживают (метрики, incidents) | sqlite3 ro: старые таблицы на месте | PENDING |
| 18 | нет секрета в env-выводах/логах post-checks | проверка вывода | PENDING |

Проверки 6–11, 17 автоматизируемые (одна python3-команда в контейнере);
12–16 — только вручную владельцем: smoke-тесты специально НЕ трогают
пароль владельца и не создают реальных сессий.

## Правило объявления успеха

Деплой НЕ объявляется успешным без проверок #1–#11. Ручные (#12–#16)
остаются на владельце; до их выполнения релиз считается
«deployed, pending owner validation».