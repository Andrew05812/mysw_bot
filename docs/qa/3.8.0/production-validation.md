# Production-валидация 3.8.0 (§18, 18 пост-проверок)

## Статус деплоя

**BLOCKED (внешний фактор, подтверждена диагностика 08.12.2026).**
Деплой 3.8.0 через `/usr/local/sbin/mybot-deploy` блокируется
внешним вмешательством на пути к Telegram; код и образ не при чём.

### Диагностика причины (08.12.2026 07:30–08:10 UTC)

Стратификация проб с GMKtec (masked-проба Worker без раскрытия
секретов, `/tmp/worker_probe.py`; curl-сравнение):

| Цель | Результат |
|---|---|
| github.com, 1.1.1.1, www/api.cloudflare.com | TLS 200 — интернет исправен |
| `api.telegram.org` DNS | резолвится (149.154.166.110) |
| `api.telegram.org` TCP → IP | TimeoutError — прямой путь к Telegram заблокирован |
| Worker `tg-bot-api-proxy...workers.dev` TCP | open ~173 ms |
| Worker TLS-handshake | **обрывается после ~15 с**: `SSL_ERROR_SYSCALL` (curl) / `UNEXPECTED_EOF_WHILE_READING` (python) — именно это валит smoke2 |
| `example.workers.dev` | обрыв мгновенно (000, ~0.1 c) — блокировка по SNI `*.workers.dev` |
| apex `workers.dev` | 07.12 вечер: 301 за 0.2 с; 08.12 утро: обрыв 15.2 с — вмешательство адресное и интермиттентное |

Вывод: прямой путь к Telegram IP заблокирован, а TLS к Worker-хостам
`*.workers.dev` обрывается (SNI-уровень). Общий интернет при этом
работает. Production-бот 3.7.x в тех же окнах теряет polling
(`watchdog: polling_unavailable`) и периодически восстанавливается
(окна ~12–85 мин) — деплой возможен в фазы доступности.

### История retry-циклов (исчерпано 30/30 попыток)

- Цикл 1 (`/tmp/mybot-deploy-retry.sh`, 10 × 180 c): 10/10 упали на
  smoke2 (`TimedOut`), «ALL ATTEMPTS FAILED» 07.12 17:59 UTC.
- Цикл 2 (`/tmp/mybot-deploy-retry2.sh`, 12 × 600 c): попытки 1–12
  failed 07.12 18:03–19:58 UTC, «ALL ATTEMPTS FAILED» 20:08 UTC.
- Цикл 3 (`/tmp/mybot-deploy-retry3.sh`, 8 × 900 c): попытки 1–8
  failed 07.12 20:12–22:00 UTC, «ALL ATTEMPTS FAILED» 22:15 UTC.
- Каждое падение — со штатным авто-rollback («Rollback container
  restored»); production-контейнер 3.7.x работал непрерывно.
- Маркеры будущего цикла: «DEPLOY OK on attempt N» /
  «ALL ATTEMPTS FAILED». После успеха — выполнять чеклист ниже.
- Проверка живости пути перед запуском цикла (не трогает секреты):
  `python3 /tmp/worker_probe.py` — при `STATUS: 200` окно открыто.
- Маршрутизацию/DNS/MTU/Tailscale/Xray не меняли (запрет §13).
  Действие по спеке: задокументировать и дождаться фазы
  восстановления сети.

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