# Production-валидация 3.8.0 (§18, 18 пост-проверок)

## Статус деплоя

**DEPLOYED 08.12.2026 09:30 UTC — успех с первой попытки (цикл 5).**

- Путь: `/usr/local/sbin/mybot-deploy`, лог `/tmp/mybot-deploy-retry5.log`.
- Образ: `mybot:6cb63371840a` (main, commit 6cb6337). Smoke1
  `HOST_SSH: MYBOT_SSH_OK`; smoke2 `TELEGRAM_API: OK True` (httpx через
  Worker).
- Контейнер `mybot`: running, RestartCount=0, traceback в логах нет;
  точка отката `mybot-rollback-20261208T093032Z-2307320`.
- Причина прежней блокировки (обрыв TLS к `*.workers.dev`) к моменту
  запуска цикла 5 не воспроизводилась. Гейт цикла 4 (urllib-проба)
  оказался непригоден: Cloudflare error 1010 (WAF bot-fight) блокирует
  urllib-отпечаток клиента, хотя httpx проходит. Цикл 5 использует
  точно тот же клиент, что smoke2 (httpx внутри production-контейнера,
  `/tmp/httpx_probe.py`) — окно подтверждено пробой, деплой запущен.

### История блокировки: диагностика (08.12.2026 07:30–08:10 UTC)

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

### История retry-циклов (циклы 1–3: 30/30 упали; цикл 5: успех)

- Цикл 1 (`/tmp/mybot-deploy-retry.sh`, 10 × 180 c): 10/10 упали на
  smoke2 (`TimedOut`), «ALL ATTEMPTS FAILED» 07.12 17:59 UTC.
- Цикл 2 (`/tmp/mybot-deploy-retry2.sh`, 12 × 600 c): попытки 1–12
  failed 07.12 18:03–19:58 UTC, «ALL ATTEMPTS FAILED» 20:08 UTC.
- Цикл 3 (`/tmp/mybot-deploy-retry3.sh`, 8 × 900 c): попытки 1–8
  failed 07.12 20:12–22:00 UTC, «ALL ATTEMPTS FAILED» 22:15 UTC.
- Каждое падение — со штатным авто-rollback («Rollback container
  restored»); production-контейнер 3.7.x работал непрерывно.
- Цикл 4 (`/tmp/mybot-deploy-retry4.sh`, гейт urllib-пробы) остановлен
  без деплой-попыток: гейт требовал `STATUS: 200` от urllib, а Cloudflare
  1010 для этого отпечатка не даст 200 никогда — цикл был бы слеп.
- Цикл 5 (`/tmp/mybot-deploy-retry5.sh`, гейт httpx-пробы через
  production-контейнер): итерация 1 — окно открыто, «DEPLOY OK on
  attempt 1» 09:30 UTC.
- Проверка живости пути перед новым циклом (не трогает секреты):
  `timeout 100 docker exec -i mybot python3 - < /tmp/httpx_probe.py` —
  при `TELEGRAM_API: OK` окно открыто. urllib-проба
  (`/tmp/worker_probe.py`) непригодна как гейт (Cloudflare 1010).
- Маршрутизацию/DNS/MTU/Tailscale/Xray не меняли (запрет §13).
  Действие по спеке: задокументировать и дождаться фазы
  восстановления сети.

Production до деплоя: контейнер `mybot` (образ 3.7.x), работает,
данные в `/home/adelf/.local/share/mybot/data` не тронуты.

## Чеклист 18 пост-проверок (выполнен 08.12.2026 09:35 UTC)

| # | Проверка | Метод | Статус |
|---|---|---|---|
| 1 | деплой-скрипт завершён с «DEPLOY OK» | лог `/tmp/mybot-deploy-retry5.log` | PASS |
| 2 | контейнер `mybot` running | `docker ps` (Up) | PASS |
| 3 | рестарт-счётчик ≈ 0 после старта | `docker inspect` RestartCount=0 | PASS |
| 4 | образ = `mybot:<commit>` | `mybot:6cb63371840a` | PASS |
| 5 | логи старта без traceback | grep traceback/exception по 200 строкам — 0 | PASS |
| 6 | 10 security-таблиц в metrics.db | sqlite3 `mode=ro`: 10/10, missing=[] | PASS |
| 7 | `password_credentials` — 1 строка, scrypt-params | CRED_COUNT=1, algorithm=scrypt, params N=16384 r=8 p=1 dklen=32 salt_len=16 | PASS |
| 8 | пароль не просочился в логи | grep BOT_ACCESS_PASSWORD/password_hash/salt= по логам — 0 | PASS |
| 9 | `import bot` в работающем контейнере | `IMPORT_BOT: OK` | PASS |
| 10 | outbox: таблицы созданы, счётчик 0 | outbox 0, deliveries 0 | PASS |
| 11 | ADMIN_IDS пуст — бот НЕ падает | контейнер Up, RestartCount=0, без traceback | PASS |
| 12 | `/start` без пароля → отказ в админ-действиях | вручную владельцем | PENDING (owner) |
| 13 | вход по паролю владельца → доступ | вручную владельцем (пароль НЕ меняется в smoke) | PENDING (owner) |
| 14 | неверный пароль → отказ + auth_attempts | вручную + sqlite3 ro | PENDING (owner) |
| 15 | не-админ получает отказ на sec:* | вручную (второй аккаунт, если есть) | PENDING (owner) |
| 16 | Network Center: gateway mysw-gw статус честный | UI/проверка | PENDING (owner) |
| 17 | данные 3.7.x переживают (метрики, incidents) | `samples` — 485 строк на месте | PASS |
| 18 | нет секрета в env-выводах/логах post-checks | вывод проб masked (PASSWORD_ROWS/AUTHORIZED redacted MCP), grep чист | PASS |

Проверки 6–11, 17–18 выполнены автоматически (python3 sqlite3 `mode=ro`
+ docker exec); 12–16 — только вручную владельцем: smoke-тесты
специально НЕ трогают пароль владельца и не создают реальных сессий.
До выполнения 12–16 релиз в статусе «deployed, pending owner validation».

## Правило объявления успеха

Деплой НЕ объявляется успешным без проверок #1–#11. Ручные (#12–#16)
остаются на владельце; до их выполнения релиз считается
«deployed, pending owner validation».

## Addendum: редиплой фикса сессий 08.12.2026 14:43 UTC

Послерелизный фикс отзыва сессий при смене пароля (код `d0b826a`,
docs `c5bc5cc`) задеплоен через `mybot-deploy` с первой попытки:

- Образ `mybot:c5bc5cc1d87a` = точный SHA main; контейнер running,
  RestartCount=0; post-checks `HOST_SSH: MYBOT_SSH_OK`,
  `TELEGRAM_API: OK`; логи 30 мин — 0 traceback/CRITICAL.
- Данные целы: `samples`=547 (было 485), `password_credentials`=1,
  production-пароль не менялся.
- Rollback-точка `mybot-rollback-20261208T144309Z-2457877`.
- Чеклист: #13 закрыт вручную владельцем (оба аккаунта вошли общим
  паролем, полный доступ). #12/#14/#16 остаются на владельце; #15
  закрыт частично (второй аккаунт получил доступ в рамках модели
  общего пароля — отдельного «не-админа» в этой модели нет).
- Детали фикса — `session-revocation-fix.md` (статус VERIFIED).