# Деплой и rollback 3.8.0 (§18)

## Единственный путь деплоя: `/usr/local/sbin/mybot-deploy`

Никаких ручных `docker build/run` поверх production. Скрипт (adelf:rwx,
запускается и через `systemctl start mybot-deploy`, и напрямую):

```
set -Eeuo pipefail
1.  dirty-tree check (незакоммиченные изменения → stop)
2.  branch == main check
3.  git fetch --prune + merge --ff-only origin/main
4.  IMAGE=mybot:${TARGET:0:12}; docker build
5.  smoke1: docker run --rm — import bot + host_run("echo MYBOT_SSH_OK")
6.  smoke2: Telegram через Worker (get_me, connect 15s / read 40s,
    X-Worker-Api-Key из env) → print TELEGRAM_API: OK
7.  rollback-подготовка: старый контейнер → mybot-rollback-<UTC>-<pid>,
    docker update --restart=no, stop, rename
8.  docker run новый контейнер (те же env/mounts/network_mode=host)
9.  sleep 15 + status checks + post-checks (docker exec import bot и др.)
ошибка на любом шаге → автоматический откат:
    «Rollback container restored» (старый контейнер возвращается)
```

## Особенности 3.8.0

- **ADMIN_IDS не блокирует деплой** (§18): скрипт не проверяет наличие
  ADMIN_IDS; production env с пустым `ADMIN_IDS` деплоится штатно.
- Пароль доступа: env `BOT_ACCESS_PASSWORD` bootstrap'ится в scrypt-хеш
  при первом старте; деплой его не меняет и не логирует. Smoke-тесты НЕ
  трогают пароль владельца.
- `COPY --chmod=644 *.py` в Dockerfile — защита от UMask=0077
  деплой-сервиса (инцидент релиза, см. ниже и `known-limitations.md`).

## Инциденты релиза 3.8.0 (документировано честно)

1. **PermissionError в smoke1** (первая попытка): checkout на сервере
   живёт под `UMask=0077` (mybot-deploy.service), git создал файлы
   600/root, COPY запёк их в образ, контейнерный user 1000 не мог читать
   `/app/bot.py`. Автоrollback сработал штатно. Фикс: `--chmod=644`
   (commit c6bffb4) + нормализация прав рабочего дерева.
2. **Dirty tree после ручного chmod**: `git checkout -- .` вернул дерево
   к индексу (core.fileMode=true; bot.py 755, остальные 644).
3. **TimedOut в smoke2** (разрешён): не баг кода. Диагностика
   08.12.2026: блокировка TCP к Telegram IP + обрыв TLS-handshake к
   `*.workers.dev` после ~15 с (SSL_ERROR_SYSCALL) при исправном общем
   интернете. Меры: три retry-цикла (30 попыток, 07.12 17:25–22:15 UTC,
   каждый раз штатный авто-rollback). К 08.12 09:30 UTC путь
   восстановился; цикл 5 (гейт httpx-пробой через production-контейнер)
   задеплоил 3.8.0 с первой попытки. Урок: urllib-пробы блокирует
   Cloudflare 1010 — гейт цикла должен повторять клиент smoke2 (httpx):
   `timeout 100 docker exec -i mybot python3 - < /tmp/httpx_probe.py`
   (ожидание `TELEGRAM_API: OK`). Итог и таблица проб —
   в `production-validation.md`.

## Rollback

- Автоматический: при любом сбое скрипт сам возвращает
  `mybot-rollback-*` контейнер (проверено на инцидентах 1 и 3 —
  «Rollback container restored»).
- Ручной: `docker stop mybot && docker rename mybot mybot-bad &&
  docker rename mybot-rollback-<ts> mybot && docker start mybot` или
  MCP `deploy_rollback` (требует confirm).
- Данные (`/app/data`) переживают любой откат: mounts не трогаются.

## Проверка после деплоя

18 пост-проверок — чеклист в `production-validation.md`. Деплой НЕ
объявляется успешным без подтверждения работающего контейнера
(`docker ps` + логи + поведение бота).