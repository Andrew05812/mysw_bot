# 3.5.6 — Production-развёртывание (P0)

## Цель
Подтвердить, что production `mybot` исполняет проверенный 3.5.5-код, и
привести Git в соответствие.

## Состояние (до проверки)
- Production `mybot` (Docker) исполнял 3.5.5-фичи: меню сроков паузы
  (`TGV_PAUSE_DURATIONS`), `tgv_source_set_paused(until)`, единый список
  источников (`tgv_sources_all`). Подтверждено в работающем контейнере
  (`grep` по `/app/bot.py`).
- **Обнаружено расхождение**: локальное дерево Git `/home/adelf/projects/mysw_bot`
  стояло на **3.5.3 (`8f5db0e`)** и не содержало 3.5.5-кода, тогда как
  `origin/main` уже был на **`9d5ce38`** (с 3.5.5-фичами `ae5db61` + docs `9d5ce38`).
  Т.е. production-код был в git (на origin) и в контейнере; неактуальным был
  **локальный clone** (не был обновлён pull'ом).

## Разбор и коррекция
- `bot.py` работающего контейнера (md5 `b18eb93d60eed7ff570bef280b66c500`)
  **byte-идентичен** `bot.py` на `origin/main` (`9d5ce38`). Проверено md5.
- Локальное дерево синхронизировано: `git fetch origin` + rebase к `origin/main`
  (`9d5ce38`). Местный «восстановительный» коммит был отброшен rebase'ом как
  пустой (контент уже в upstream) — **без force, без переписывания истории**.
- Итог: локальный HEAD == origin/main == `9d5ce38`; локальный `bot.py` ==
  работающий контейнер. **Production воспроизводим из Git.**

## Проверки production (mysw)
- `systemctl is-active tg-video.service` → **active**
- `curl 127.0.0.1:8080/healthz` → `{"status":"ok","telegram_connected":true}`
- mybot контейнер: restarts=**0**, heartbeat `last_error: null, failures: 0`
- В работающем контейнере присутствуют `TGV_PAUSE_DURATIONS` (×3) и `tgv_sources_all`.

## Вывод
Production исполняет 3.5.5-фичи; Git (origin/main и локальный) приведён в
соответствие. Реального «потерянного кода» не оказалось — расхождение было в
устаревшем локальном clone, исправлено безопасной синхронизацией.
