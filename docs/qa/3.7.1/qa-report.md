# QA-отчёт 3.7.1

## 1. Юнит-тесты (локально)

```
.venv/Scripts/python -m pytest -q -p no:cacheprovider
448 passed in 14.20s
```

База до релиза: 432 passed. Прирост: +16 тестов `tests/unit/test_https_phases.py`
(фазовые HTTPS-пробы, §5). Тесты §4 (33 шт, `test_gateway_diagnostics.py`) входили
в базу уже на момент начала Этапа 4.

Покрытие новых тестов (§5):

- happy path: все 5 фаз измерены, ok=True, latency==total, сокет закрыт, HEAD-форма;
- timeout передаётся сокету как есть (не повышается);
- DNS-отказ: `dns:`-префикс, недостижённые фазы None (не 0);
- TCP timeout vs refused различаются;
- TLS SSLError / timeout: http-фаза остаётся None;
- HTTP timeout / status=500 / нет status line;
- `http://` без TLS-фазы; неподдерживаемая схема; битый URL;
- `to_dict` совместимость (старые ключи + phases);
- UI: `[dns:5 tcp:48 tls:? http:?]`, никогда `tls:0`.

## 2. CI (GitHub Actions)

Run [47731456333](https://github.com/Andrew05812/mysw_bot/actions/runs/47731456333)
на commit `b3a85ec` (main):

| Job | Результат |
|---|---|
| Python tests (pytest) | ✅ success, 27s |
| Cloudflare Worker tests | ✅ success, 24s |

CI green — допустимое состояние для последующего деплоя (§11 выполнено).
(Замечание: аннотация о deprecation Node.js 20 в actions — не блокирует, вне scope 3.7.1.)

## 3. Регрессия (§14)

Все 432 прежних теста зелёные, что покрывает: авторизацию, меню, Overview,
Alert Center, Maintenance, Network Center, Docker management, /suspend,
ротацию audit.log, старые callbacks, фоновые задачи. Отдельно проверено,
что `to_dict`/`_fmt_probe`-совместимость сохранена (тесты 3.7.0 не тронуты).

## 4. Что НЕ тестировалось (честный статус)

| Область | Статус | Причина |
|---|---|---|
| Docker build образа 3.7.1 | NOT TESTED | сервер недоступен; Dockerfile не менялся в 3.7.1 |
| Реальный `tailscale ping` до mysw-gw | NOT TESTED | сервер недоступен; парсер покрыт фикстурами реального формата вывода |
| Реальные медленные HTTPS-пробы (5.3 с) | NOT TESTED | нужна сеть сервера; фазовая разбивка покажет виновника после деплоя |
| Production-поведение admin-allowlist | NOT TESTED | требует деплоя с подтверждённым ADMIN_IDS |
| Деплой/rollback | BLOCKED | см. `deployment-rollback.md` |

BLOCKED/NOT TESTED не выдаётся за PASS.

## 5. Коммиты релиза

| Commit | Содержание |
|---|---|
| `68dc819` | security(admin): allowlist-only admin model (§3) |
| `228ab08` | feat(network): tailscale gateway diagnostics (§4) |
| `b3a85ec` | phase-timed https probes (§5) + job guard/error isolation (§6) |
| (следующий) | docs/qa/3.7.1 |