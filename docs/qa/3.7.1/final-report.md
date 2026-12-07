# Финальный отчёт 3.7.1 — Network Reliability & Alert Delivery

## 1. Резюме

Код, тесты, CI и документация 3.7.1 завершены и запушены в `main`
(HEAD `b3a85ec` + docs-коммит). 448/448 юнит-тестов зелёные, CI green.
**Production deploy НЕ выполнен** — две блокировки (§13): ADMIN_IDS владельца
не подтверждён; сервер GMKtec был недоступен.

## 2. §3 — Админ-модель (ЗАКРЫТА, `68dc819`)

- небезопасное назначение админов устранено: только allowlist `ADMIN_IDS` (env);
- `/start` не назначает администраторов;
- `ALLOW_ANY_AUTHENTICATED_ADMIN` default `"0"`, permissive fallback не активируется
  молча;
- админ-уведомления не рассылаются `AUTHENTICATED_USERS`.

## 3. §3.3 — ID владельца (ОГРАНИЧЕНИЕ, не снято)

Числовой Telegram ID владельца отсутствует в исходных данных. Не придумывался
и не извлекался. **Требуется от владельца** перед деплоем.

## 4. §4 — Gateway-диагностика (ЗАКРЫТА, `228ab08`)

- read-only `tailscale ping` до `mysw-gw` через хост; latency/loss/path
  (Direct/DERP/Unknown);
- CLI отсутствует / нет данных → UNKNOWN, никогда 0 ms / 0% / Healthy;
- интеграция: alert_engine (правило `net_ts_gateway`, confirm=2, cooldown 1800 с),
  netc_alerts_job, UI (кнопка «🌉 Gateway»);
- вторая БД не создавалась.

## 5. §5 — Фазовые HTTPS-пробы (ЗАКРЫТА на уровне кода, `b3a85ec`)

- DNS/TCP/TLS/HTTP/total измеряются отдельно (`ProbeResult.phases`);
- недостижённая фаза = None (UI `?`), timeout не повышается;
- ошибка префиксуется фазой, timeout отличается от прочих ошибок;
- разбивка в UI: `[dns:5 tcp:48 tls:? http:?]`;
- limitation: DNS-фаза не прерывается по timeout (getaddrinfo без timeout) —
  документировано в `network-diagnostics.md`;
- диагностика медленных 5.3 с проб станет возможной после деплоя: фазы покажут,
  DNS это, TLS-хендшейк или HTTP-ответ.

## 6. §6 — Аудит netc_alerts_job (ЗАКРЫТ, `b3a85ec` + docs)

12 пунктов: 10 подтверждено кодом, 2 исправлены (re-entry lock, изоляция ошибок
проверок), 1 задокументировано как ограничение (потеря текста уведомления при
сбое отправки — инцидент не теряется, состояние сохраняется до отправки).
Полная таблица: `alert-delivery.md`.

## 7. §7 — Network Center UI

существующие разделы и кнопки сохранены; добавлена только «🌉 Gateway».
Callbacks ≤64 байт (тест), UNKNOWN не заменяется нулями (тест).

## 8. §8 — Запреты (соблюдены)

Маршрутизация, DNS, MTU, Tailscale/Exit Node, Xray, Cloudflare Funnel, UFW,
Docker networks, системные пакеты — не менялись. Диагностика read-only.
Изменения только в коде mysw_bot.

## 9. §9 — GitHub

- ветка main, атомарные коммиты (см. `qa-report.md` §5);
- секреты, токены, ID владельца не коммитились;
- видимость репозитория (public) не менялась.

## 10. §10 — Тесты

448 passed, 0 failed; все новые тесты детерминированные (monkeypatch socket/ssl/
time), без реального Telegram API и сети. Docker build — NOT TESTED (сервер
недоступен; Dockerfile не менялся).

## 11. §11 — CI

Run 47731456333: оба job success. Green подтверждён до любых future-deploy.

## 12. §12 — Документация

`docs/qa/3.7.1/`: README, architecture, security, network-diagnostics,
alert-delivery, deployment-rollback, qa-report, final-report — все 8 файлов.

## 13. §13 — Production deploy

НЕ выполнен. Чек-лист допуска и процедура: `deployment-rollback.md`.
Первое действие после ответа владельца: подтвердить ADMIN_IDS -> проверить
доступность сервера -> CI green -> тестовая сборка -> rollback-точка -> деплой
через `/usr/local/sbin/mybot-deploy`.

## 14. §14 — Регрессии

432 прежних теста зелёные (авторизация, меню, Overview, Alert Center, Maintenance,
Network Center, Docker management, /suspend, audit.log, старые callbacks,
фоновые задачи).

## 15. Безопасность релиза

Секреты не читались/не логировались; `_netc_tailscale_safe` — только
display-поля; `send_alerts` не логирует ID получателей.

## 16. Риски

| Риск | Оценка | Митигация |
|---|---|---|
| Деплой без ADMIN_IDS лишит доступа админа | блокер | деплой запрещён до подтверждения ID |
| Потеря текста уведомления при сбое Telegram | низкий | инцидент виден в UI; outbox — опционально 3.7.2 |
| Медленные HTTPS-пробы останутся без атрибуции до деплоя | низкий | фазы уже в коде, заработают после деплоя |
| Docker build не проверен на сервере | средний | проверить на тестовой сборке до переключения production |

## 17. Что осталось (для владельца)

1. **Сообщить числовой Telegram ID** для `ADMIN_IDS` (единственный блокер релиза
   со стороны конфигурации).
2. Дождаться доступности GMKtec (или подключить MCP/SSH).
3. Дать добро на production deploy по чек-листу `deployment-rollback.md`.

## 18. Итоговая честность

Ни один BLOCKED/NOT TESTED пункт не заявлен как PASS. Код-уровень 3.7.1 завершён
и проверен тестами; эксплуатационный уровень (deploy, реальные пробы, реальный
gateway ping) — не проверен по объективным причинам, перечисленным выше.

## 19. Версии

- релиз: 3.7.1;
- commit: `b3a85ec` (+ docs-коммит);
- CI: run 47731456333, success.

## 20. Следующая сессия

Продолжить с §13 чек-листа: ADMIN_IDS -> доступность сервера -> деплой ->
post-deploy проверки из `deployment-rollback.md`.