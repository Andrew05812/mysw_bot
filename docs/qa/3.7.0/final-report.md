# 3.7.0 Финальный отчёт (17 разделов, spec §27)

Дата: 2026-12-06. Production: mybot @ `0e2a11cd11ea`, image из commit `0e2a11c`.

## 1. Общая оценка

**До (3.6.0):** бот знал CPU/RAM/диски/контейнеры; сеть — один экран `/network`
с базовым `ip addr`; истории сетевых метрик не было; алертов по сети не было;
UNKNOWN нигде не отделялся от NORMAL.

**После (3.7.0):** Network Center — 9 экранов на достоверных read-only данных,
сетевые метрики в существующем metrics_store, 9 сетевых правил в alert_engine с
hysteresis/cooldown/multi-signal, topology-карта с пометкой подтверждённых связей,
наблюдаемость job-а через `alert_state.json`. Два production-дефекта найдены и
исправлены в ходе приёмки (0481965, 0e2a11c).

## 2. Network Inventory (проверено, 2026-12-06 20:27 UTC)

| Интерфейс | Адрес | Состояние |
|---|---|---|
| wlp3s0 | 10.192.25.20/21 | UP, основной uplink (Wi-Fi) |
| eno1 / enp4s0 | — | DOWN (кабели не подключены) |
| tailscale0 | 100.116.158.118/32 | UP |
| docker0 | 172.17.0.1/16 | linkdown (non-host контейнеров нет) |
| br-c04c… (mynet) | 172.20.0.1/16 | UP |
| br-81b8… (railwaywizzard) | 172.21.0.1/16 | UP |

Default route: `via 10.192.24.1 dev wlp3s0 metric 50`. Спец-маршруты:
62.112.106.130, 62.112.113.170 через шлюз; 100.64.0.0/10 dev tailscale0.

## 3. Connectivity

Ручной прогон проб из production-контейнера (20:23 UTC): TCP 1.1.1.1:443 ok 50 мс;
TCP 8.8.8.8:53 ok 88 мс; HTTPS gstatic ok 5.3 с; HTTPS 1.1.1.1 ok 5.5 с
(второй HTTPS-проба близка к таймауту — помечено как латентная аномалия, не ошибка).
DNS: 3 сервера обнаружены, разрешение доменов работает. Вердикт собирается из
независимых сигналов (TCP+HTTPS+DNS+gateway+интерфейсы), один живой адрес не
объявляет сеть исправной; проба не выполнялась ⇒ UNKNOWN, не NORMAL.

## 4. Tailscale

Peers: `mysw-gw` (100.116.216.113, linux, online — узел Cloud.ru),
`AdeLF` (100.108.189.43, Windows, online), 25× `funnel-ingress-node`
(Cloudflare Funnel-инфраструктура, не пользовательские устройства).
Funnel включён (mysw.taildbba3c.ts.net). Секреты/ключи/UUID в UI не выводятся —
только whitelist-поля.

## 5. Cloud.ru

Прямых измерений до Cloud.ru-инфраструктуры нет; узел `mysw-gw` виден как online
tailscale-peer, плюс host-маршруты к 62.112.106.130 / 62.112.113.170 через
локальный шлюз. Экран «☁️ Cloud.ru» показывает удалённые узлы по peer-статусу.
Измерение задержки до mysw-gw — в оставшихся задачах (§17).

## 6. VPN

Экран «🛰 VPN»: статус tailscale-службы и peer-соединений, без секретов.
Exit Node: в `tailscale status` присутствует ExitNodeStatus=mysw-gw (online),
но в таблице маршрутов хоста **нет** default-маршрута через tailscale0 ⇒ трафик
через Exit Node сейчас не идёт. Отображается как « сконфигурирован, не
используется» — по spec §8 наличие в конфигурации ≠ фактическое использование.
Изменений Tailscale/Xray/WireGuard/UFW не выполнялось (spec §20).

## 7. Docker Networking

Сети: bridge, host, none, `mynet` (172.20.0.0/16), `railwaywizzard_my-network`
(172.21.0.0/16). Контейнер mybot — host network. docker0 linkdown (ожидаемо).
Новые сети не создавались; Docker socket напрямую в новый код не используется
(существующий DOCKER_HOST-путь 3.6.0 не тронут).

## 8. Topology

См. `topology.md` (Mermaid). Подтверждённые связи: GMKtec→роутер (default
route), GMKtec↔peers (peer-сессии), контейнеры↔bridge-сети (veth UP).
Неподтверждённые явно помечены: латентность до mysw-gw не измерялась; физика
eno1/enp4s0 — только состояние DOWN. Фиктивных соединений не создавалось.

## 9. Analytics

Сетевые метрики пишутся в существующий `metrics_store` (SQLite WAL) — второй
системы нет. Интервал сбора — job метрик 3.6.0 (метрики в `metrics.db`
обновляются штатно). Счётчики: negative delta (сброс счётчика после reboot)
отбрасывается, а не превращается в фиктивный огромный трафик. Ограничение:
глубина истории ограничена retention metrics_store; снапшоты сети пишутся
только по тикам job-ов, не непрерывно.

## 10. Alert Engine

9 сетевых правил в `DEFAULT_ALERT_CONFIG` существующего движка. Multi-signal
наблюдения (`network_alerts.observations`): вердикт строится из совпадения
нескольких сигналов (интерфейсы+маршруты+пробы+DNS+tailscale), одиночный
сбой не триггерит alarm. Hysteresis + confirm=2 + cooldown; UNKNOWN сохраняет
состояние; граница восстановления исправлена на `<=` (97024fb). Состояние
сохраняется каждый тик (`alert_state.json`: rules=9, incidents) — liveness
наблюдаем. Тест восстановления: integration-тесты cycle detect→recover проходят.

## 11. Telegram UI

Секция «🌐 Network Center» в меню; экраны: Overview, Interfaces, Routing,
Internet, DNS, Tailscale, Cloud.ru, VPN, Docker networks, Topology, Analytics.
Все рендеры ≤4096 символов, все callback ≤64 байт (тесты инвариантов).
Команда `/netcenter`. Все callback 3.6.0 сохранены (регрессия 383 тестов).

## 12. Архитектура

Создано: `network_collector.py`, `network_diagnostics.py`, `network_config.py`,
`network_ui.py`, `network_topology.py`, `network_analytics.py`,
`network_alerts.py`. Расширено: `alert_engine.py`, `metrics_store.py`, `bot.py`
(handlers, `netc_alerts_job`, регистрация job 300s). Чистые вычислительные
модули тестируются без Telegram/Docker/хоста; циклических импортов нет.
Подробно: `architecture.md`.

## 13. Tests

383 теста, все PASS (`pytest -q`). Покрыты: парсинг снапшота, evaluate_connectivity,
observations, правила движка, hysteresis/cooldown/recovery, UNKNOWN end-to-end,
state roundtrip, callback≤64B, render≤4096, регрессия 3.6.0. CI: green.

## 14. GitHub

Ветка `main`, origin синхронизирован. Коммиты 3.7.0: 3a9d8f6, b1e567a, 6dc7638,
97024fb, 8a1b2ad, d287afa, 0481965, 0e2a11c. CI для 0e2a11c/0481965/d287afa —
success. Force-push не использовался; секреты не коммитились; репозиторий
остался public (как был).

## 15. Production

Контейнер `mybot`, image `mybot:0e2a11cd11ea`, host network, User 1000:1000,
CapDrop ALL, no-new-privileges, RestartCount=0. Polling heartbeat обновляется.
`alert_state.json` создан в 20:29 UTC (первый тик после деплоя 0e2a11c) —
pipeline collector→probes→observations→engine→state работает в production.
Ошибок `[netc_alerts] error` в логах нет.

## 16. Backup / Rollback

Точка восстановления: rollback-контейнер на предыдущем image
(mybot:048196563e18, создан деплоем 0e2a11c) + более старые rollback-контейнеры
сохранены. Механизм `mybot-deploy.service` проверен на каждом деплое 3.7.0
(Result=success, ExecMainStatus=0). Procedure: `deployment-rollback.md`.
Платформенные бэкапы с SHA-256-верификацией доступны (backup_list/verify).

## 17. Оставшиеся задачи (только реальные)

1. **ADMIN_IDS пуст в production env** — алерты накапливаются в state, но
   рассылка возможна только аутифицированным пользователям сессии. Если нужна
   push-доставка администратору — задать ADMIN_IDS в unit-окружении (требует
   решения владельца).
2. **Нет прямого измерения задержки GMKtec↔mysw-gw (Cloud.ru)** — только
   peer-статус; добавить ping/HTTPS-пробу до 100.116.216.113 в probes.
3. **Latency аномалия второй HTTPS-пробы** (5.5 с при timeout 5 с, ok) —
   понаблюдать; возможно, увеличить timeout для HTTPS-группы в network_config.
4. **eno1/enp4s0 DOWN** — физически не подключены; если не нужны, можно не
   трогать (read-only мониторинг отображает как есть).
5. Удаление старых `.mysw-bak-*` файлов в checkout — по политике не удалялось
   (требует явного разрешения).