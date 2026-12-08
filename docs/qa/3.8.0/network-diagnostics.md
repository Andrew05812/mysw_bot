# Сетевая диагностика 3.8.0

## Пробы (`network_diagnostics.py`)

### TCP-проба
`tcp_probe(host, port, timeout=5)` — connect по socket, latency в мс.

### Фазовые HTTPS-пробы (§8, унаследовано с 3.7.1)
`https_probe(url, timeout=5)` меряет фазы отдельно:

```
dns_ms → tcp_ms → tls_ms → http_ms → total_ms
```

- Прерванная фаза остаётся `None` — **никогда не 0 ms** (0 ms ломал UI).
- Ошибка префиксуется фазой: `tls: timeout`, `dns: nxdomain` и т.п.;
  distinguish «timeout» vs «refused» vs «resolve failed».
- Per-phase timeout применяется к TCP/TLS/HTTP; DNS — свой.
- Пример реальных данных (findings фазы #51, с GMKtec):
  `github.com` — dns 689 ms суммарно все фазы OK;
  `api.telegram.org` — errno 101 (Network is unreachable) на TCP-фазе.

### DNS-проба
`dns_query(server, domain)` — сырой UDP DNS-запрос (для проверки
внешних резолверов, не системного).

### Пакетный запуск
`run_probes_batch(probe_cfg, ...)` — конфиг из `network_config.py`,
исполнение через executor (не блокирует event loop бота).

## Tailscale gateway monitoring (§8)

Конфиг (`network_config.py`, секция `tailscale_gateway`):

| Параметр | Дефолт | Диапазон |
|---|---|---|
| `peer` | `mysw-gw` (100.116.216.113) | — |
| `enabled` | true | — |
| `timeout_sec` | 15.0 | 3.0–60.0 |
| `attempts` | 3 | 2–8 |
| `latency_warn_ms` | 200.0 | 10.0–10000.0 |

Метод: `tailscale ping` до пира (несколько попыток), берётся первый
успешный RTT + путь (direct/relay). **UNKNOWN остаётся UNKNOWN**: если
все попытки не успешны, статус `unknown`/`loss=unknown` — подстановка
«0% loss» или «down» без данных запрещена. Это же правило для
snapshot-сверки `network_collector`: интерфейс без данных не считается
ни up, ни down автоматически.

## Нюанс «up» (findings #51)

`IFF_UP` (административно включён) ≠ carrier (физически подключён).
Коллектор различает: интерфейс может быть `IFF_UP` без carrier — в UI
показывается как up/no-carrier, а не просто up.

## Периодика

- Сбор метрик сети: фоновый job бота (`netc` цикл), результаты в
  `metrics_store` (аналитика 3.7.x).
- Алерты: `netc_alerts_job` → alert_engine (пороги latency/loss по
  правилам `network_config`).

## Ограничения

- Путь к Telegram интермиттентно блокировался извне (инцидент
  07–08.12.2026): TCP к IP `api.telegram.org` таймаутит, TLS к
  `*.workers.dev` обрывался после ~15 с при исправном общем интернете.
  Пробы корректно показывали фазу отказа (tls: timeout / unexpected
  EOF). К 08.12 09:30 UTC путь восстановился (деплой 3.8.0 прошёл);
  риск повторения — см. `known-limitations.md` п.9. Для внешних проб
  Worker использовать httpx (urllib-отпечаток режет Cloudflare 1010).
- Diagnostics не меняют маршрутизацию/DNS/MTU (§13 спеки) — только чтение.