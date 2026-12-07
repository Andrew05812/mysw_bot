# Архитектура 3.7.1 — изменения

## 1. Tailscale gateway diagnostics (§4)

Новые модули/функции, read-only, без второй БД:

```
bot.py
  _netc_gateway_ping(gw_cfg)   -> tailscale ping через host_run (ssh на хост)
  _netc_tailscale_safe()       -> whitelist display-полей, без private keys/UUIDs
network_diagnostics.py
  parse_tailscale_ping_output()  -> чистый парсер stdout
  summarize_tailscale_ping()     -> {ok, latency_ms, loss_pct, path, error, ...}
network_alerts.py
  net_ts_gateway_obs(gw_summary, gw_cfg) -> True/False/None
network_ui.py
  render_gateway()               -> экран диагностики
  netc_kb_rows()                 -> кнопка "🌉 Gateway" (callback "netc:gw")
```

Поток: job (300 с) → `asyncio.to_thread(_netc_gateway_ping)` → summary →
`net_ts_gateway_obs` → `AlertEngine.evaluate("net_ts_gateway", ...)` → уведомления
только allowlist-получателям.

Хранение: только существующий `ALERT_STATE_FILE` (engine.state). Новая БД не создавалась.

## 2. Фазовые HTTPS-пробы (§5)

`https_probe` переписан с одного `urllib.request` на явные фазы:

```
DNS (socket.getaddrinfo) -> TCP (socket.connect) -> TLS (ssl.wrap_socket) -> HTTP HEAD (raw)
```

- `ProbeResult.phases = {dns_ms, tcp_ms, tls_ms, http_ms, total_ms}`;
- недостижённая фаза = `None` (не 0);
- ошибка префиксуется фазой: `"tcp: timeout"`, `"tls: SSLError"`, `"http: status=500"`;
- timeout применяется per-phase (TCP/TLS/HTTP); DNS через системный резолвер
  (у `getaddrinfo` нет параметра timeout — ограничение задокументировано);
- total — честная сумма; timeout НЕ повышается, чтобы убрать красные статусы;
- TLS-верификация включена (`ssl.create_default_context`);
- сокеты закрываются в `finally` (без утечек).

UI: суффикс `[dns:5 tcp:48 tls:? http:?]` — `?` для недостижённых фаз.

## 3. netc_alerts_job (§6)

До: один `asyncio` job без защиты от наложения; `gather` без `return_exceptions`
(исключение одной проверки роняло весь тик).

После:

```python
_netc_job_lock = asyncio.Lock()      # re-entry guard
_netc_alerts_job: skip if locked     # тик длиннее 300 с -> следующий пропускается
_netc_alerts_tick: gather(..., return_exceptions=True)
    _netc_none_on_error(v):          # исключение проверки -> None (UNKNOWN)
```

Блокирующие вызовы — только через `asyncio.to_thread` (snapshot, tailscale,
probes, config). Event loop не блокируется.

## 4. Что НЕ изменилось

- маршрутизация, DNS, MTU, Tailscale/Exit Node, Xray, UFW, Docker networks — не тронуты;
- вторая БД не вводится;
- структура `AlertEngine` (confirm=2, cooldown 1800 с, hysteresis) — без изменений;
- регистрация job: `run_repeating(netc_alerts_job, interval=300, first=150)` — единственная.