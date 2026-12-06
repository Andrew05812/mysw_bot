# 3.7.0 Architecture

## Data flow

```
host (read-only)                     container (mybot, net=host)
──────────────                       ───────────────────────────
ip / /proc/net / resolv.conf  ──►  network_collector.parse_*  ──► snapshot dict
tailscale status --json       ──►  _netc_tailscale_safe       ──► whitelist fields
                                     network_diagnostics.probes ──► ProbeResult[]
                                     network_diagnostics.evaluate_connectivity
                                     network_alerts.observations (9 obs, multi-signal)
                                     alert_engine.evaluate (hysteresis, confirm, cooldown)
                                     network_analytics ──► metrics_store (SQLite WAL, shared)
                                     network_ui / network_topology ──► Telegram render
                                     netc_alerts_job (every 300 s) ──► state + alerts
```

## Modules

| Module | Role | I/O |
|---|---|---|
| `network_config.py` | Load/validate probe & connectivity config from `data/network_config.json`; defaults in code. No shell strings accepted. | pure + file |
| `network_collector.py` | Parse `ip addr/route`, `/proc/net/dev` counters, tailscale JSON. No execution of its own. | pure |
| `network_diagnostics.py` | `ProbeResult`, `evaluate_connectivity`, `run_probes_batch` (TCP connect + HTTPS GET + DNS; blocking, runs via `asyncio.to_thread`). | network probes |
| `network_alerts.py` | `observations(...)` → 9 multi-signal observation objects feeding `alert_engine`. Distinguishes DNS failure / gateway down / VPN down / partial connectivity. | pure |
| `network_analytics.py` | Writes network metrics into existing `metrics_store` (no second store). Counter-reset safe: negative delta → drop sample, never fake huge traffic. | pure + store |
| `network_ui.py` | Renderers for Overview / Interfaces / Routing / Internet / DNS / Tailscale / Cloud.ru / VPN / Docker networks. All ≤4096 chars. | pure |
| `network_topology.py` | Builds topology graph from snapshot + tailscale peers; marks links confirmed vs unconfirmed. | pure |
| `alert_engine.py` | Extended `DEFAULT_ALERT_CONFIG` with 9 network rules. None/UNKNOWN preserves state. Recovery boundary fixed (`<=`, 97024fb). | pure |

## Invariants (tested)

- Callback data ≤64 bytes; rendered messages ≤4096 chars (tests enforce both).
- No circular imports; pure modules importable without Telegram/Docker/host.
- UNKNOWN never rendered as NORMAL; "no probe ran" ≠ "healthy".
- One working external address alone never ⇒ "network OK" (multi-signal required).
- Alert state persisted on every job tick (`alert_state.json`, even with zero events) for liveness observability (0481965, 0e2a11c).
- `netc_alerts_job` no longer early-returns when no recipients exist; collection + state persistence always run (0e2a11c).

## Deployment integration

`COPY *.py ./` in Dockerfile picks up all modules automatically.
Runtime data: `data/` bind mount (`metrics.db`, `alert_state.json`,
`polling_heartbeat.json`, `docker_monitor_state.json`).