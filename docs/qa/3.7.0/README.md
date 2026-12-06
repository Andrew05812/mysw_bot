# mysw_bot 3.7.0 — Network & Infrastructure Intelligence

Release: 2026-12-06. Repo: `Andrew05812/mysw_bot` (public), branch `main`.
Production: GMKtec K12 (`mysw`), container `mybot`, deploy via `/usr/local/sbin/mybot-deploy` + `mybot-deploy.service`.

## Scope

Network Center inside mysw_bot: read-only monitoring, diagnostics, topology,
analytics and alerting for GMKtec K12 and its remote nodes (Cloud.ru via Tailscale).

Hard constraints honored (spec §3–§25): no network reconfiguration, no new
credentials, no secrets in output, no second metrics/alerts systems (existing
`metrics_store` and `alert_engine` extended), no mass port scans, no new Docker
networks, no automatic package installs, no fabricated connections, UNKNOWN is
never shown as NORMAL.

## Documents

| File | Contents |
|---|---|
| `architecture.md` | Modules, data flow, invariants |
| `topology.md` | Live topology map (Mermaid), confirmed vs unconfirmed links |
| `deployment-rollback.md` | Deploy mechanism, rollback points, restore drill |
| `final-report.md` | Final report, 17 sections per spec §27 |

## Version summary

New modules: `network_collector.py`, `network_diagnostics.py`, `network_config.py`,
`network_ui.py`, `network_topology.py`, `network_analytics.py`, `network_alerts.py`.
Extended: `alert_engine.py` (9 network rules), `metrics_store.py` (network metrics),
`bot.py` (netc UI handlers, `netc_alerts_job` every 300 s, `/netcenter` command).

Tests: 383 passed (pytest, CI green). Production image: `mybot:0e2a11cd11ea`.