# 3.9.0 Audit — Карта возможностей (Этап 1)

Дата: 2026-12-08. Production: mybot:83645491abf9, main=origin 22e04df.
Production-инвентаризация выполнена живыми командами (docker ps, systemctl
timers, backup-manager status, resolvectl, df/lsblk/ls, /sys/class/thermal,
docker system df, ufw).

## 1. Server (§3)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| cpu_percent, ram/swap %, disk %, temp_c, load, uptime, freq — metrics_collect_job 300c → metrics.db samples (8 метрик, retention 7д) | Нет per-core CPU, inode, boot_id, per-mountpoint списка, длительности измерения, истории перезапусков; temp "н/д" строкой в get_cpu_temp; история только 8 метрик | Пер-ядерный CPU, inode, boot_id, per-mount, история 1ч/24ч/7д/30д (существует через overview_ui render_history — расширить набором метрик), честный UNKNOWN для температуры. SENSOR REAL: thermal_zone0 acpitz 37°C на GMKtec — датчик есть |

## 2. Docker & Services (§4)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| Инвентаризация docker ps через SDK; get_container_detail (image/status/Created/Ports); apps_registry 10 apps; systemd SERVICES; journal UI; docker_event_watch (container_exit) | Управление stop_/start_/restart_ БЕЗ confirmation/allowlist/cooldown/audit — прямо противоречит §4.2/§13; detail без healthcheck/RestartCount/volumes/CPU-RAM; logs_ без редации секретов; read-only-политика не применяется | Action registry + confirmation flow + cooldown + audit + result verification (§13); detail из SDK stats; logs через redact_sensitive_data |

## 3. Network (§5)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| Network Center: interfaces/routes/rules counters (SNAPSHOT_SCRIPT), tailscale whitelist, gw series 10 попыток + SQLite история 30д, DNS resolv.conf+resolvectl parse, https_probe фазы DNS/TCP/TLS/HTTP, 12 net_* правил, topology/analytics | DNS-диагностика: нет UDP/53 против системного resolver, нет сравнения resolver vs прямой запрос по нескольким доменам; "Address family not supported" кейс (tailscale0 advertises fd7a:115c:a1e0::53) не покрыт явной диагностикой family; Wi-Fi (signal/channel) не показывается; MAC приватность не маскируется | DNS diagnostics (UDP/TCP, resolver vs 8.8.8.8, точный тип ошибки, IPv6 family probe с честной ошибкой), Wi-Fi через iw/nmcli read-only, masking MAC |

## 4. Storage & Backup (§6)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| bot backup: tar+sha256+retention в /home/adelf/backups, verify (sha256sum -c + tar -tzf), fs_* file manager с allowlist | НЕТ изолированного restore-теста; backup inventory игнорирует РЕАЛЬНЫЙ механизм — backup-manager (mysw platform, 21 набор, daily/weekly/monthly, verified=true, status ok 2026-12-08); docker storage (images 9.7G / volumes 2G / cache 4.4G, reclaimable) не показывается | Backup Inventory поверх backup-manager status + /home/adelf/backups + tg-video-backup; isolated restore test (tar -x в /tmp, проверка); Docker storage read-only; inode/per-mount |

## 5. Incidents (§7)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| alert_engine: hysteresis/confirm/cooldown/maintenance/recovery, incidents cap 200 в RAM, incidents UI, outbox | Инциденты теряются при рестарте (in-memory dict); нет timeline/ack/escalation; нет correlation | Persist incidents в metrics.db (аддитивно), ack≠recovery, timeline после рестарта |

## 6. Security (§8)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| Полноценно: security_store (sessions/settings/block/audit/outbox), password credentials, session revoke при смене пароля, Security Center UI, audit log | System security audit (UFW/SSH/права/Docker) read-only сводка не централизована в Security Center (ufw UI есть отдельно) | Security Overview + read-only system audit секция |

## 7. Bot Health (§9)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| poll_watchdog, heartbeat, restart_polling, outbox dispatch, diagnostics_text | Нет экрана: jobs status, event-loop lag, SQLite health, outbox pending/oldest, collector failure detection в UI | Bot Health Center: job registry introspection, lag, db stats, outbox counts |

## 8. Settings (§11)

| Уже реализовано | Недостатки | Требуется |
|---|---|---|
| security_settings таблица + set_setting API; network_config.json load/save (в production отсутствует — defaults) | Нет unified Settings Center; alert thresholds не редактируются через UI | Settings Center поверх alert config + retention + intervals; audit; validation |

## Production-факты (для UX/инвентаризации)

- thermal_zone0 acpitz 37°C — реальный датчик есть; boot_id доступен.
- xray container = "Created" (не running) — registry показывает systemd xray; сверять юнит vs контейнер.
- Вне apps_registry (read-only в инвентаре, НЕ добавлять автоматически): mybot-local-api, mysw-docker-api-proxy, mysw-monitoring, mysw-automation, railwaywizzard-postgres_db-1 (prefix покрыт), docker rollback-образы.
- Failed units: нет. Timers: mysw-backup@daily/weekly/monthly, tg-video-backup, mysw-monitoring, mysw-automation.
- DNS: Current 10.0.0.1 (+fallback 8.8.8.8); tailscale0 advertises 100.100.100.100 + fd7a:115c:a1e0::53 (IPv6 — источник исторического "Address family not supported").
- Disk / 914G 5% used, inode 1%; LVM single-root (per-mountpoint мало: /, /boot, /boot/efi).
- UFW active, DOCKER-USER drop 3001/5432 с wlp3s0.
- Retention rollback-контейнеров: 3 штатных mybot-rollback-* + старые именованные (hardening, pre339, pre-github, pre-worker) — retention не трогает кастомные имена (ок, не чистить).