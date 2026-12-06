# 3.7.0 Deployment & Rollback

## Mechanism (unchanged, spec §23)

1. Code lives in `/home/adelf/projects/bots/mybot` (branch `main`, GitHub `origin`).
2. Deploy: `mybot-deploy.service` (oneshot, `/usr/local/sbin/mybot-deploy`):
   builds image `mybot:<commit-sha-12>`, renames running container to
   `mybot-rollback-<UTC>-<pid>`, starts new container `mybot`.
3. Rollback containers are **kept** (retention applies), never deleted by deploy.
4. Persistent data in bind mount `~/.local/share/mybot/data` survives redeploys
   (`metrics.db`, `alert_state.json`, `polling_heartbeat.json`,
   `docker_monitor_state.json`).

## 3.7.0 deploy chain

| Step | Commit | Image | Notes |
|---|---|---|---|
| Etap B–H | 3a9d8f6…d287afa | mybot:8ceb2cc218bb | feature set, 383 tests |
| Observability fix | 0481965 | mybot:048196563e18 | persist alert state each tick |
| Guard fix | **0e2a11c** | **mybot:0e2a11cd11ea** | remove early-return; collection always runs |

Production currently runs `mybot:0e2a11cd11ea` (deploy 2026-12-06 ~20:26 UTC,
`ExecMainStatus=0`, elapsed ~36 s).

## Rollback procedure

```bash
# list rollback containers
docker ps -a --filter name=mybot-rollback --format '{{.Names}} {{.Image}} {{.Status}}'
# stop current, start chosen rollback container (same bind mounts / env as deploy script sets)
docker stop mybot
docker rename <rollback-name> mybot   # then start with identical run config via mybot-deploy flow
```

Preferred: restore the checkout to the target commit and re-run
`systemctl start mybot-deploy.service` — the deploy script recreates the correct
container configuration automatically.

## Restore drill (backup)

- Platform backups: `platform_backups` / `/usr/local/sbin` backup set (daily/weekly/monthly), SHA-256 verified.
- App data: `~/.local/share/mybot/data` included in project backups.
- Verify archive exists + checksum before any restore; never restore over
  production without explicit confirmation.

## Post-deploy checks used for 3.7.0

1. `docker ps` — new image tag matches HEAD.
2. `docker logs mybot` — startup clean, no `[netc_alerts] error`.
3. Module import check inside container (`import network_alerts, network_ui, ...`).
4. `alert_state.json` mtime advances within ~5 min of start (job liveness).
5. `polling_heartbeat.json` advancing; RestartCount stable.
6. Rollback container present for previous image.