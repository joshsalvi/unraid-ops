# unraid-ops

Read-only health monitor for Unraid, with a dashboard. It checks the things that quietly go wrong — SMART counters, kernel hardware errors, pools filling, the mover, stale images, noisy logs, duplicate files — and shows them in one place.

![overview](docs/screenshots/shot-overview.png)

## What it checks

| Area | Checks |
|---|---|
| Array / parity | Not started, disabled/invalid/missing disks, last check age, sync errors |
| Disks / SMART | Status, red/yellow, read/write errors, temperatures; realloc/pending/uncorrectable/CRC/timeouts, NVMe wear and media errors, failed self-tests |
| Kernel hardware | MCE, EDAC, PCIe AER, NVIDIA Xid, ATA link resets |
| Space | Pools with 7-day growth and days-to-full, array disks, `/var/log`, docker vdisk, flash |
| Mover | Stuck mover, files older than N days on pools, stranded files, appdata on the array, same path on two devices |
| Updates | Container image digests vs registry (Docker Hub, GHCR, lscr, Quay, GitLab), including Compose stacks; plugin versions |
| Logs | Syslog patterns (macvlan, OOM, I/O, ATA bus, call traces…) and per-container error counts |
| Duplicates | True duplicates by content; hardlinks and recent files excluded; review script ships with every delete commented out |

Default schedule (container cron): health hourly at :23, full daily at 06:05, duplicates + deep mover scan Sunday 03:15 at idle I/O priority. Change it in the Settings tab.

CRC errors and command timeouts are lifetime counters, so they warn only when they rise (default: within 7 days); stable old counts show as info. Only the last 24 hours of syslog and container logs are checked (Settings → Log window), so problems that are already gone stop warning. Drives outside the array and pools (USB, Unassigned Devices) show as info, not warnings (Settings → Unassigned devices). Syslog lines and container errors from the first 10 minutes after a boot or container start aren't counted, except I/O, filesystem, OOM and thermal errors.

## Install

**Community Applications:** search *unraid-ops*. Then, once, in the Unraid terminal:

```bash
docker exec unraid-ops cat /app/host/install-host.sh | bash
```

That adds the hourly host collector (SMART, dmesg, docker.img/flash, btrfs/zfs, GPU, sensors) and relays warnings to Unraid notifications. It also adds a `compose-update` User Script (Compose stacks, rollback on failed health, `DRY_RUN=1` by default).

**Compose:** see `docker-compose.yml`.

Dashboard: `http://<server>:8484`. Reports: `<reports>/latest/report.md` plus JSON per area; last 60 runs in `<reports>/history/`.

## Login

The dashboard asks for a password. On first visit it shows a setup page: enter the one-time code from `docker logs unraid-ops` and pick a password (10+ characters). Or set **Dashboard password** (`UI_PASSWORD`) in the template. Change it later under Settings. Sessions last 30 days (`SESSION_DAYS`); five wrong attempts lock that address out for 10 minutes. `AUTH=off` turns the login off, for when the dashboard already sits behind another login.

## Settings

The dashboard's **Settings** tab sets the schedule, thresholds, SMART counter window, boot grace, container log filters, duplicate scan and history length, and has buttons to run a check now. Values save to `/state/settings.json` and override container variables; **↺ reset** returns a value to its variable or default. Set `SETTINGS_READONLY=true` to lock the tab.

Container variables (all optional): `HC_PING_URL`, `NTFY_URL`, `DOCKERHUB_USER`/`DOCKERHUB_TOKEN` (env only), plus the same settings as variables, e.g. `SCHED_HEALTH`, `SCHED_DAILY`, `SCHED_WEEKLY`, `POOL_WARN_PCT`, `HDD_TEMP_WARN`, `SMART_COUNTER_DAYS`, `BOOT_GRACE_MIN`, `CONTAINER_ERR_WARN`, `CONTAINER_IGNORE`, `LOG_IGNORE`, `DUPE_SHARES`, `HISTORY_KEEP`. `UI_ENABLED`, `UI_TITLE`.

## Safety

Everything on the host is mounted read-only. The container writes only to `/reports` and `/state`. The dashboard serves local files only and loads nothing from the internet.

MIT licensed.
