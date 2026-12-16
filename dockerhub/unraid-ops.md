# unraid-ops

Read-only health monitor for Unraid, with a dashboard. It checks the things that quietly go wrong — SMART counters, kernel hardware errors, pools filling, the mover, stale images, noisy logs, duplicate files — and shows them in one place.

![overview](https://raw.githubusercontent.com/joshsalvi/unraid-ops/main/docs/screenshots/shot-overview.png)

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

Schedule (container cron): health hourly at :23, full daily at 06:05, duplicates + deep mover scan Sunday 03:15 at idle I/O priority.

## Install

**Community Applications:** search *unraid-ops*. Then, once, in the Unraid terminal:

```bash
docker exec unraid-ops cat /app/host/install-host.sh | bash
```

That adds the hourly host collector (SMART, dmesg, docker.img/flash, btrfs/zfs, GPU, sensors) and relays warnings to Unraid notifications. It also adds a `compose-update` User Script (Compose stacks, rollback on failed health, `DRY_RUN=1` by default).

**Compose:** see `docker-compose.yml`.

Dashboard: `http://<server>:8484`. Reports: `<reports>/latest/report.md` plus JSON per area; last 60 runs in `<reports>/history/`.

## Settings

`HC_PING_URL`, `NTFY_URL`, `DUPE_SHARES` (default `media`), `DUPE_RETENTION_DAYS` (30), `POOL_WARN_PCT`/`POOL_CRIT_PCT` (80/90), `HDD_TEMP_WARN`/`_CRIT` (50/55), `SSD_TEMP_WARN`/`_CRIT` (65/75), `PARITY_MAX_AGE_DAYS` (45), `LOG_HOURS`, `CONTAINER_ERR_WARN` (50), `DOCKERHUB_USER`/`DOCKERHUB_TOKEN`, `UI_ENABLED`, `UI_TITLE`.

## Safety

Everything on the host is mounted read-only. The container writes only to `/reports` and `/state`. The dashboard serves local files only and loads nothing from the internet.

MIT licensed.
