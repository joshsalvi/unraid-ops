#!/bin/bash
# Installs the unraid-ops host collector on Unraid (SMART, kernel HW errors, docker.img, flash,
# btrfs/zfs, GPU, sensors; also relays findings to Unraid notifications). Runs hourly at :17.
# Usage, in the Unraid terminal:   docker exec unraid-ops cat /app/host/install-host.sh | bash
set -euo pipefail
C="${UNRAID_OPS_CONTAINER:-unraid-ops}"
R="$(docker inspect "$C" --format '{{range .Mounts}}{{if eq .Destination "/reports"}}{{.Source}}{{end}}{{end}}')"
[[ -n "$R" ]] || { echo "Container '$C' has no /reports mount."; exit 1; }
US=/boot/config/plugins/user.scripts/scripts
mkdir -p "$US/unraid-ops-host" "$US/compose-update" "$R"
docker exec "$C" cat /app/host/unraid-ops-host.sh | sed "s|^OUT=.*|OUT=\"$R\"|" > "$US/unraid-ops-host/script"
echo "unraid-ops host collector: SMART, kernel HW errors, docker.img, flash, pool FS (hourly :17)" > "$US/unraid-ops-host/description"
if [[ ! -f "$US/compose-update/script" ]]; then
  docker exec "$C" cat /app/host/compose-update.sh | sed "s|^LOG_DIR=.*|LOG_DIR=\"$R/updates\"|" > "$US/compose-update/script"
  echo "Safe Compose Manager stack updater with rollback (DRY_RUN=1 by default)" > "$US/compose-update/description"
fi
printf '# unraid-ops host collector (SMART/dmesg/df) — hourly\n17 * * * * /bin/bash %s/unraid-ops-host/script > /dev/null 2>&1\n' "$US" > /boot/config/plugins/dynamix/unraid-ops.cron
/usr/local/sbin/update_cron 2>/dev/null || true
bash "$US/unraid-ops-host/script" && echo "Host collector installed and run once → $R/host/"
