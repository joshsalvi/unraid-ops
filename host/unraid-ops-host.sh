#!/bin/bash
# unraid-ops host collector — User Scripts → Add New Script → paste → Custom schedule: 17 * * * *
# Collects what a container can't see (SMART, kernel HW errors, docker vdisk, flash, btrfs/zfs stats)
# and relays the analyzer's verdict to native Unraid notifications. Read-only. Never wakes spun-down disks.
OUT="${UNRAID_OPS_REPORTS:-/mnt/user/appdata/unraid-ops/reports}"   # set by install-host.sh from the container mount
H="$OUT/host"
mkdir -p "$H/smart"

# ---- SMART (JSON), skipping disks in standby (-n standby → exit 2, no spin-up)
for dev in /dev/sd? /dev/nvme?n1; do
  [ -b "$dev" ] || continue
  name=$(basename "$dev")
  smartctl -n standby -j -a "$dev" > "$H/smart/$name.json.tmp" 2>/dev/null
  rc=$?
  if [ $((rc & 2)) -ne 0 ] && grep -q '"power_mode"' "$H/smart/$name.json.tmp" 2>/dev/null; then
    rm -f "$H/smart/$name.json.tmp"        # standby: keep previous reading
  else
    mv -f "$H/smart/$name.json.tmp" "$H/smart/$name.json"
  fi
done
# drop readings for devices that disappeared
for f in "$H"/smart/*.json; do [ -b "/dev/$(basename "$f" .json)" ] || rm -f "$f"; done

# ---- filesystems the container can't stat
df -B1 --output=source,size,used,avail,pcent,target /boot /var/lib/docker /etc/libvirt /run /tmp 2>/dev/null > "$H/df.txt"

# ---- kernel hardware signals since boot
dmesg -T 2>/dev/null | grep -Ei 'mce:|Machine Check|Hardware Error|EDAC|AER:|PCIe Bus Error|NVRM: Xid|ata[0-9]+.*(hard resetting|SError|failed command)' \
  | tail -n 500 > "$H/dmesg_hw.txt"

# ---- pool filesystems
: > "$H/btrfs_stats.txt"
for mp in $(awk '$3=="btrfs" && $2 ~ "^/mnt/" {print $2}' /proc/mounts | sort -u); do
  btrfs device stats "$mp" 2>/dev/null | sed "s|^|$mp |" >> "$H/btrfs_stats.txt"
done
command -v zpool >/dev/null && zpool status -x > "$H/zpool.txt" 2>&1
cp /proc/meminfo "$H/meminfo.txt"

# ---- GPU (NVIDIA driver plugin)
command -v nvidia-smi >/dev/null && nvidia-smi \
  --query-gpu=name,driver_version,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,pstate \
  --format=csv > "$H/nvidia.csv" 2>/dev/null

# ---- sensors (Dynamix System Temp plugin provides lm_sensors)
command -v sensors >/dev/null && sensors -j > "$H/sensors.json" 2>/dev/null

date -Iseconds > "$H/collected_at"

# ---- relay analyzer verdict → Unraid notification (only when it changes)
N="$OUT/latest/notify.txt"
if [ -f "$N" ]; then
  IFS='|' read -r level subject desc < "$N"
  sum=$(md5sum "$N" | cut -d' ' -f1)
  last=$(cat "$H/.last_notify" 2>/dev/null)
  if [ "$sum" != "$last" ] && { [ "$level" = "crit" ] || [ "$level" = "warn" ]; }; then
    icon=warning; [ "$level" = "crit" ] && icon=alert
    /usr/local/emhttp/webGui/scripts/notify -e "unraid-ops" -s "$subject" -d "$desc" -i "$icon" \
      -l "/Settings/Userscripts" >/dev/null 2>&1
    echo "$sum" > "$H/.last_notify"
  fi
fi
exit 0
