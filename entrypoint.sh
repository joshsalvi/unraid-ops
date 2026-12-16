#!/bin/sh
# unraid-ops: scheduled checks (crond) + dashboard (foreground).
mkdir -p /reports /state
[ -f /reports/cron.log ] && tail -n 2000 /reports/cron.log > /reports/cron.log.tmp && mv /reports/cron.log.tmp /reports/cron.log
# first report on start (no duplicate scan)
python3 /app/unraid_ops.py daily >> /reports/cron.log 2>&1 &
crond -b -l 8
if [ "${UI_ENABLED:-true}" = "true" ]; then
  exec python3 /app/ui/server.py
else
  exec tail -f /dev/null
fi
