"""
unraid-ops settings: one schema shared by the checks, the dashboard and the scheduler.

Precedence: /state/settings.json (saved from the Settings tab) > container env > default.
Secrets (Healthchecks/ntfy URLs, Docker Hub token) stay env-only and never appear here.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

STATE = Path(os.environ.get("STATE_DIR", "/state"))
FILE = STATE / "settings.json"
CRONTAB = Path(os.environ.get("CRONTAB_FILE", "/etc/crontabs/root"))
CRON_RE = re.compile(r"^(\S+\s+){4}\S+$")
CRON_FIELD = re.compile(r"^[0-9*/,\-]+$")

# key, env var, type, default, group, label, help, (min, max)
SCHEMA = [
    ("sched_health", "SCHED_HEALTH", "cron", "23 * * * *", "Schedule", "Health check",
     "Array, SMART relay, space. Doesn't spin up disks. Blank = off.", None),
    ("sched_daily", "SCHED_DAILY", "cron", "5 6 * * *", "Schedule", "Daily full check",
     "Health + mover + image updates + logs. Blank = off.", None),
    ("sched_weekly", "SCHED_WEEKLY", "cron", "15 3 * * 0", "Schedule", "Weekly deep scan",
     "Duplicates + deep mover scan at idle I/O priority. Spins up the array. Blank = off.", None),

    ("hdd_temp_warn", "HDD_TEMP_WARN", "int", 50, "Temperatures", "HDD warn °C", "", (30, 80)),
    ("hdd_temp_crit", "HDD_TEMP_CRIT", "int", 55, "Temperatures", "HDD critical °C", "", (30, 80)),
    ("ssd_temp_warn", "SSD_TEMP_WARN", "int", 65, "Temperatures", "SSD/NVMe warn °C", "", (30, 100)),
    ("ssd_temp_crit", "SSD_TEMP_CRIT", "int", 75, "Temperatures", "SSD/NVMe critical °C", "", (30, 100)),

    ("pool_warn", "POOL_WARN_PCT", "int", 80, "Space", "Pool warn %", "", (1, 100)),
    ("pool_crit", "POOL_CRIT_PCT", "int", 90, "Space", "Pool critical %", "", (1, 100)),
    ("array_warn", "ARRAY_DISK_WARN_PCT", "int", 95, "Space", "Array disk warn %", "", (1, 100)),
    ("log_warn", "LOGFS_WARN_PCT", "int", 70, "Space", "/var/log warn %", "", (1, 100)),
    ("docker_img_warn", "DOCKER_IMG_WARN_PCT", "int", 80, "Space", "docker.img warn %", "", (1, 100)),

    ("parity_days", "PARITY_MAX_AGE_DAYS", "int", 45, "Array & mover", "Parity check max age (days)", "", (1, 365)),
    ("mover_stale_days", "MOVER_STALE_DAYS", "int", 3, "Array & mover", "Files left on pool after (days)", "", (1, 90)),

    ("smart_counter_days", "SMART_COUNTER_DAYS", "int", 7, "SMART", "Counter change window (days)",
     "CRC errors and command timeouts are lifetime counters. Warn only if they rose within this many days; "
     "older, stable counts show as info. 0 = always warn on any non-zero count.", (0, 365)),

    ("log_hours", "LOG_HOURS", "int", 24, "Logs", "Log window (hours)",
     "Syslog and container logs are only checked this far back, so problems that are already gone stop warning.",
     (1, 168)),
    ("unassigned", "UNASSIGNED_DEVICES", "choice", "info", "Logs", "Unassigned devices",
     "Drives outside the array and pools (USB, Unassigned Devices): warn = treat like array disks, "
     "info = show without warning, ignore = leave out.", ["warn", "info", "ignore"]),
    ("boot_grace_min", "BOOT_GRACE_MIN", "int", 10, "Logs", "Boot grace (minutes)",
     "Ignore routine syslog lines (call traces, link down) and container errors this long after a boot "
     "or container start. I/O, filesystem, OOM and thermal errors are never ignored.", (0, 120)),
    ("container_err_warn", "CONTAINER_ERR_WARN", "int", 50, "Logs", "Container error lines to warn", "", (1, 100000)),
    ("container_ignore", "CONTAINER_IGNORE", "list", "", "Logs", "Containers to skip",
     "Comma-separated names; * wildcards allowed.", None),
    ("log_ignore", "LOG_IGNORE", "lines", "", "Logs", "Ignore lines matching",
     "One regular expression per line, applied to syslog and container logs.", None),

    ("dupe_shares", "DUPE_SHARES", "list", "media", "Duplicates", "Shares to scan", "Comma-separated.", None),
    ("dupe_min_size_mb", "DUPE_MIN_SIZE_MB", "int", 1, "Duplicates", "Minimum file size (MB)", "", (0, 100000)),
    ("dupe_retention_days", "DUPE_RETENTION_DAYS", "int", 30, "Duplicates", "Skip files newer than (days)", "", (0, 3650)),
    ("dupe_keep_prefer", "DUPE_KEEP_PREFER", "str", "", "Duplicates", "Prefer to keep paths matching",
     "Regular expression.", None),

    ("history_keep", "HISTORY_KEEP", "int", 60, "Reports", "Runs kept in history", "", (5, 2000)),
]
BY_KEY = {s[0]: s for s in SCHEMA}


def _coerce(spec, v):
    key, _, typ, _, _, label, _, rng = spec
    if typ == "int":
        try:
            v = int(str(v).strip())
        except ValueError:
            raise ValueError(f"{label}: not a whole number")
        if rng and not rng[0] <= v <= rng[1]:
            raise ValueError(f"{label}: must be {rng[0]}–{rng[1]}")
        return v
    v = str(v)
    if typ == "choice":
        v = v.strip().lower()
        if v not in rng:
            raise ValueError(f"{label}: one of {', '.join(rng)}")
        return v
    if typ == "cron":
        v = " ".join(v.split())
        if v and not (CRON_RE.match(v) and all(CRON_FIELD.match(f) for f in v.split())):
            raise ValueError(f"{label}: needs 5 cron fields using digits * / , - (e.g. 0 */2 * * *)")
        return v
    if typ == "list":
        return ",".join(x.strip() for x in v.split(",") if x.strip())
    if typ == "lines":
        lines = [x.strip() for x in v.splitlines() if x.strip()]
        for x in lines:
            try:
                re.compile(x)
            except re.error as e:
                raise ValueError(f"{label}: bad regex {x!r}: {e}")
        return "\n".join(lines)
    if typ == "str" and key == "dupe_keep_prefer" and v:
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"{label}: bad regex: {e}")
    return v.strip()


def saved() -> dict:
    try:
        d = json.loads(FILE.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def load() -> dict:
    """Effective values: saved > env > default."""
    sv, out = saved(), {}
    for spec in SCHEMA:
        key, env, typ, default = spec[:4]
        for src in (sv.get(key), os.environ.get(env)):
            if src is not None:
                try:
                    out[key] = _coerce(spec, src)
                    break
                except ValueError:
                    pass
        else:
            out[key] = default
    return out


def describe() -> list[dict]:
    sv, eff = saved(), load()
    rows = []
    for key, env, typ, default, group, label, hlp, rng in SCHEMA:
        src = "saved" if key in sv else "env" if os.environ.get(env) is not None else "default"
        rows.append({"key": key, "env": env, "type": typ, "default": default, "group": group, "label": label,
                     "help": hlp, "min": rng[0] if rng and typ == "int" else None,
                     "max": rng[1] if rng and typ == "int" else None, "choices": rng if typ == "choice" else None,
                     "value": eff[key], "source": src})
    return rows


def save(changes: dict) -> dict:
    """changes: {key: value | None}; None resets to env/default. Raises ValueError on bad input."""
    sv = saved()
    for k, v in changes.items():
        if k not in BY_KEY:
            raise ValueError(f"unknown setting {k!r}")
        if v is None:
            sv.pop(k, None)
        else:
            sv[k] = _coerce(BY_KEY[k], v)
    eff = {**load(), **{k: v for k, v in sv.items()}}
    for a, b, lbl in (("hdd_temp_warn", "hdd_temp_crit", "HDD"), ("ssd_temp_warn", "ssd_temp_crit", "SSD"),
                      ("pool_warn", "pool_crit", "Pool")):
        if eff[a] >= eff[b]:
            raise ValueError(f"{lbl}: warn must be below critical")
    STATE.mkdir(parents=True, exist_ok=True)
    tmp = FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(sv, indent=1, sort_keys=True))
    tmp.replace(FILE)
    apply_cron()
    return sv


def crontab_text(s: dict | None = None) -> str:
    s = s or load()
    run = "python3 /app/unraid_ops.py"
    lines = ["# generated by unraid-ops from Settings — edit in the dashboard, not here"]
    if s["sched_health"]:
        lines.append(f"{s['sched_health']}  {run} health >> /reports/cron.log 2>&1")
    if s["sched_daily"]:
        lines.append(f"{s['sched_daily']}  {run} daily >> /reports/cron.log 2>&1")
    if s["sched_weekly"]:
        lines.append(f"{s['sched_weekly']}  MOVER_DEEP=1 nice -n 19 ionice -c3 {run} all >> /reports/cron.log 2>&1")
    return "\n".join(lines) + "\n"


def apply_cron() -> bool:
    """Rewrite the crontab and tell busybox crond to reload it (cron.update, checked every minute)."""
    try:
        CRONTAB.parent.mkdir(parents=True, exist_ok=True)
        CRONTAB.write_text(crontab_text())
        (CRONTAB.parent / "cron.update").write_text(CRONTAB.name + "\n")
        return True
    except OSError:
        return False


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["apply-cron"]:
        print("crontab applied" if apply_cron() else "crontab not writable")
    else:
        print(json.dumps(load(), indent=1))
