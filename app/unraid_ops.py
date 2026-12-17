#!/usr/bin/env python3
"""unraid-ops — read-only analyzer for Unraid: health, SMART, space, mover, duplicates,
container/plugin updates, and log review. Stdlib only. Never deletes or modifies anything.

Subcommands: health | mover | dupes | updates | logs | all
Reports land in $OUT_DIR/latest (overwritten) and $OUT_DIR/history/<timestamp> (rotated).
"""
from __future__ import annotations

import argparse
import configparser
import csv
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

# ---------------------------------------------------------------- config
E = os.environ.get
OUT = Path(E("OUT_DIR", "/reports"))
STATE = Path(E("STATE_DIR", "/state"))
H = Path(E("HOST_ROOT", "/host"))
HOSTDATA = OUT / "host"                       # written by host/unraid-ops-host.sh

sys.path.insert(0, str(Path(__file__).parent))
import settings as _settings  # noqa: E402
S = _settings.load()             # Settings tab > env > default
T = {k: S[k] for k in ("hdd_temp_warn", "hdd_temp_crit", "ssd_temp_warn", "ssd_temp_crit", "pool_warn",
                       "pool_crit", "array_warn", "log_warn", "docker_img_warn", "parity_days", "mover_stale_days")}
DUPE_SHARES = [x for x in S["dupe_shares"].split(",") if x]
RETENTION_DAYS = S["dupe_retention_days"]
DUPE_MIN_SIZE = S["dupe_min_size_mb"] * 1024 * 1024
DUPE_EXCLUDE = [p.strip() for p in E("DUPE_EXCLUDE",
    "*/.Recycle.Bin/*,*/@eaDir/*,*/.trash*/*,*/lost+found/*,*.partial,*.!qB,*.part").split(",") if p.strip()]
DUPE_KEEP_PREFER = S["dupe_keep_prefer"]   # regex; matching path is kept
DUPE_AGE_BASIS = E("DUPE_AGE_BASIS", "both")  # both | mtime | ctime — "both" also defers fresh copies of old files
MOVER_DEEP = E("MOVER_DEEP", "0") == "1"        # scans array disks (spins them up)
LOG_HOURS = S["log_hours"]
UNASSIGNED = S["unassigned"]   # warn | info | ignore
HISTORY_KEEP = S["history_keep"]
SMART_COUNTER_DAYS = S["smart_counter_days"]
BOOT_GRACE = S["boot_grace_min"] * 60
CONTAINER_ERR_WARN = S["container_err_warn"]
CONTAINER_IGNORE = [x for x in S["container_ignore"].split(",") if x]
LOG_IGNORE = [re.compile(x, re.I) for x in S["log_ignore"].splitlines() if x]
HC_PING_URL = E("HC_PING_URL", "").rstrip("/")
NTFY_URL = E("NTFY_URL", "")
NONPOOL = re.compile(r"^(disk\d+|user0?|disks|remotes|addons|rootshare|cache_mover_tmp)$")
SEV = {"crit": 3, "warn": 2, "info": 1, "ok": 0}

findings: list[dict] = []
data: dict = {}


def add(sev: str, area: str, msg: str, fix: str = "", **extra):
    findings.append({"sev": sev, "area": area, "msg": msg, "fix": fix, **extra})


def human(n: float) -> str:
    for u in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(n) < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} EiB"


def sh(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def read_ini(path: Path) -> dict[str, dict[str, str]]:
    """Unraid .ini/.cfg: quoted values, optional sections."""
    if not path.exists():
        return {}
    txt = path.read_text(errors="replace")
    if not txt.lstrip().startswith("["):
        txt = "[_]\n" + txt
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    try:
        cp.read_string(txt)
    except configparser.Error:
        return {}
    return {s.strip('"'): {k: v.strip().strip('"') for k, v in cp[s].items()} for s in cp.sections()}


def to_int(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def db() -> sqlite3.Connection:
    STATE.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(STATE / "unraid_ops.sqlite")
    c.executescript("""
      CREATE TABLE IF NOT EXISTS usage(ts INTEGER, mount TEXT, used INTEGER, total INTEGER);
      CREATE TABLE IF NOT EXISTS hashes(dev INTEGER, ino INTEGER, size INTEGER, mtime INTEGER,
            part TEXT, full TEXT, PRIMARY KEY(dev, ino));
      CREATE TABLE IF NOT EXISTS seen(fp TEXT PRIMARY KEY, first INTEGER, last INTEGER);
      CREATE TABLE IF NOT EXISTS smart_hist(serial TEXT, attr INTEGER, val INTEGER, ts INTEGER);
    """)
    return c


# ---------------------------------------------------------------- mounts / pools
def pools() -> list[str]:
    names = set()
    pdir = H / "boot/config/pools"
    if pdir.is_dir():
        names |= {p.stem for p in pdir.glob("*.cfg")}
    mnt = H / "mnt"
    if mnt.is_dir():
        for p in mnt.iterdir():
            if p.is_dir() and not NONPOOL.match(p.name) and os.path.ismount(p):
                names.add(p.name)
    return sorted(names)


def array_disks() -> list[str]:
    mnt = H / "mnt"
    if not mnt.is_dir():
        return []
    return sorted((p.name for p in mnt.iterdir() if re.fullmatch(r"disk\d+", p.name)),
                  key=lambda s: int(s[4:]))


def usage(path: Path):
    try:
        u = shutil.disk_usage(path)
        return u.used, u.total
    except OSError:
        return None


# ---------------------------------------------------------------- assigned vs unassigned
_ASSIGNED: set[str] | None = None


def assigned_devices() -> set[str]:
    """Kernel names (sdb, nvme0n1) of array and pool devices; anything else is unassigned."""
    global _ASSIGNED
    if _ASSIGNED is None:
        _ASSIGNED = {d["device"] for d in read_ini(H / "emhttp/disks.ini").values() if d.get("device")}
        _ASSIGNED |= {re.sub(r"n\d+$", "", x) for x in _ASSIGNED if x.startswith("nvme")}  # nvme0n1 -> nvme0
    return _ASSIGNED


def unassigned(dev: str) -> bool:
    a = assigned_devices()
    return bool(a) and dev not in a and re.sub(r"n\d+$", "", dev) not in a


def ua_sev(dev: str, sev: str) -> str | None:
    """Severity for a finding about `dev`, after the Unassigned devices setting. None = drop."""
    if not unassigned(dev) or UNASSIGNED == "warn":
        return sev
    return None if UNASSIGNED == "ignore" else "info"


DEV_IN_LINE = re.compile(r"\b(sd[a-z]{1,2}|nvme\d+(?:n\d+)?)(?:p?\d+)?\b")


# ---------------------------------------------------------------- HEALTH
def check_health():
    var = read_ini(H / "emhttp/var.ini").get("_", {})
    disks = read_ini(H / "emhttp/disks.ini")
    data["unraid_version"] = var.get("version", "unknown")
    v = data["unraid_version"]
    m = re.match(r"(\d+)\.(\d+)", v)
    if m and (int(m[1]), int(m[2])) < (7, 2):
        add("warn", "os", f"Unraid {v}: GraphQL API is not built in before 7.2; 7.2.x line is EOL.",
            "Plan upgrade to current 7.3.x stable after a flash backup (Main → Flash → Flash Backup).")

    # array state
    st = var.get("mdState", "")
    data["array_state"] = st
    if st and st != "STARTED":
        add("crit", "array", f"Array state is {st}.")
    # Judge each slot, not var.ini's mdNumDisabled/mdNumInvalid: Unraid counts the empty Parity 2 slot of every
    # single-parity array as disabled (DISK_NP_DSBL), so those totals read 1 on healthy hosts.
    bad = []
    for n, d in disks.items():
        st = d.get("status", "")
        if n == "parity2" and st.startswith("DISK_NP"):
            continue                                   # unassigned second parity: normal
        if re.search(r"DSBL|INVALID|WRONG|MISSING|EMULATED", st):
            bad.append((n, st, d.get("id", "")))
    for n, st, i in bad:
        if st.startswith("DISK_NP"):
            fix = ("The slot has no disk but is marked disabled, so Unraid emulates its data from parity. If you "
                   "removed this disk on purpose and moved its data off: Tools → New Config (keep assignments) and "
                   "rebuild parity. Otherwise reinstall the disk.")
        elif "WRONG" in st:
            fix = "A different disk is in this slot than Unraid expects. Check the assignment on Main before starting."
        else:
            fix = ("Main shows this slot with a red X / emulated. Check its cabling and SMART, then rebuild onto it "
                   "(stop array, unassign, start, stop, reassign, start). Don't run a correcting parity check while "
                   "a disk is emulated.")
        add("crit", "array", f"{n} is {st}{' (' + i + ')' if i else ''}.", fix)
    if not disks and any(to_int(var.get(k)) for k in ("mdNumDisabled", "mdNumInvalid", "mdNumMissing")):
        add("info", "array", "Unraid reports disabled/invalid slots but disks.ini wasn't readable to name them.",
            "On single-parity arrays this is usually just the empty Parity 2 slot.")
    # parity
    if to_int(var.get("mdResync")) > 0:
        pos, size = to_int(var.get("mdResyncPos")), to_int(var.get("mdResyncSize"), 1)
        add("info", "parity", f"Parity operation running: {100*pos/max(size,1):.1f}%.")
    synced = to_int(var.get("sbSynced"))
    if synced:
        age = (time.time() - synced) / 86400
        data["parity_last_days"] = round(age, 1)
        if age > T["parity_days"]:
            add("warn", "parity", f"Last parity check {age:.0f} days ago.",
                "Schedule monthly non-correcting check (Settings → Scheduler) or install Parity Check Tuning.")
    if to_int(var.get("sbSyncErrs")) > 0:
        add("warn", "parity", f"Last parity check reported {var.get('sbSyncErrs')} sync errors.",
            "Non-zero after an unclean shutdown is expected once; recurring errors → check RAM (memtest) and cabling.")

    # per-disk
    rows = []
    for name, d in disks.items():
        status = d.get("status", "")
        if status.startswith("DISK_NP") or not d.get("device"):
            continue
        temp = d.get("temp", "*")
        rot = d.get("rotational", "1") == "1"
        errs = to_int(d.get("numErrors"))
        color = d.get("color", "")
        row = {"name": name, "device": d.get("device"), "id": d.get("id", ""), "status": status,
               "temp": temp, "errors": errs, "color": color, "fs": d.get("fsType", ""),
               "rotational": rot}
        rows.append(row)
        if status not in ("DISK_OK", "") and not re.search(r"DSBL|INVALID|WRONG|MISSING|EMULATED", status):
            add("crit", "disk", f"{name} ({d.get('id','')}) status {status}.")   # array-state ones reported above
        if "red" in color:
            add("crit", "disk", f"{name} flagged red ({color}).")
        elif "yellow" in color and not status.startswith("DISK_OK"):
            add("warn", "disk", f"{name} flagged yellow ({color}).")
        if errs:
            add("warn", "disk", f"{name}: {errs} read/write errors since boot.",
                "Check SMART + cabling; errors with clean SMART usually = cable/backplane/HBA.")
        if temp.isdigit():
            t = int(temp)
            w, c = (T["hdd_temp_warn"], T["hdd_temp_crit"]) if rot else (T["ssd_temp_warn"], T["ssd_temp_crit"])
            if t >= c:
                add("crit", "thermal", f"{name} at {t}°C.", "Check airflow/fan curves.")
            elif t >= w:
                add("warn", "thermal", f"{name} at {t}°C.")
    data["disks"] = rows

    check_smart()
    check_space()
    check_host_misc()


SMART_ATTR = {5: "Reallocated_Sector_Ct", 187: "Reported_Uncorrect", 188: "Command_Timeout",
              197: "Current_Pending_Sector", 198: "Offline_Uncorrectable", 199: "UDMA_CRC_Error_Count"}


COUNTER_ATTRS = {188: "Command timeouts usually come from cabling, power or controller resets, not the platters.",
                 199: "CRC errors are cabling/backplane faults; reseat or replace that SATA cable."}


def smart_counter(dev, model, serial, attr, raw):
    """Lifetime counters (CRC, command timeout) only matter when they grow.
    History lives in smart_hist; a value first seen earlier (seen table) keeps its original date."""
    name = SMART_ATTR[attr]
    now = int(time.time())
    with db() as c:
        row = c.execute("SELECT val, ts FROM smart_hist WHERE serial=? AND attr=? ORDER BY ts DESC LIMIT 1",
                        (serial, attr)).fetchone()
        if row is None or raw > row[0]:
            first = c.execute("SELECT first FROM seen WHERE fp=?", (f"smart:{serial}:{attr}:{raw}",)).fetchone()
            ts = first[0] if (row is None and first) else now
            c.execute("INSERT INTO smart_hist VALUES (?,?,?,?)", (serial, attr, raw, ts))
            prev = row[0] if row else None
            row = (raw, ts)
        else:
            prev = None
        base = c.execute("SELECT MIN(val) FROM smart_hist WHERE serial=? AND attr=?", (serial, attr)).fetchone()[0]
    c.close()
    if raw <= 0:
        return
    since = dt.datetime.fromtimestamp(row[1]).strftime("%b %d")
    recent = SMART_COUNTER_DAYS == 0 or now - row[1] < SMART_COUNTER_DAYS * 86400
    grew = f" (was {prev})" if prev is not None else ""
    if recent:
        add("warn", "smart", f"{dev} {model} {serial}: {name}={raw}, rose {since}{grew}.",
            COUNTER_ATTRS[attr] + " Rising again after a fix means the fix didn't hold.",
            fp=f"smart:{serial}:{attr}:{raw}")
    else:
        add("info", "smart", f"{dev} {model} {serial}: {name}={raw}, unchanged since {since}.",
            f"Historical count{' (first recorded ' + str(base) + ')' if base != raw else ''}; "
            "warns again only if it rises.", fp=f"smart-stable:{serial}:{attr}")


def apply_unassigned_smart(start: int) -> None:
    """Findings check_smart added (from index `start`) for unassigned drives: downgrade or drop."""
    keep = findings[:start]
    for f in findings[start:]:
        dev = f["msg"].split(" ", 1)[0]
        sev = ua_sev(dev, f["sev"]) if f["area"] == "smart" and f["sev"] != "info" else f["sev"]
        if sev is None:
            continue
        if sev != f["sev"]:
            f = {**f, "sev": sev, "msg": "(unassigned) " + f["msg"]}
        keep.append(f)
    findings[:] = keep


def check_smart():
    start = len(findings)
    try:
        _check_smart()
    finally:
        apply_unassigned_smart(start)


def _check_smart():
    sdir = HOSTDATA / "smart"
    if not sdir.is_dir():
        add("info", "smart", "No host SMART data yet.", "Install host/unraid-ops-host.sh in User Scripts (hourly).")
        return
    out = []
    for f in sorted(sdir.glob("*.json")):
        try:
            j = json.loads(f.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        dev = f.stem
        if j.get("smartctl", {}).get("exit_status", 0) & 2 and "power_mode" not in json.dumps(j):
            continue
        if ua_sev(dev, "warn") is None:
            continue
        model = j.get("model_name", "")
        serial = j.get("serial_number", "")
        rec = {"dev": dev, "model": model, "serial": serial,
               "passed": j.get("smart_status", {}).get("passed"),
               "hours": j.get("power_on_time", {}).get("hours")}
        if rec["passed"] is False:
            add("crit", "smart", f"{dev} {model} {serial}: SMART overall-health FAILED.", "Replace drive.")
        for a in j.get("ata_smart_attributes", {}).get("table", []):
            if a.get("id") in SMART_ATTR:
                raw = to_int(a.get("raw", {}).get("value"))
                if a["id"] in (188, 199) and raw > 0xFFFF:   # Seagate packs 3x16-bit counters; low word = count
                    raw &= 0xFFFF
                rec[SMART_ATTR[a["id"]]] = raw
                if a["id"] in COUNTER_ATTRS:
                    smart_counter(dev, model, serial, a["id"], raw)
                elif raw > 0:
                    sev = "crit" if a["id"] in (197, 198) else "warn"
                    add(sev, "smart", f"{dev} {model} {serial}: {SMART_ATTR[a['id']]}={raw}.",
                        "Track growth; replace if rising. Run an extended SMART test.",
                        fp=f"smart:{serial}:{a['id']}:{raw}")
        nv = j.get("nvme_smart_health_information_log")
        if nv:
            rec.update({"pct_used": nv.get("percentage_used"), "media_errors": nv.get("media_errors"),
                        "spare": nv.get("available_spare"), "crit_warn": nv.get("critical_warning")})
            if to_int(nv.get("critical_warning")):
                add("crit", "smart", f"{dev} NVMe critical_warning={nv.get('critical_warning')}.")
            if to_int(nv.get("media_errors")):
                add("warn", "smart", f"{dev} NVMe media_errors={nv.get('media_errors')}.")
            if to_int(nv.get("percentage_used")) >= 80:
                add("warn", "smart", f"{dev} NVMe wear {nv.get('percentage_used')}%.", "Plan replacement.")
        st = j.get("ata_smart_self_test_log", {}).get("standard", {}).get("table", [])
        if st:
            rec["last_selftest"] = st[0].get("status", {}).get("string")
            if not st[0].get("status", {}).get("passed", True):
                add("crit", "smart", f"{dev} last self-test failed: {rec['last_selftest']}.")
        out.append(rec)
    data["smart"] = out


def check_space():
    con = db()
    now = int(time.time())
    rows = []
    for p in pools():
        u = usage(H / "mnt" / p)
        if not u:
            continue
        used, total = u
        pct = 100 * used / total if total else 0
        con.execute("INSERT INTO usage VALUES(?,?,?,?)", (now, p, used, total))
        # growth over 7 days
        r = con.execute("SELECT ts, used FROM usage WHERE mount=? AND ts<=? ORDER BY ts DESC LIMIT 1",
                        (p, now - 7 * 86400)).fetchone()
        rate = (used - r[1]) / ((now - r[0]) / 86400) if r and now > r[0] else None
        days_full = (total - used) / rate if rate and rate > 0 else None
        rows.append({"mount": p, "kind": "pool", "used": used, "total": total, "pct": round(pct, 1),
                     "growth_per_day": rate, "days_to_full": days_full})
        if pct >= T["pool_crit"]:
            add("crit", "space", f"Pool '{p}' {pct:.0f}% full ({human(total-used)} free).",
                "Run mover now; check for stranded files in mover report; raise Minimum Free Space.")
        elif pct >= T["pool_warn"]:
            add("warn", "space", f"Pool '{p}' {pct:.0f}% full.", "See mover report.")
        if days_full is not None and days_full < 14:
            add("warn", "space", f"Pool '{p}' projected full in {days_full:.1f} days at current growth.")
    for d in array_disks():
        u = usage(H / "mnt" / d)
        if not u:
            continue
        used, total = u
        pct = 100 * used / total if total else 0
        rows.append({"mount": d, "kind": "array", "used": used, "total": total, "pct": round(pct, 1)})
        if pct >= T["array_warn"]:
            add("warn", "space", f"{d} {pct:.0f}% full.", "Check share Minimum Free Space ≥ largest file size; "
                "split level can force writes onto a full disk.")
    u = usage(H / "mnt/user")
    if u:
        rows.append({"mount": "user", "kind": "total", "used": u[0], "total": u[1],
                     "pct": round(100 * u[0] / u[1], 1) if u[1] else 0})
    u = usage(H / "log")
    if u and u[1]:
        pct = 100 * u[0] / u[1]
        rows.append({"mount": "/var/log", "kind": "tmpfs", "used": u[0], "total": u[1], "pct": round(pct, 1)})
        if pct >= T["log_warn"]:
            add("crit" if pct > 90 else "warn", "space", f"/var/log tmpfs {pct:.0f}% full.",
                "Something is log-spamming (see logs report). Full /var/log breaks the WebGUI.")
    # host-reported filesystems (docker.img, flash)
    dff = HOSTDATA / "df.txt"
    if dff.exists():
        for line in dff.read_text().splitlines()[1:]:
            f = line.split()
            if len(f) >= 6 and f[2].isdigit():
                used, total, mp = int(f[2]), int(f[1]), f[5]
                pct = 100 * used / total if total else 0
                rows.append({"mount": mp, "kind": "host", "used": used, "total": total, "pct": round(pct, 1)})
                if mp == "/var/lib/docker" and pct >= T["docker_img_warn"]:
                    add("warn", "docker", f"Docker vdisk {pct:.0f}% full.",
                        "A container is writing inside its image (missing volume map) — check `docker system df -v`.")
                if mp == "/boot" and pct >= 85:
                    add("warn", "flash", f"Flash/boot {pct:.0f}% full.", "Remove old previous/ and plugin archives.")
    con.commit()
    con.close()
    data["space"] = rows


HW_PATTERNS = {
    "mce": r"(Machine Check|mce:|Hardware Error)",
    "edac": r"EDAC.*(CE|UE|error)",
    "pcie_aer": r"(AER: (Corrected|Uncorrected|Multiple)|PCIe Bus Error|BadTLP|BadDLLP|RxErr|Receiver Error)",
    "nvidia_xid": r"NVRM: Xid",
}


def check_host_misc():
    hw = HOSTDATA / "dmesg_hw.txt"
    if hw.exists():
        txt = hw.read_text(errors="replace")
        for k, pat in HW_PATTERNS.items():
            n = sum(1 for l in txt.splitlines() if re.search(pat, l))
            if n:
                sev = "crit" if k in ("mce", "edac") else "warn"
                add(sev, "hardware", f"{n} kernel '{k}' events since boot.",
                    {"mce": "Run memtest86+; check CPU/RAM (XMP off on 13th-gen i9 if unstable; update BIOS for Intel 0x12B+ microcode).",
                     "edac": "ECC events — identify DIMM via edac-util.",
                     "pcie_aer": "PCIe link errors — reseat card, try pcie_aspm=off.",
                     "nvidia_xid": "GPU driver fault — check driver version / power."}[k])
    nv = HOSTDATA / "nvidia.csv"
    if nv.exists():
        data["gpu"] = nv.read_text().strip()
    for f in ("btrfs_stats.txt",):
        p = HOSTDATA / f
        if p.exists():
            bad = [l for l in p.read_text().splitlines() if re.search(r"\s[1-9]\d*$", l)]
            if bad:
                add("crit", "pool-fs", f"btrfs device errors: {'; '.join(bad[:4])}",
                    "Run scrub; non-zero corruption_errs = check RAM/cables. Reset with `btrfs dev stats -z` after fixing.")
    zp = HOSTDATA / "zpool.txt"
    if zp.exists():
        t = zp.read_text()
        if t.strip() and not re.search(r"all pools are healthy|no pools available", t):
            add("crit", "pool-fs", "zpool status reports a problem.", "See host/zpool.txt", detail=t[:1500])
    mem = HOSTDATA / "meminfo.txt"
    if mem.exists():
        m = dict(re.findall(r"(\w+):\s+(\d+)", mem.read_text()))
        tot, avail = to_int(m.get("MemTotal")), to_int(m.get("MemAvailable"))
        if tot and avail / tot < 0.1:
            add("warn", "memory", f"MemAvailable {100*avail/tot:.0f}% of RAM.", "Cap container memory (--memory).")


# ---------------------------------------------------------------- MOVER
def share_cfgs() -> dict[str, dict]:
    out = {}
    for f in sorted((H / "boot/config/shares").glob("*.cfg")):
        if f.name.startswith("._"):      # macOS AppleDouble sidecars
            continue
        out[f.stem] = read_ini(f).get("_", {})
    return out


def walk_stats(root: Path, older_than: float | None = None, limit: int = 200000):
    """Yield (path, lstat) for regular files; skips symlinks."""
    n = 0
    for dp, dns, fns in os.walk(root, followlinks=False):
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                s = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(s.st_mode):
                continue
            if older_than is not None and s.st_mtime > older_than:
                continue
            n += 1
            yield p, s
            if n >= limit:
                return


def check_mover():
    shares = share_cfgs()
    pl = pools()
    disks = array_disks()
    stale_cut = time.time() - T["mover_stale_days"] * 86400
    rep = {"shares": [], "pools": pl, "deep": MOVER_DEEP}

    # plugin + mover state
    plg = H / "boot/config/plugins/ca.mover.tuning.plg"
    if plg.exists():
        t = plg.read_text(errors="replace")
        ver = re.search(r'ENTITY\s+version\s+"([^"]+)"', t)
        rep["mover_tuning_version"] = ver[1] if ver else "?"
        if re.search(r"R3yn4ld|hugenbd", t) and "masterwishx" not in t:
            add("warn", "mover", "Mover Tuning installed from a deprecated fork.",
                "Reinstall from masterwishx: plugin install https://raw.githubusercontent.com/masterwishx/"
                "ca.mover.tuning/master/plugins/ca.mover.tuning.plg")
        cfg = read_ini(H / "boot/config/plugins/ca.mover.tuning/ca.mover.tuning.cfg").get("_", {})
        rep["mover_tuning_cfg"] = cfg
    else:
        rep["mover_tuning_version"] = None
    pidf = H / "run/mover.pid"
    rep["mover_running"] = pidf.exists()
    if pidf.exists():
        age_h = (time.time() - pidf.stat().st_mtime) / 3600
        rep["mover_running_hours"] = round(age_h, 1)
        if age_h > 12:
            add("warn", "mover", f"mover.pid present for {age_h:.0f} h.",
                "Long run usually = millions of small files or a file open by a container (mover skips in-use files).")

    # syslog mover lines
    sl = H / "log/syslog"
    if sl.exists():
        lines = [l for l in tail(sl, 40000) if re.search(r"\b(mover|move):", l)]
        rep["syslog_last"] = lines[-15:]
        errs = [l for l in lines if re.search(r"(No space left|File exists|error|Input/output)", l, re.I)]
        if errs:
            add("warn", "mover", f"{len(errs)} mover error lines in syslog.", "See mover.json syslog_errors.")
        rep["syslog_errors"] = errs[-30:]

    for name, c in shares.items():
        use = c.get("shareUseCache", "no")
        prim = c.get("shareCachePool", "") or "cache"
        sec = c.get("shareCachePool2", "")
        row = {"share": name, "useCache": use, "pool": prim if use != "no" else "", "secondary": sec,
               "floor": c.get("shareFloor", ""), "allocator": c.get("shareAllocator", ""),
               "splitLevel": c.get("shareSplitLevel", "")}
        # system shares must live on a pool
        if name in ("appdata", "system", "domains") and use in ("yes", "no") and pl:
            add("warn", "mover", f"Share '{name}' useCache={use} → lives on the array (slow, keeps disks spun).",
                f"Set primary storage = pool, secondary = none (cache 'only') or array with mover → pool ('prefer'). "
                f"Stop Docker/VM service first, then run mover.")
        # files stranded on pool for array-destined shares
        on_pools = [p for p in pl if (H / "mnt" / p / name).is_dir()]
        stranded = []
        for p in on_pools:
            if use == "yes" and p == prim:
                cnt = size = 0
                for _, s in walk_stats(H / "mnt" / p / name, older_than=stale_cut, limit=50000):
                    cnt += 1
                    size += s.st_size
                if cnt:
                    row["pending_old_files"] = cnt
                    row["pending_old_bytes"] = size
                    add("warn", "mover", f"'{name}': {cnt} files ({human(size)}) on '{p}' older than "
                        f"{T['mover_stale_days']} d not moved.",
                        "Mover skips files open by a container, and Mover Tuning age/threshold filters may hold them. "
                        "Check mover log; test with Mover Tuning 'Test Mode'.")
            elif use == "no" or (use in ("yes", "prefer", "only") and p != prim and p != sec):
                cnt = sum(1 for _ in walk_stats(H / "mnt" / p / name, limit=20000))
                if cnt:
                    stranded.append((p, cnt))
        for p, cnt in stranded:
            add("warn", "mover", f"'{name}': {cnt} files on pool '{p}' that this share's settings never move.",
                "Mover ignores pools a share isn't assigned to. Move manually: "
                f"rsync -avX --remove-source-files /mnt/{p}/{name}/ /mnt/disk1/{name}/ (pick target disk).")
        if MOVER_DEEP and use in ("only", "prefer") and disks:
            on_array = [d for d in disks if (H / "mnt" / d / name).is_dir()]
            if on_array:
                row["on_array_disks"] = on_array
                add("warn" if use == "only" else "info", "mover",
                    f"'{name}' ({use}) has data on {', '.join(on_array)}.",
                    "For 'prefer'/array→pool: stop services using it, then run mover.")
        rep["shares"].append(row)

    if MOVER_DEEP:
        rep["shadowed"] = find_shadowed(list(shares.keys()), pl, disks)

    # tuning recommendations from pool fill + growth
    sp = {r["mount"]: r for r in data.get("space", [])}
    recs = []
    for p in pl:
        r = sp.get(p)
        if not r:
            continue
        g = r.get("growth_per_day")
        free = r["total"] - r["used"]
        if g and g > 0:
            recs.append(f"Pool '{p}': grows {human(g)}/day; {human(free)} free → set Mover Tuning "
                        f"threshold ≈ {max(50, min(85, int(100 - 100 * (3 * g) / r['total'])))}% so 3 days of "
                        "ingest always fit, and run mover nightly.")
        if r["pct"] > 70:
            recs.append(f"Pool '{p}' at {r['pct']}% — set each share's Minimum Free Space ≥ largest single "
                        "file you write (e.g. 50–100 GB for 4K remuxes) so writes overflow to array instead of failing.")
    rep["recommendations"] = recs
    data["mover"] = rep


def find_shadowed(shares, pl, disks, limit=500):
    """Same logical path on >1 physical device → only one is visible in /mnt/user."""
    loc = defaultdict(list)
    for name in shares:
        for dev in pl + disks:
            root = H / "mnt" / dev / name
            if not root.is_dir():
                continue
            for p, s in walk_stats(root, limit=400000):
                rel = os.path.relpath(p, H / "mnt" / dev)
                loc[rel].append(dev)
    out = [{"path": f"/mnt/user/{k}", "devices": v} for k, v in loc.items() if len(v) > 1]
    if out:
        add("warn", "mover", f"{len(out)} files exist on more than one disk/pool under the same path.",
            "Mover won't overwrite: these block moves and waste space. Review mover.json → shadowed.")
    return out[:limit]


def tail(path: Path, n: int) -> list[str]:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - n * 200))
            return f.read().decode("utf-8", "replace").splitlines()[-n:]
    except OSError:
        return []


# ---------------------------------------------------------------- DUPES
def file_hash(path: str, size: int, partial: bool) -> str:
    h = hashlib.blake2b(digest_size=20)
    chunk = 1 << 20
    with open(path, "rb") as f:
        if partial:
            h.update(f.read(chunk))
            if size > 2 * chunk:
                f.seek(size - chunk)
                h.update(f.read(chunk))
            h.update(str(size).encode())
        else:
            while b := f.read(4 << 20):
                h.update(b)
    return h.hexdigest()


def check_dupes():
    con = db()
    cut = time.time() - RETENTION_DAYS * 86400
    roots = []
    for dev in pools() + array_disks():
        for sh_ in DUPE_SHARES:
            r = H / "mnt" / dev / sh_
            if r.is_dir():
                roots.append((dev, r))
    by_inode: dict[tuple, dict] = {}
    hardlink_groups = 0
    for dev, root in roots:
        for p, s in walk_stats(root, limit=5_000_000):
            if s.st_size < DUPE_MIN_SIZE:
                continue
            if any(fnmatch.fnmatch(p, pat) for pat in DUPE_EXCLUDE):
                continue
            key = (s.st_dev, s.st_ino)
            rel = os.path.relpath(p, H / "mnt" / dev)
            if key in by_inode:                     # hardlink → same data, not a dupe
                by_inode[key]["links"].append(rel)
                hardlink_groups += 1
                continue
            by_inode[key] = {"path": p, "rel": rel, "dev": dev, "size": s.st_size,
                             "mtime": s.st_mtime, "ctime": s.st_ctime, "key": key, "links": []}
    by_size = defaultdict(list)
    for v in by_inode.values():
        by_size[v["size"]].append(v)
    cand = [g for g in by_size.values() if len(g) > 1]

    def cached(v, col):
        r = con.execute(f"SELECT {col} FROM hashes WHERE dev=? AND ino=? AND size=? AND mtime=?",
                        (v["key"][0], v["key"][1], v["size"], int(v["mtime"]))).fetchone()
        return r[0] if r and r[0] else None

    def store(v, col, h):
        con.execute(f"INSERT INTO hashes(dev,ino,size,mtime,{col}) VALUES(?,?,?,?,?) "
                    f"ON CONFLICT(dev,ino) DO UPDATE SET size=excluded.size, mtime=excluded.mtime, {col}=excluded.{col}",
                    (v["key"][0], v["key"][1], v["size"], int(v["mtime"]), h))

    groups, deferred, bytes_hashed = [], 0, 0
    for g in cand:
        part = defaultdict(list)
        for v in g:
            h = cached(v, "part")
            if not h:
                try:
                    h = file_hash(v["path"], v["size"], True)
                except OSError:
                    continue
                store(v, "part", h)
            part[h].append(v)
        for pg in part.values():
            if len(pg) < 2:
                continue
            full = defaultdict(list)
            for v in pg:
                h = cached(v, "full")
                if not h:
                    try:
                        h = file_hash(v["path"], v["size"], False)
                        bytes_hashed += v["size"]
                    except OSError:
                        continue
                    store(v, "full", h)
                full[h].append(v)
            for h, fg in full.items():
                if len(fg) < 2:
                    continue
                age_ts = (lambda v: v["mtime"]) if DUPE_AGE_BASIS == "mtime" else \
                         (lambda v: v["ctime"]) if DUPE_AGE_BASIS == "ctime" else \
                         (lambda v: max(v["mtime"], v["ctime"]))
                if any(age_ts(v) > cut for v in fg):
                    deferred += 1                      # inside retention window
                    continue
                groups.append((h, fg))
        con.commit()
    con.close()

    pref = re.compile(DUPE_KEEP_PREFER) if DUPE_KEEP_PREFER else None

    def keep_key(v):  # keep: hardlinked copy (deleting it frees nothing) → preferred path → oldest → shortest
        return (0 if v["links"] else 1, 0 if pref and pref.search("/mnt/user/" + v["rel"]) else 1,
                v["mtime"], len(v["rel"]))

    OUT_L = OUT / "latest"
    OUT_L.mkdir(parents=True, exist_ok=True)
    reclaim = 0
    with open(OUT_L / "dupes.csv", "w", newline="") as f, open(OUT_L / "dupes_review.sh", "w") as sh_f:
        w = csv.writer(f)
        w.writerow(["group", "action", "size_bytes", "blake2b", "logical_path", "physical_path",
                    "device", "mtime", "extra_hardlinks"])
        sh_f.write("#!/bin/bash\n# Generated by unraid-ops. REVIEW EVERY LINE. Nothing runs until you uncomment.\n"
                   "# Paths are physical (/mnt/diskN|pool) so hardlinked copies elsewhere are unaffected.\n"
                   "set -euo pipefail\n\n")
        for i, (h, fg) in enumerate(sorted(groups, key=lambda x: -x[1][0]["size"] * (len(x[1]) - 1)), 1):
            fg.sort(key=keep_key)
            reclaim += sum(v["size"] for v in fg[1:] if not v["links"])
            sh_f.write(f"# group {i}: {human(fg[0]['size'])} x{len(fg)}  keep: /mnt/user/{fg[0]['rel']}\n")
            for j, v in enumerate(fg):
                phys = f"/mnt/{v['dev']}/{v['rel']}"
                w.writerow([i, "keep" if j == 0 else "remove?", v["size"], h, f"/mnt/user/{v['rel']}", phys,
                            v["dev"], dt.datetime.fromtimestamp(v["mtime"]).isoformat(timespec="seconds"),
                            len(v["links"])])
                if j:
                    q = phys.replace("'", "'\\''")
                    note = f"   # {len(v['links'])} other hardlink(s) → frees no space" if v["links"] else ""
                    sh_f.write(f"# rm -v -- '{q}'{note}\n")
            sh_f.write("\n")
    os.chmod(OUT_L / "dupes_review.sh", 0o644)
    summ = {"groups": len(groups), "reclaimable_bytes": reclaim, "reclaimable": human(reclaim),
            "deferred_groups_within_retention": deferred, "retention_days": RETENTION_DAYS,
            "hardlinked_paths_ignored": hardlink_groups, "files_considered": len(by_inode),
            "bytes_full_hashed_this_run": bytes_hashed, "shares": DUPE_SHARES, "roots": [str(r) for _, r in roots]}
    data["dupes"] = summ
    if groups:
        add("info", "dupes", f"{len(groups)} true-duplicate groups, {human(reclaim)} reclaimable "
            f"(older than {RETENTION_DAYS} d; hardlinks/symlinks excluded).",
            "Review latest/dupes.csv and latest/dupes_review.sh.")


# ---------------------------------------------------------------- UPDATES
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json"])


def parse_ref(ref: str):
    ref = ref.split("@")[0]
    if "/" not in ref or not re.search(r"[.:]|localhost", ref.split("/")[0]):
        reg, rest = "registry-1.docker.io", ref
        if "/" not in rest:
            rest = "library/" + rest
    else:
        reg, rest = ref.split("/", 1)
        if reg == "docker.io":
            reg = "registry-1.docker.io"
    name, _, tag = rest.rpartition(":") if ":" in rest.split("/")[-1] else (rest, "", "latest")
    return reg, name, tag or "latest"


def remote_digest(ref: str, timeout=20) -> str | None:
    reg, name, tag = parse_ref(ref)
    url = f"https://{reg}/v2/{name}/manifests/{tag}"
    hdr = {"Accept": ACCEPT, "User-Agent": "unraid-ops/1.0"}
    for attempt in range(2):
        req = urllib.request.Request(url, method="HEAD", headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.headers.get("Docker-Content-Digest") or r.headers.get("docker-content-digest")
        except urllib.error.HTTPError as e:
            if e.code == 401 and attempt == 0:
                auth = e.headers.get("WWW-Authenticate", "")
                kv = dict(re.findall(r'(\w+)="([^"]*)"', auth))
                if "realm" not in kv:
                    return None
                q = urllib.parse.urlencode({k: v for k, v in kv.items() if k in ("service", "scope")}
                                           or {"scope": f"repository:{name}:pull"})
                treq = urllib.request.Request(f"{kv['realm']}?{q}")
                if "docker.io" in kv["realm"] and E("DOCKERHUB_USER") and E("DOCKERHUB_TOKEN"):
                    import base64
                    treq.add_header("Authorization", "Basic " + base64.b64encode(
                        f"{E('DOCKERHUB_USER')}:{E('DOCKERHUB_TOKEN')}".encode()).decode())
                try:
                    with urllib.request.urlopen(treq, timeout=timeout) as tr:
                        tok = json.load(tr)
                    hdr["Authorization"] = "Bearer " + (tok.get("token") or tok.get("access_token", ""))
                    continue
                except (urllib.error.URLError, json.JSONDecodeError, OSError):
                    return None
            return "429" if e.code == 429 else None
        except (urllib.error.URLError, OSError):
            return None
    return None


def check_updates():
    rc, out = sh(["docker", "ps", "-a", "--format", "{{json .}}"])
    rows = []
    if rc != 0:
        add("warn", "updates", "Docker socket not reachable from container.", out.strip()[:200])
    else:
        conts = [json.loads(l) for l in out.splitlines() if l.strip()]
        ids = [c["ID"] for c in conts]
        rc2, insp = sh(["docker", "inspect", *ids], timeout=120) if ids else (1, "[]")
        info = {i["Id"][:12]: i for i in json.loads(insp)} if rc2 == 0 else {}
        cache = {}
        for c in conts:
            i = info.get(c["ID"][:12], {})
            ref = i.get("Config", {}).get("Image", c.get("Image", ""))
            labels = i.get("Config", {}).get("Labels", {}) or {}
            if "@sha256:" in ref:
                rows.append({"name": c["Names"], "image": ref, "status": "pinned"})
                continue
            rc3, rd = sh(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", i.get("Image", ref)])
            local = json.loads(rd) if rc3 == 0 and rd.strip().startswith("[") else []
            if ref not in cache:
                cache[ref] = remote_digest(ref)
            remote = cache[ref]
            if remote is None:
                state = "unknown"
            elif remote == "429":
                state = "rate-limited"
            elif any(d.endswith(remote) for d in local):
                state = "current"
            else:
                state = "update"
            rows.append({"name": c["Names"], "image": ref, "status": state, "state": c.get("State"),
                         "compose_project": labels.get("com.docker.compose.project", ""),
                         "managed_by": "compose" if labels.get("com.docker.compose.project") else "template",
                         "restart_count": i.get("RestartCount", 0),
                         "health": (i.get("State", {}).get("Health") or {}).get("Status", "")})
        upd = [r for r in rows if r["status"] == "update"]
        if upd:
            add("info", "updates", f"{len(upd)} container image updates available: "
                + ", ".join(sorted(r["name"] for r in upd)),
                "Template containers: CA Auto Update with a delay. Compose stacks: host/compose-update.sh.")
    data["containers"] = rows
    data["plugins"] = check_plugins()


def check_plugins():
    out = []
    pdir = H / "boot/config/plugins"
    for plg in sorted(pdir.glob("*.plg")):
        if plg.name.startswith("._"):
            continue
        t = plg.read_text(errors="replace")
        ver = re.search(r'ENTITY\s+version\s+"([^"]+)"', t) or re.search(r'\bversion="([^"&]+)"', t)
        url = re.search(r'ENTITY\s+pluginURL\s+"([^"]+)"', t) or re.search(r'pluginURL="([^"&]+)"', t)
        local = ver[1] if ver else None
        remote = None
        u = url[1] if url else None
        if u and "&" in u:   # entity-composed URL: resolve simple entities
            ents = dict(re.findall(r'ENTITY\s+(\w+)\s+"([^"]+)"', t))
            u = re.sub(r"&(\w+);", lambda m: ents.get(m[1], m[0]), u)
        if u and u.startswith("http"):
            try:
                with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "unraid-ops"}),
                                            timeout=15) as r:
                    rt = r.read(200000).decode("utf-8", "replace")
                rv = re.search(r'ENTITY\s+version\s+"([^"]+)"', rt) or re.search(r'\bversion="([^"&]+)"', rt)
                remote = rv[1] if rv else None
            except (urllib.error.URLError, OSError):
                pass
        status = "unknown" if not (local and remote) else ("current" if local == remote else "update")
        out.append({"plugin": plg.stem, "local": local, "remote": remote, "status": status, "url": u})
    upd = [p["plugin"] for p in out if p["status"] == "update"]
    if upd:
        add("info", "updates", f"{len(upd)} plugin updates: {', '.join(upd)}",
            "Plugins tab → Check for Updates. Read changelogs for mover/GPU/ZFS plugins before updating.")
    return out


# ---------------------------------------------------------------- LOGS
SYSLOG_PATTERNS = {
    "io_error": (r"(I/O error|blk_update_request|Buffer I/O error)", "crit"),
    "ata_bus": (r"ata\d+(\.\d+)?: .*(failed command|exception|hard resetting|link is slow|SError)", "warn"),
    "fs_corrupt": (r"(XFS .*(corrupt|metadata I/O error|Corruption)|BTRFS (error|critical)|ZFS.*(checksum|corrupt))", "crit"),
    "call_trace": (r"Call Trace:", "warn"),
    "macvlan": (r"macvlan.*(call trace|broadcast)|macvlan_process_broadcast", "warn"),
    "oom": (r"(Out of memory|oom-kill|Killed process)", "warn"),
    "segfault": (r"segfault at", "info"),
    "shfs": (r"shfs.*(error|failed)", "warn"),
    "nvme": (r"nvme\d+: .*(timeout|reset|I/O)", "warn"),
    "nic": (r"(Link is Down|NETDEV WATCHDOG|tx hang)", "warn"),
    "thermal": (r"(temperature above threshold|Package temperature|throttled)", "warn"),
    "docker_daemon": (r"dockerd.*level=error", "info"),
}
CONT_ERR = re.compile(r"\b(error|fatal|exception|traceback|panic|critical)\b", re.I)
CONT_NOISE = re.compile(r"(errors?[=:]\s*0\b|no errors?|error_count=0|\[warn\]|level=info)", re.I)


GRACE_EXEMPT = {"io_error", "fs_corrupt", "oom", "thermal"}   # never ignored, even right after boot


def boot_time() -> float:
    try:
        return time.time() - float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def syslog_ts(line: str, now: dt.datetime) -> float | None:
    m = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d)", line)
    if not m:
        return None
    try:
        t = dt.datetime.strptime(f"{now.year} {m[1]} {m[2]} {m[3]}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    if t > now + dt.timedelta(days=1):   # December lines read in January
        t = t.replace(year=now.year - 1)
    return t.timestamp()


def ignored(line: str) -> bool:
    return any(rx.search(line) for rx in LOG_IGNORE)


def check_logs():
    rep = {"syslog": {}, "containers": []}
    sl = H / "log/syslog"
    now = dt.datetime.now()
    since = now.timestamp() - LOG_HOURS * 3600
    lines = []
    for l in (tail(sl, 200000) if sl.exists() else []):
        if ignored(l):
            continue
        ts = syslog_ts(l, now)
        if ts is not None and ts < since:      # older than the log window: history, not a current problem
            continue
        lines.append(l)
    ua_lines = Counter()                        # unassigned-device lines, by pattern
    boot = boot_time()
    grace_end = boot + BOOT_GRACE if boot else 0
    boot_skipped = Counter()
    for k, (pat, sev) in SYSLOG_PATTERNS.items():
        hits = [l for l in lines if re.search(pat, l, re.I)]
        if hits and UNASSIGNED != "warn":
            keep = []
            for l in hits:
                devs = DEV_IN_LINE.findall(l)
                if devs and all(unassigned(d) for d in devs):
                    ua_lines[k] += 1
                else:
                    keep.append(l)
            hits = keep
        if hits and BOOT_GRACE and k not in GRACE_EXEMPT:
            keep = []
            for l in hits:
                ts = syslog_ts(l, now)
                if ts is not None and boot - 60 <= ts <= grace_end:
                    boot_skipped[k] += 1
                else:
                    keep.append(l)
            hits = keep
        if hits:
            rep["syslog"][k] = {"count": len(hits), "first": hits[0][:200], "last": hits[-1][:200],
                                "samples": list(dict.fromkeys(h[:240] for h in hits[-200:]))[-8:]}
            fix = {"macvlan": "Settings → Docker → Docker custom network type: ipvlan (macvlan call traces crash hosts).",
                   "oom": "Find the killed process; add memory limits to heavy containers.",
                   "ata_bus": "Reseat/replace cable for that ataN port; check PSU rails.",
                   "io_error": "Identify device from the line; check SMART and cabling.",
                   "fs_corrupt": "Stop array → maintenance mode → filesystem check on the named disk.",
                   "call_trace": "Read the 20 lines after the trace; usually driver/macvlan/GPU."}.get(k, "")
            add(sev, "syslog", f"{k}: {len(hits)} lines (last: {hits[-1][:120]})", fix)
    if ua_lines and UNASSIGNED == "info":
        add("info", "syslog", "Unassigned-device lines not counted as problems: " +
            ", ".join(f"{k} {n}" for k, n in sorted(ua_lines.items())) + ".",
            "Change 'Unassigned devices' in Settings to warn about them, or ignore to hide this.", fp="syslog:ua")
    if boot_skipped:
        rep["boot_skipped"] = dict(boot_skipped)
        add("info", "syslog", "Boot-time lines not counted: " +
            ", ".join(f"{k} {n}" for k, n in sorted(boot_skipped.items())) +
            f" (first {BOOT_GRACE // 60} min after boot at {dt.datetime.fromtimestamp(boot):%b %d %H:%M}).",
            "Change Boot grace in Settings.", fp="syslog:boot")
    # container logs: count from max(window start, container start + grace)
    rc, out = sh(["docker", "ps", "--format", "{{.Names}}"])
    if rc == 0:
        names = [n for n in out.split() if not any(fnmatch.fnmatch(n, g) for g in CONTAINER_IGNORE)]
        started = {}
        if names:
            _, ins = sh(["docker", "inspect", "-f", "{{.Name}} {{.State.StartedAt}}", *names])
            for l in ins.splitlines():
                n, _, st = l.strip().lstrip("/").partition(" ")
                try:
                    started[n] = dt.datetime.fromisoformat(st[:19]).replace(tzinfo=dt.timezone.utc).timestamp()
                except ValueError:
                    pass
        win = time.time() - LOG_HOURS * 3600
        for name in names:
            since = max(win, started.get(name, 0) + BOOT_GRACE)
            if since >= time.time():
                rep["containers"].append({"name": name, "error_lines": 0, "top": [], "since": int(since)})
                continue
            rc2, lg = sh(["docker", "logs", "--since", str(int(since)), "--tail", "5000", name], timeout=60)
            errs = [l for l in lg.splitlines() if CONT_ERR.search(l) and not CONT_NOISE.search(l) and not ignored(l)]
            norm = Counter(re.sub(r"\d+", "#", re.sub(r"^\S+\s+\S+\s+", "", e))[:160] for e in errs)
            rep["containers"].append({"name": name, "error_lines": len(errs), "top": norm.most_common(5),
                                      "since": int(since)})
            if len(errs) >= CONTAINER_ERR_WARN:
                mins = (time.time() - since) / 60
                span = f"{mins:.0f} min" if mins < 90 else f"{mins / 60:.0f} h"
                add("warn", "container-logs", f"{name}: {len(errs)} error lines in {span}.",
                    f"Top: {norm.most_common(1)[0][0][:120]}" if norm else "")
        rc3, ps = sh(["docker", "ps", "-a", "--format", "{{json .}}"])
        for l in ps.splitlines():
            c = json.loads(l)
            if "Restarting" in c.get("Status", "") or "unhealthy" in c.get("Status", ""):
                add("warn", "docker", f"{c['Names']}: {c['Status']}.")
            if c.get("State") == "exited" and not re.search(r"Exited \(0\)", c.get("Status", "")):
                add("info", "docker", f"{c['Names']}: {c['Status']}.")
        rep["containers"].sort(key=lambda r: -r["error_lines"])
    data["logs"] = rep


# ---------------------------------------------------------------- REPORT
def fingerprint(f):
    return f.get("fp") or f"{f['area']}:{re.sub(r'[0-9.]+', '#', f['msg'])[:120]}"


def write_report(cmds: list[str], dur: float):
    con = db()
    now = int(time.time())
    for f in findings:
        fp = fingerprint(f)
        r = con.execute("SELECT first FROM seen WHERE fp=?", (fp,)).fetchone()
        f["new"] = r is None
        f["first_seen"] = dt.datetime.fromtimestamp(r[0] if r else now).isoformat(timespec="minutes")
        con.execute("INSERT INTO seen VALUES(?,?,?) ON CONFLICT(fp) DO UPDATE SET last=excluded.last", (fp, now, now))
    con.commit()
    con.close()
    findings.sort(key=lambda f: -SEV[f["sev"]])
    worst = max((SEV[f["sev"]] for f in findings), default=0)
    level = {3: "crit", 2: "warn", 1: "info", 0: "ok"}[worst]
    latest = OUT / "latest"
    latest.mkdir(parents=True, exist_ok=True)
    summary = {"generated": dt.datetime.now().isoformat(timespec="seconds"), "level": level, "ran": cmds,
               "duration_s": round(dur, 1), "counts": dict(Counter(f["sev"] for f in findings)),
               "unraid_version": data.get("unraid_version")}
    (latest / "summary.json").write_text(json.dumps(summary, indent=2))
    (latest / "findings.json").write_text(json.dumps(findings, indent=2, default=str))
    for k in ("disks", "smart", "space", "mover", "containers", "plugins", "logs", "dupes"):
        if k in data:
            (latest / f"{k}.json").write_text(json.dumps(data[k], indent=2, default=str))

    md = [f"# Unraid ops report — {summary['generated']}",
          f"**Status: {level.upper()}** · Unraid {data.get('unraid_version','?')} · ran: {', '.join(cmds)} · {dur:.0f}s", ""]
    if findings:
        md += ["| Sev | Area | Finding | Fix | New |", "|---|---|---|---|---|"]
        for f in findings:
            md.append(f"| {f['sev']} | {f['area']} | {f['msg'].replace('|','/')} | {f['fix'].replace('|','/')} | "
                      f"{'NEW' if f['new'] else f['first_seen']} |")
    else:
        md.append("No findings.")
    if data.get("space"):
        md += ["", "## Space", "| Mount | Kind | Used | Total | % | Growth/day | Days to full |", "|---|---|---|---|---|---|---|"]
        for r in data["space"]:
            md.append(f"| {r['mount']} | {r['kind']} | {human(r['used'])} | {human(r['total'])} | {r['pct']} | "
                      f"{human(r['growth_per_day']) if r.get('growth_per_day') else ''} | "
                      f"{round(r['days_to_full'],1) if r.get('days_to_full') else ''} |")
    m = data.get("mover")
    if m:
        md += ["", "## Mover", f"Mover Tuning: {m.get('mover_tuning_version')} · running: {m.get('mover_running')} · deep scan: {m['deep']}"]
        md += [f"- {r}" for r in m.get("recommendations", [])]
        md += ["", "| Share | useCache | Pool | Secondary | Min free | Old pending |", "|---|---|---|---|---|---|"]
        for r in m["shares"]:
            md.append(f"| {r['share']} | {r['useCache']} | {r['pool']} | {r['secondary']} | {r['floor']} | "
                      f"{r.get('pending_old_files','')} {human(r['pending_old_bytes']) if r.get('pending_old_bytes') else ''} |")
    if data.get("containers"):
        md += ["", "## Containers", "| Name | Status | Mgmt | Restarts | Health | Image |", "|---|---|---|---|---|---|"]
        for r in sorted(data["containers"], key=lambda r: (r["status"] != "update", r["name"])):
            md.append(f"| {r['name']} | {r['status']} | {r.get('managed_by','')} | {r.get('restart_count','')} | "
                      f"{r.get('health','')} | {r['image']} |")
    if data.get("plugins"):
        md += ["", "## Plugins", "| Plugin | Local | Remote | Status |", "|---|---|---|---|"]
        md += [f"| {p['plugin']} | {p['local']} | {p['remote']} | {p['status']} |" for p in data["plugins"]]
    if data.get("dupes"):
        d = data["dupes"]
        md += ["", "## Duplicates", f"{d['groups']} groups · {d['reclaimable']} reclaimable · "
               f"{d['deferred_groups_within_retention']} groups deferred (newer than {d['retention_days']} d) · "
               f"{d['hardlinked_paths_ignored']} hardlinked paths ignored · {d['files_considered']} files"]
    if data.get("smart"):
        md += ["", "## SMART", "| Dev | Model | Serial | Hours | Pass | Realloc | Pending | Uncorr | CRC | NVMe wear |",
               "|---|---|---|---|---|---|---|---|---|---|"]
        for s in data["smart"]:
            md.append(f"| {s['dev']} | {s['model']} | {s['serial']} | {s.get('hours','')} | {s.get('passed')} | "
                      f"{s.get('Reallocated_Sector_Ct','')} | {s.get('Current_Pending_Sector','')} | "
                      f"{s.get('Offline_Uncorrectable','')} | {s.get('UDMA_CRC_Error_Count','')} | {s.get('pct_used','')} |")
    (latest / "report.md").write_text("\n".join(md) + "\n")

    # notify line for host script (Unraid native notifications)
    top = [f for f in findings if SEV[f["sev"]] >= 2]
    newtop = [f for f in top if f["new"]]
    (latest / "notify.txt").write_text(
        f"{level}|unraid-ops: {level.upper()} ({len(top)} issues, {len(newtop)} new)|"
        + "; ".join(f["msg"][:90] for f in (newtop or top)[:5]) + "\n")

    hist = OUT / "history" / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    hist.mkdir(parents=True, exist_ok=True)
    for f in ("summary.json", "findings.json", "report.md"):
        shutil.copy2(latest / f, hist / f)
    runs = sorted((OUT / "history").iterdir())
    for old in runs[:-HISTORY_KEEP]:
        shutil.rmtree(old, ignore_errors=True)

    ping(level, summary)
    return level


def ping(level, summary):
    body = json.dumps(summary).encode()
    if HC_PING_URL:
        url = HC_PING_URL + ("/fail" if level == "crit" else "")
        try:
            urllib.request.urlopen(urllib.request.Request(url, data=body, method="POST"), timeout=10)
        except (urllib.error.URLError, OSError):
            pass
    if NTFY_URL and level in ("crit", "warn"):
        msg = (OUT / "latest/notify.txt").read_text().split("|", 2)
        try:
            urllib.request.urlopen(urllib.request.Request(
                NTFY_URL, data=msg[2].encode(), method="POST",
                headers={"Title": msg[1], "Priority": "high" if level == "crit" else "default", "Tags": "floppy_disk"}),
                timeout=10)
        except (urllib.error.URLError, OSError):
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["health", "mover", "dupes", "updates", "logs", "all", "daily"])
    a = ap.parse_args()
    t0 = time.time()
    plan = {"health": ["health"], "mover": ["health", "mover"], "dupes": ["dupes"], "updates": ["updates"],
            "logs": ["logs"], "daily": ["health", "mover", "updates", "logs"],
            "all": ["health", "mover", "updates", "logs", "dupes"]}[a.cmd]
    fn = {"health": check_health, "mover": check_mover, "dupes": check_dupes,
          "updates": check_updates, "logs": check_logs}
    for c in plan:
        try:
            fn[c]()
        except Exception as e:  # keep going; report the failure
            add("warn", "unraid-ops", f"{c} check crashed: {type(e).__name__}: {e}")
    level = write_report(plan, time.time() - t0)
    print(f"[unraid-ops] {a.cmd}: {level} — {len(findings)} findings → {OUT/'latest/report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
