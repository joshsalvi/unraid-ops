#!/usr/bin/env python3
"""
unraid-ops dashboard — read-only web UI over the unraid-ops reports.

Reads:
  REPORTS_DIR (/reports)  latest/*.json, latest/report.md, history/<ts>/summary.json|findings.json,
                          updates/*.log
  STATE_DIR   (/state)    unraid_ops.sqlite (usage table → storage trends), opened read-only
Writes only /state/settings.json and the container's crontab (Settings tab), and starts on-demand runs.
POSTs need a same-origin request; SETTINGS_READONLY=true turns them off. Stdlib only.
"""
from __future__ import annotations

import datetime as dt
import json
import mimetypes
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

E = os.environ.get
REPORTS = Path(E("REPORTS_DIR") or E("OUT_DIR", "/reports"))
STATE = Path(E("STATE_DIR", "/state"))
STATIC = Path(__file__).parent / "static"
PORT = int(E("UI_PORT") or E("PORT", "8484"))
TITLE = E("UI_TITLE", "unraid-ops")
AREAS = ("disks", "smart", "space", "mover", "containers", "plugins", "logs", "dupes")
APP = Path(E("APP_DIR", "/app"))
sys.path.insert(0, str(APP)) if (APP / "settings.py").exists() else sys.path.insert(0, str(Path(__file__).parent.parent / "app"))
import settings as cfg  # noqa: E402
READONLY = E("SETTINGS_READONLY", "false").lower() == "true"
RUN_CMDS = {"health", "daily", "logs", "updates", "mover", "all"}
RUN = {"proc": None, "cmd": None, "started": None, "rc": None, "ended": None}
RUN_LOCK = threading.Lock()
sys.path.insert(0, str(Path(__file__).parent))
import auth  # noqa: E402
PUBLIC = {"/healthz", "/login", "/login.js", "/style.css", "/favicon.svg", "/api/auth"}
SEV_RANK = {"crit": 3, "warn": 2, "info": 1, "ok": 0}


def read_json(p: Path, default=None):
    try:
        return json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return default


def latest(name: str, default=None):
    return read_json(REPORTS / "latest" / name, default)


def history(limit: int = 200):
    """One row per stored run: timestamp, level, counts, number of new findings."""
    hdir = REPORTS / "history"
    if not hdir.is_dir():
        return []
    rows = []
    for d in sorted(hdir.iterdir())[-limit:]:
        if not d.is_dir():
            continue
        s = read_json(d / "summary.json", {}) or {}
        f = read_json(d / "findings.json", []) or []
        m = re.match(r"(\d{8})-(\d{6})", d.name)
        ts = s.get("generated") or (dt.datetime.strptime(m[0], "%Y%m%d-%H%M%S").isoformat() if m else d.name)
        counts = {k: int(v) for k, v in (s.get("counts") or {}).items()}
        areas = {}
        for x in f:
            if SEV_RANK.get(x.get("sev"), 0) >= 2:
                areas[x.get("area", "?")] = areas.get(x.get("area", "?"), 0) + 1
        rows.append({"run": d.name, "ts": ts, "level": s.get("level", "ok"), "ran": s.get("ran", []),
                     "duration_s": s.get("duration_s"), "counts": counts,
                     "new": sum(1 for x in f if x.get("new")), "areas": areas})
    return rows


def usage(days: int):
    db = STATE / "unraid_ops.sqlite"
    if not db.exists():
        return {}
    since = int(dt.datetime.now().timestamp()) - days * 86400
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
        rows = con.execute("SELECT ts, mount, used, total FROM usage WHERE ts>=? ORDER BY ts", (since,)).fetchall()
        con.close()
    except sqlite3.Error:
        return {}
    out: dict[str, list] = {}
    for ts, mount, used, total in rows:
        out.setdefault(mount, []).append([ts * 1000, used, total])
    return out


def update_logs():
    d = REPORTS / "updates"
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)[:20]:
        try:
            txt = p.read_text(errors="replace")
        except OSError:
            continue
        out.append({"name": p.name, "mtime": int(p.stat().st_mtime * 1000), "tail": txt[-4000:]})
    return out


def overview():
    s = latest("summary.json", {}) or {}
    f = latest("findings.json", []) or []
    gen = s.get("generated")
    age_h = None
    if gen:
        try:
            age_h = round((dt.datetime.now() - dt.datetime.fromisoformat(gen)).total_seconds() / 3600, 1)
        except ValueError:
            pass
    host = None
    try:
        host = (REPORTS / "host" / "collected_at").read_text().strip()
    except OSError:
        pass
    return {"title": TITLE, "summary": s, "age_hours": age_h, "host_collected_at": host,
            "findings": f, "areas": {a: (REPORTS / "latest" / f"{a}.json").exists() for a in AREAS},
            "has_state": (STATE / "unraid_ops.sqlite").exists()}


def run_status():
    with RUN_LOCK:
        p = RUN["proc"]
        if p is not None and p.poll() is not None:
            RUN.update(proc=None, rc=p.returncode, ended=time.time())
        return {"running": RUN["proc"] is not None, "cmd": RUN["cmd"], "started": RUN["started"],
                "rc": RUN["rc"], "ended": RUN["ended"]}


def start_run(cmd: str):
    if run_status()["running"]:
        return False
    script = APP / "unraid_ops.py"
    if not script.exists():
        script = Path(__file__).parent.parent / "app" / "unraid_ops.py"
    env = dict(os.environ, MOVER_DEEP="1") if cmd == "all" else None
    log = open(REPORTS / "cron.log", "ab") if REPORTS.is_dir() else subprocess.DEVNULL
    argv = [sys.executable, str(script), cmd]
    if cmd == "all":
        argv = ["nice", "-n", "19", "ionice", "-c3", *argv]
    with RUN_LOCK:
        RUN.update(proc=subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, env=env),
                   cmd=cmd, started=time.time(), rc=None, ended=None)
    return True


class Handler(BaseHTTPRequestHandler):
    server_version = "unraid-ops-ui"

    def log_message(self, fmt, *args):
        if os.environ.get("ACCESS_LOG") == "1":
            super().log_message(fmt, *args)

    def send(self, code, body: bytes, ctype: str, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        if getattr(self, "_cookie", None):
            self.send_header("Set-Cookie", self._cookie)
            self._cookie = None
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self'; connect-src 'self'; frame-ancestors 'self'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, default=str).encode(), "application/json")

    def json_cookie(self, obj, cookie_value: str):
        self._cookie = cookie_value
        self.json(obj)

    def do_HEAD(self):
        self.do_GET()

    def client_ip(self) -> str:
        return self.client_address[0]

    def secure(self) -> bool:
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def authed(self) -> bool:
        return auth.valid_session(self.headers.get("Cookie"))

    def redirect(self, to: str):
        self.send_response(302)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
        if p == "/api/auth":
            return self.json({**auth.info(), "authenticated": self.authed()})
        if p == "/login":
            if auth.mode() == "off" or self.authed():
                return self.redirect("/")
            p = "/login.html"
        elif p not in PUBLIC and not self.authed():
            if p.startswith("/api/"):
                return self.json({"error": "login required"}, 401)
            return self.redirect("/login")
        if p == "/healthz":
            return self.json({"ok": True, "reports": (REPORTS / "latest").is_dir()})
        if p == "/api/overview":
            return self.json(overview())
        if p == "/api/history":
            return self.json(history(int(q.get("limit", ["200"])[0])))
        if p == "/api/usage":
            return self.json(usage(max(1, min(365, int(q.get("days", ["30"])[0])))))
        if p == "/api/updates":
            return self.json(update_logs())
        if p == "/api/report.md":
            try:
                body = (REPORTS / "latest" / "report.md").read_bytes()
            except OSError:
                body = b"No report yet."
            return self.send(200, body, "text/markdown; charset=utf-8")
        if p == "/api/settings":
            return self.json({"readonly": READONLY, "settings": cfg.describe(), "crontab": cfg.crontab_text()})
        if p == "/api/run":
            return self.json(run_status())
        m = re.fullmatch(r"/api/area/([a-z]+)", p)
        if m:
            if m[1] not in AREAS:
                return self.json({"error": "unknown area"}, 404)
            return self.json(latest(f"{m[1]}.json"))
        # static
        rel = "index.html" if p in ("/", "") else p.lstrip("/")
        f = (STATIC / rel).resolve()
        if STATIC.resolve() not in f.parents or not f.is_file():
            return self.send(404, b"not found", "text/plain")
        ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        cache = "public, max-age=86400" if "/vendor/" in str(f) else "no-cache"
        return self.send(200, f.read_bytes(), ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("javascript") else ""), cache)

    def same_origin(self) -> bool:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
        return bool(host) and urlparse(origin).netloc == host

    def do_POST(self):
        p = urlparse(self.path).path
        if not self.same_origin() or "application/json" not in self.headers.get("Content-Type", ""):
            return self.json({"error": "cross-origin or non-JSON request refused"}, 403)
        if p in ("/api/login", "/api/setup", "/api/logout", "/api/password"):
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", "0")), 4096)) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self.json({"error": "bad JSON"}, 400)
            ip, pw = self.client_ip(), str(body.get("password", ""))
            if p == "/api/logout":
                return self.json_cookie({"ok": True}, auth.cookie("", self.secure(), clear=True))
            if p == "/api/password":
                if not self.authed():
                    return self.json({"error": "login required"}, 401)
                ok, err = auth.change(ip, str(body.get("current", "")), str(body.get("new", "")))
            elif p == "/api/setup":
                ok, err = auth.setup(ip, str(body.get("code", "")), pw)
            else:
                ok, err = auth.login(ip, pw)
            if not ok:
                return self.json({"error": err}, 429 if err.startswith("Too many") else 400)
            return self.json_cookie({"ok": True}, auth.cookie(auth.make_session(), self.secure()))
        if not self.authed():
            return self.json({"error": "login required"}, 401)
        if READONLY:
            return self.json({"error": "Settings are read-only (SETTINGS_READONLY=true)."}, 403)
        if not self.same_origin() or "application/json" not in self.headers.get("Content-Type", ""):
            return self.json({"error": "cross-origin or non-JSON request refused"}, 403)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self.json({"error": "bad JSON"}, 400)
        if p == "/api/settings":
            if not isinstance(body, dict) or not isinstance(body.get("changes"), dict):
                return self.json({"error": "expected {changes: {...}}"}, 400)
            try:
                cfg.save(body["changes"])
            except ValueError as e:
                return self.json({"error": str(e)}, 400)
            return self.json({"ok": True, "settings": cfg.describe(), "crontab": cfg.crontab_text()})
        if p == "/api/run":
            cmd = body.get("cmd") if isinstance(body, dict) else None
            if cmd not in RUN_CMDS:
                return self.json({"error": "unknown run"}, 400)
            if not start_run(cmd):
                return self.json({"error": "a run is already in progress"}, 409)
            return self.json(run_status())
        return self.json({"error": "not found"}, 404)


if __name__ == "__main__":
    mimetypes.add_type("text/javascript", ".js")
    auth.announce()
    print(f"unraid-ops-ui on :{PORT} (reports={REPORTS}, state={STATE})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
