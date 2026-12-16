#!/usr/bin/env python3
"""
unraid-ops dashboard — read-only web UI over the unraid-ops reports.

Reads:
  REPORTS_DIR (/reports)  latest/*.json, latest/report.md, history/<ts>/summary.json|findings.json,
                          updates/*.log
  STATE_DIR   (/state)    unraid_ops.sqlite (usage table → storage trends), opened read-only
Writes nothing. Stdlib only.
"""
from __future__ import annotations

import datetime as dt
import json
import mimetypes
import os
import re
import sqlite3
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
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self'; connect-src 'self'; frame-ancestors 'self'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, default=str).encode(), "application/json")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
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


if __name__ == "__main__":
    mimetypes.add_type("text/javascript", ".js")
    print(f"unraid-ops-ui on :{PORT} (reports={REPORTS}, state={STATE})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
