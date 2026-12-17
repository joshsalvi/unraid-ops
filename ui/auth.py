"""
Dashboard login for unraid-ops (stdlib only).

Password source, in order:
  1. UI_PASSWORD (container variable, e.g. the template's masked "Dashboard password")
  2. a password set in the dashboard, stored hashed in /state/auth.json
  3. none yet: first visit shows a setup page that needs the one-time code printed in the container log

AUTH=off disables the login (only for setups that already put the dashboard behind another login).
Sessions are HMAC-signed cookies (HttpOnly, SameSite=Strict). Changing the password ends all sessions.
Five failed attempts from one address in 10 minutes locks that address out for 10 minutes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

E = os.environ.get
STATE = Path(E("STATE_DIR", "/state"))
FILE = STATE / "auth.json"
COOKIE = "uo_session"
SESSION_DAYS = max(1, int(E("SESSION_DAYS", "30") or 30))
MIN_LEN = 10
ITER = 390_000
DISABLED = (E("AUTH", "on") or "on").lower() in ("off", "false", "0", "disabled")
ENV_PW = E("UI_PASSWORD") or ""

_lock = threading.Lock()
_fails: dict[str, list[float]] = {}
SETUP_CODE = "-".join(secrets.token_hex(2).upper() for _ in range(3))


def _load() -> dict:
    try:
        d = json.loads(FILE.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save(d: dict) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    tmp = FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    os.chmod(tmp, 0o600)
    tmp.replace(FILE)


def _hash(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITER)
    return f"pbkdf2_sha256${ITER}${salt.hex()}${dk.hex()}"


def _verify(pw: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        got = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(got.hex(), dk)
    except (ValueError, TypeError):
        return False


def _secret() -> bytes:
    with _lock:
        d = _load()
        if not d.get("secret"):
            d["secret"] = secrets.token_hex(32)
            _save(d)
        return bytes.fromhex(d["secret"])


def _pw_version() -> str:
    """Changes whenever the password changes, so old sessions stop working."""
    src = ENV_PW and hashlib.sha256(ENV_PW.encode()).hexdigest() or _load().get("hash", "")
    return hashlib.sha256(src.encode()).hexdigest()[:12]


def mode() -> str:
    if DISABLED:
        return "off"
    if ENV_PW or _load().get("hash"):
        return "login"
    return "setup"


def info() -> dict:
    return {"mode": mode(), "env_managed": bool(ENV_PW), "min_length": MIN_LEN}


# ---------------------------------------------------------------- rate limiting
def locked_out(ip: str) -> int:
    now = time.time()
    with _lock:
        recent = [t for t in _fails.get(ip, []) if now - t < 600]
        _fails[ip] = recent
        return int(600 - (now - recent[-5])) if len(recent) >= 5 else 0


def _fail(ip: str) -> None:
    with _lock:
        _fails.setdefault(ip, []).append(time.time())


# ---------------------------------------------------------------- sessions
def make_session() -> str:
    body = base64.urlsafe_b64encode(json.dumps(
        {"exp": int(time.time()) + SESSION_DAYS * 86400, "v": _pw_version()}).encode()).decode()
    sig = hmac.new(_secret(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def valid_session(cookie_header: str | None) -> bool:
    if DISABLED:
        return True
    tok = ""
    for part in (cookie_header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE:
            tok = v
    body, _, sig = tok.partition(".")
    if not body or not sig:
        return False
    if not hmac.compare_digest(hmac.new(_secret(), body.encode(), hashlib.sha256).hexdigest(), sig):
        return False
    try:
        d = json.loads(base64.urlsafe_b64decode(body.encode()))
    except (ValueError, json.JSONDecodeError):
        return False
    return d.get("exp", 0) > time.time() and d.get("v") == _pw_version()


def cookie(value: str, secure: bool, clear: bool = False) -> str:
    age = 0 if clear else SESSION_DAYS * 86400
    return (f"{COOKIE}={'' if clear else value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict"
            + ("; Secure" if secure else ""))


# ---------------------------------------------------------------- actions
def login(ip: str, password: str) -> tuple[bool, str]:
    wait = locked_out(ip)
    if wait:
        return False, f"Too many attempts. Try again in {wait // 60 + 1} min."
    stored = _load().get("hash", "")
    ok = hmac.compare_digest(password.encode(), ENV_PW.encode()) if ENV_PW else bool(stored) and _verify(password, stored)
    if not ok:
        _fail(ip)
        return False, "Wrong password."
    return True, ""


def setup(ip: str, code: str, password: str) -> tuple[bool, str]:
    if mode() != "setup":
        return False, "A password is already set."
    wait = locked_out(ip)
    if wait:
        return False, f"Too many attempts. Try again in {wait // 60 + 1} min."
    if not hmac.compare_digest(code.strip().upper().encode(), SETUP_CODE.encode()):
        _fail(ip)
        return False, "Wrong setup code. It's in the container log (docker logs unraid-ops)."
    if len(password) < MIN_LEN:
        return False, f"Use at least {MIN_LEN} characters."
    with _lock:
        d = _load()
        d["hash"] = _hash(password)
        _save(d)
    return True, ""


def change(ip: str, current: str, new: str) -> tuple[bool, str]:
    if ENV_PW:
        return False, "The password comes from the container's UI_PASSWORD variable; change it in the template."
    ok, err = login(ip, current)
    if not ok:
        return False, "Current password is wrong." if err == "Wrong password." else err
    if len(new) < MIN_LEN:
        return False, f"Use at least {MIN_LEN} characters."
    with _lock:
        d = _load()
        d["hash"] = _hash(new)
        _save(d)
    return True, ""


def announce() -> None:
    if mode() == "setup":
        print(f"[unraid-ops] No dashboard password yet. Open the dashboard and use setup code: {SETUP_CODE}",
              flush=True)
    elif DISABLED:
        print("[unraid-ops] Dashboard login is OFF (AUTH=off).", flush=True)
