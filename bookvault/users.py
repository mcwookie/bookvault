# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Users, passwords, invitations and Cloudflare Access sign-in.

Two ways in:
- a local username/password (LAN, or anywhere if you don't use Access);
- Cloudflare Access: Cloudflare signs people in and sends a signed token with
  every request; BookVault verifies it and signs in the user with that email.
  An Access login only works for an email the admin has added here.

Admins can send books to the shared libraries (/output); everyone else gets
downloads.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import secrets
import shutil
import threading
import time
from functools import lru_cache

from . import db
from .config import CONFIG

log = logging.getLogger(__name__)

INVITE_DAYS = 7
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")


class UserError(ValueError):
    pass


# ---------------------------------------------------------------- passwords (stdlib scrypt)

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_password(pw: str, stored: str | None) -> bool:
    if not stored or not stored.startswith("scrypt$"):
        return False
    _, salt, h = stored.split("$")
    got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2 ** 14, r=8, p=1, dklen=32)
    return hmac.compare_digest(got, base64.b64decode(h))


def validate_password(pw: str) -> None:
    if len(pw) < 10:
        raise UserError("Passwords need at least 10 characters")


# ---------------------------------------------------------------- lookups

def norm_email(email: str | None) -> str | None:
    e = (email or "").strip().lower()
    return e or None


def get(uid: int | None) -> dict | None:
    if uid is None:
        return None
    r = db.q1("SELECT * FROM users WHERE id=?", (uid,))
    return dict(r) if r else None


def by_login(login: str) -> dict | None:
    login = (login or "").strip().lower()
    r = db.q1("SELECT * FROM users WHERE username=? OR email=?", (login, login))
    return dict(r) if r else None


def by_email(email: str | None) -> dict | None:
    e = norm_email(email)
    r = db.q1("SELECT * FROM users WHERE email=?", (e,)) if e else None
    return dict(r) if r else None


def listing() -> list[dict]:
    from . import downloads
    out = []
    for r in db.q("SELECT * FROM users ORDER BY is_admin DESC, username"):
        d = dict(r)
        d["usage"] = downloads.usage(d["id"])
        d["n_accounts"] = db.q1("SELECT COUNT(*) n FROM accounts WHERE user_id=?", (d["id"],))["n"]
        d["n_jobs"] = db.q1("SELECT COUNT(*) n FROM jobs WHERE user_id=?", (d["id"],))["n"]
        out.append(d)
    return out


def label(u: dict | None) -> str:
    if not u:
        return "?"
    return u.get("display_name") or u["username"]


def multiuser() -> bool:
    return (db.q1("SELECT COUNT(*) n FROM users")["n"] or 0) > 1


# ---------------------------------------------------------------- create / edit

def create(username: str, email: str | None = None, display_name: str = "", *, is_admin: bool = False,
           password: str | None = None) -> int:
    username = (username or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise UserError("Usernames are 2-32 characters: letters, digits, '.', '_' or '-'")
    email = norm_email(email)
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise UserError("That doesn't look like an email address")
    if db.q1("SELECT 1 FROM users WHERE username=? OR (email IS NOT NULL AND email=?)", (username, email)):
        raise UserError("A user with that username or email already exists")
    if password:
        validate_password(password)
    return db.ex("INSERT INTO users(username, email, display_name, pw_hash, is_admin, created) VALUES(?,?,?,?,?,?)",
                 (username, email, display_name.strip() or None, hash_password(password) if password else None,
                  int(is_admin), db.now()))


def update(uid: int, **fields) -> None:
    allowed = {"email", "display_name", "is_admin", "disabled", "quota_gb"}
    if fields.get("disabled") or ("is_admin" in fields and not fields["is_admin"]):
        if not db.q1("SELECT 1 FROM users WHERE is_admin=1 AND disabled=0 AND id<>?", (uid,)):
            raise UserError("There must be at least one active admin")
    sets, vals = [], []
    for k, v in fields.items():
        if k not in allowed:
            raise KeyError(k)
        if k == "email":
            v = norm_email(v)
            if v and db.q1("SELECT 1 FROM users WHERE email=? AND id<>?", (v, uid)):
                raise UserError("Another user already has that email")
        sets.append(f"{k}=?")
        vals.append(v)
    if sets:
        db.ex(f"UPDATE users SET {', '.join(sets)} WHERE id=?", (*vals, uid))
    if fields.get("disabled"):
        logout_everywhere(uid)


def set_password(uid: int, pw: str) -> None:
    validate_password(pw)
    db.ex("UPDATE users SET pw_hash=?, invite_hash=NULL, invite_expires=NULL, session_ver=session_ver+1 "
          "WHERE id=?", (hash_password(pw), uid))


def logout_everywhere(uid: int) -> None:
    db.ex("UPDATE users SET session_ver=session_ver+1 WHERE id=?", (uid,))


def touch_login(uid: int) -> None:
    db.ex("UPDATE users SET last_login=? WHERE id=?", (db.now(), uid))


def delete(uid: int, deregister: bool = False) -> None:
    """Remove a user and everything that belongs to them (not files already in the libraries).

    deregister=True also removes BookVault's device from each of their Audible
    accounts, so the stored credentials stop working even if a copy exists."""
    u = get(uid)
    if not u:
        return
    from . import audible_svc, downloads, jobs, kobo_svc
    if u["is_admin"] and (db.q1("SELECT COUNT(*) n FROM users WHERE is_admin=1 AND disabled=0")["n"] or 0) <= 1:
        raise UserError("Can't delete the last admin")
    for j in db.q("SELECT id FROM jobs WHERE user_id=? AND status IN ('queued','running')", (uid,)):
        jobs.cancel(j["id"])
    for a in db.q("SELECT id FROM accounts WHERE user_id=?", (uid,)):
        audible_svc.remove_account(a["id"], deregister=deregister)
    for a in db.q("SELECT id FROM kobo_accounts WHERE user_id=?", (uid,)):
        kobo_svc.remove_account(a["id"])
    jobs.clear_finished(uid, include_downloads=True)
    downloads.delete_user(uid)
    shutil.rmtree(CONFIG.keys_dir / f"u{uid}", ignore_errors=True)
    shutil.rmtree(CONFIG.audible_dir / f"u{uid}", ignore_errors=True)
    shutil.rmtree(CONFIG.kobo_dir / f"u{uid}", ignore_errors=True)
    for t in ("jobs", "backups", "user_settings"):
        db.ex(f"DELETE FROM {t} WHERE user_id=?", (uid,))
    db.ex("DELETE FROM users WHERE id=?", (uid,))


# ---------------------------------------------------------------- invitations / password-reset links

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_invite(uid: int) -> str:
    """One-time link token for setting a password. Only its hash is stored."""
    token = secrets.token_urlsafe(24)
    db.ex("UPDATE users SET invite_hash=?, invite_expires=? WHERE id=?",
          (_token_hash(token), db.now() + INVITE_DAYS * 86400, uid))
    return token


def by_invite(token: str) -> dict | None:
    if not token:
        return None
    r = db.q1("SELECT * FROM users WHERE invite_hash=? AND invite_expires>? AND disabled=0",
              (_token_hash(token), db.now()))
    return dict(r) if r else None


# ---------------------------------------------------------------- login throttling

_fail_lock = threading.Lock()
_failures: dict[str, list[float]] = {}
FAIL_WINDOW = 15 * 60
FAIL_LIMIT = 8


def throttled(key: str) -> bool:
    with _fail_lock:
        recent = [t for t in _failures.get(key, []) if time.time() - t < FAIL_WINDOW]
        _failures[key] = recent
        return len(recent) >= FAIL_LIMIT


def record_failure(key: str) -> None:
    with _fail_lock:
        _failures.setdefault(key, []).append(time.time())


def clear_failures(key: str) -> None:
    with _fail_lock:
        _failures.pop(key, None)


def authenticate(login: str, password: str) -> dict | None:
    u = by_login(login)
    ok = check_password(password, u["pw_hash"] if u else None)
    if not u:  # spend the same time as a real check
        check_password(password, "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAA")
    if ok and not u["disabled"]:
        touch_login(u["id"])
        return u
    return None


# ---------------------------------------------------------------- Cloudflare Access

class CloudflareAccess:
    """Verifies the token Cloudflare Access attaches to requests it lets through
    (Cf-Access-Jwt-Assertion header or CF_Authorization cookie): signed with the
    team's keys, for this application (audience), from this team, not expired."""

    def __init__(self, team: str, audience: str):
        team = team.strip().removeprefix("https://").rstrip("/")
        domain = team if "." in team else f"{team}.cloudflareaccess.com"
        self.issuer = f"https://{domain}"
        self.audience = audience.strip()
        import jwt
        self._jwks = jwt.PyJWKClient(f"{self.issuer}/cdn-cgi/access/certs", cache_keys=True, lifespan=3600,
                                     headers={"User-Agent": "BookVault"}, timeout=10)

    def signing_key(self, token: str):
        return self._jwks.get_signing_key_from_jwt(token).key

    def email(self, token: str) -> str | None:
        """The verified email, or None if the token is not valid."""
        import jwt
        try:
            claims = jwt.decode(token, self.signing_key(token), algorithms=["RS256"], audience=self.audience,
                                issuer=self.issuer, leeway=60, options={"require": ["exp", "aud", "iss"]})
        except jwt.PyJWTError as e:
            log.warning("Cloudflare Access token refused: %s", e)
            return None
        return norm_email(claims.get("email"))


@lru_cache(maxsize=2)
def _cf(team: str, aud: str) -> CloudflareAccess:
    return CloudflareAccess(team, aud)


def cloudflare() -> CloudflareAccess | None:
    return _cf(CONFIG.cf_access_team, CONFIG.cf_access_aud) if CONFIG.cf_access else None


# ---------------------------------------------------------------- first start / upgrade from single-user

def bootstrap() -> None:
    """Create the first admin (id 1) and move single-user data under it."""
    if not db.q1("SELECT 1 FROM users"):
        db.ex("INSERT INTO users(id, username, email, pw_hash, is_admin, created) VALUES(1,?,?,?,1,?)",
              ("admin", norm_email(CONFIG.admin_email),
               hash_password(CONFIG.ui_password) if CONFIG.ui_password else None, db.now()))
        log.info("created admin user 'admin'%s", " with BV_PASSWORD" if CONFIG.ui_password else " (no password)")
    elif CONFIG.admin_email and not db.q1("SELECT email FROM users WHERE id=1")["email"]:
        db.ex("UPDATE users SET email=? WHERE id=1 AND NOT EXISTS (SELECT 1 FROM users WHERE email=?)",
              (norm_email(CONFIG.admin_email), norm_email(CONFIG.admin_email)))
    from . import keys, secretbox, settings
    keys.migrate_legacy()
    settings.migrate_legacy()
    secretbox.check_key()
    secretbox.migrate()


def open_mode() -> bool:
    """No password and no Cloudflare Access on a lone admin: the UI is open (LAN-only setups)."""
    if CONFIG.cf_access:
        return False
    r = db.q1("SELECT COUNT(*) n, MAX(pw_hash) pw FROM users")
    return r["n"] == 1 and not r["pw"]
