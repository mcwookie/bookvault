# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Audible account handling: external-browser login, library sync, licences.

Login never sees the user's Amazon password: the app shows Amazon's sign-in
URL, the user signs in in their own browser, then pastes back the URL Amazon
redirects to (which carries a one-time authorization code).
"""
from __future__ import annotations

import html
import logging
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import audible
from audible.aescipher import decrypt_voucher_from_licenserequest
from audible.activation_bytes import get_activation_bytes

import json

from . import db, secretbox
from .config import CONFIG

log = logging.getLogger(__name__)

LOCALES = {
    "us": "United States", "uk": "United Kingdom", "ca": "Canada", "au": "Australia",
    "de": "Germany", "fr": "France", "it": "Italy", "es": "Spain", "in": "India",
    "jp": "Japan", "br": "Brazil",
}

LIBRARY_GROUPS = ("contributors,customer_rights,media,price,product_attrs,product_desc,"
                  "product_details,product_extended_attrs,relationships,series,"
                  "category_ladders,origin_asin,is_finished,percent_complete")

_auth_lock = threading.Lock()


# ---------------------------------------------------------------- accounts

def accounts(uid: int | None) -> list[dict]:
    """A user's Audible accounts; uid=None lists every user's (scheduler only)."""
    out = []
    sql = ("SELECT a.*, (SELECT COUNT(*) FROM library l WHERE l.account_id=a.id) n_items, "
           "(SELECT COUNT(*) FROM library l WHERE l.account_id=a.id AND backed_up_at IS NOT NULL) n_backed "
           "FROM accounts a")
    rows = db.q(sql + " ORDER BY name") if uid is None else db.q(sql + " WHERE a.user_id=? ORDER BY name", (uid,))
    for r in rows:
        out.append(dict(r))
    return out


def owns(uid: int, account_id: int | None) -> bool:
    return account_id is not None and db.q1("SELECT 1 FROM accounts WHERE id=? AND user_id=?",
                                            (account_id, uid)) is not None


def account(account_id: int) -> dict:
    r = db.q1("SELECT * FROM accounts WHERE id=?", (account_id,))
    if not r:
        raise KeyError(f"no account {account_id}")
    return dict(r)


def _auth_path(uid: int, name: str) -> Path:
    d = CONFIG.audible_dir / f"u{int(uid)}"
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    return d / (re.sub(r"[^A-Za-z0-9_-]", "_", name) + ".json")


def _write_auth(path: Path, auth: audible.Authenticator) -> None:
    """Auth files are encrypted at rest (secretbox); never written in plaintext."""
    secretbox.write(path, json.dumps(auth.to_dict()).encode())


def load_auth(account_id: int) -> audible.Authenticator:
    acc = account(account_id)
    return audible.Authenticator.from_dict(json.loads(secretbox.read(acc["auth_file"])))


def save_auth(account_id: int, auth: audible.Authenticator) -> None:
    acc = account(account_id)
    with _auth_lock:
        _write_auth(Path(acc["auth_file"]), auth)


def device_name(account_id: int) -> str | None:
    """The name Amazon shows for BookVault's device, for revoking it there."""
    try:
        return (load_auth(account_id).device_info or {}).get("device_name")
    except Exception:  # noqa: BLE001 - informational only
        return None


def _register(uid: int, name: str, locale: str, auth: audible.Authenticator) -> int:
    path = _auth_path(uid, name)
    _write_auth(path, auth)
    existing = db.q1("SELECT id FROM accounts WHERE user_id=? AND name=?", (uid, name))
    if existing:
        db.ex("UPDATE accounts SET locale=?, auth_file=? WHERE id=?", (locale, str(path), existing["id"]))
        return existing["id"]
    return db.ex("INSERT INTO accounts(user_id, name, locale, auth_file, created) VALUES(?,?,?,?,?)",
                 (uid, name, locale, str(path), db.now()))


def import_auth_file(uid: int, name: str, data: bytes, password: str | None = None) -> int:
    """Import an existing audible-cli / audible auth file."""
    tmp = CONFIG.audible_dir / f".import-{secrets.token_hex(4)}.json"
    tmp.write_bytes(data)
    tmp.chmod(0o600)
    try:
        auth = audible.Authenticator.from_file(tmp, password=password or None)
    finally:
        tmp.unlink(missing_ok=True)
    if auth.device_info is None or auth.customer_info is None:
        raise ValueError("auth file has no device registration; it cannot request licences")
    locale = auth.locale.country_code if auth.locale else "us"
    account_id = _register(uid, name, locale, auth)
    ab = getattr(auth, "activation_bytes", None)
    if ab:  # audible-cli caches these; saves a round trip for .aax uploads
        db.ex("UPDATE accounts SET activation_bytes=? WHERE id=?", (secretbox.enc_str(ab), account_id))
    return account_id


def remove_account(account_id: int, deregister: bool) -> None:
    acc = account(account_id)
    if deregister:
        try:
            auth = load_auth(account_id)
            auth.deregister_device()
        except Exception as e:  # noqa: BLE001 - still remove locally
            log.warning("deregister failed: %s", e)
    Path(acc["auth_file"]).unlink(missing_ok=True)
    db.ex("DELETE FROM library WHERE account_id=?", (account_id,))
    db.ex("DELETE FROM accounts WHERE id=?", (account_id,))


# ---------------------------------------------------------------- external login flow

class LoginSession:
    def __init__(self, uid: int, name: str, locale: str, with_username: bool):
        self.id = secrets.token_urlsafe(12)
        self.uid = uid
        self.name = name
        self.locale = locale
        self.with_username = with_username
        self.status = "starting"     # starting|waiting|registering|done|error
        self.url: str | None = None
        self.error: str | None = None
        self.account_id: int | None = None
        self.created = time.time()
        self._redirect: str | None = None
        self._event = threading.Event()

    def _callback(self, url: str) -> str:
        self.url = url
        self.status = "waiting"
        if not self._event.wait(timeout=900):
            raise TimeoutError("login timed out after 15 minutes")
        self.status = "registering"
        return self._redirect or ""

    def submit(self, redirect_url: str) -> None:
        if "openid.oa2.authorization_code" not in redirect_url:
            raise ValueError("That URL has no authorization code. Copy the full address of the "
                             "page Amazon shows after signing in (usually a 'page not found').")
        self._redirect = redirect_url.strip()
        self._event.set()

    def run(self) -> None:
        try:
            auth = audible.Authenticator.from_login_external(
                locale=self.locale, with_username=self.with_username,
                login_url_callback=self._callback)
            self.account_id = _register(self.uid, self.name, self.locale, auth)
            self.status = "done"
        except Exception as e:  # noqa: BLE001 - shown to user
            log.exception("audible login failed")
            self.error = str(e) or e.__class__.__name__
            self.status = "error"

    def public(self) -> dict:
        return {"id": self.id, "status": self.status, "url": self.url, "error": self.error,
                "account_id": self.account_id}


_sessions: dict[str, LoginSession] = {}


def start_login(uid: int, name: str, locale: str, with_username: bool = False) -> LoginSession:
    for k, s in list(_sessions.items()):
        if time.time() - s.created > 1800:
            _sessions.pop(k, None)
    s = LoginSession(uid, name, locale, with_username)
    _sessions[s.id] = s
    threading.Thread(target=s.run, daemon=True, name=f"audible-login-{s.id}").start()
    for _ in range(100):  # URL is built synchronously; wait briefly for it
        if s.url or s.status == "error":
            break
        time.sleep(0.05)
    return s


def login_session(sid: str, uid: int) -> LoginSession | None:
    s = _sessions.get(sid)
    return s if s and s.uid == uid else None


# ---------------------------------------------------------------- library

def _names(lst) -> list[str]:
    return [x.get("name", "") for x in (lst or []) if x.get("name")]


def _series(item) -> tuple[str | None, str | None]:
    series = item.get("series") or []
    if not series:
        return None, None

    def key(s):
        try:
            return float(s.get("sequence") or 0)
        except ValueError:
            return 0.0
    s = sorted(series, key=key)[-1]
    return s.get("title"), s.get("sequence") or None


def _is_plus(item) -> bool:
    if item.get("benefit_id") == "AYCL" or item.get("is_ayce"):
        return True
    origin = (item.get("origin_type") or "")
    return origin in ("AudibleDiscovery", "AudibleChannels")


def _children(item) -> list[dict]:
    kids = [r for r in (item.get("relationships") or [])
            if r.get("relationship_to_product") == "child" and r.get("relationship_type") == "component"]
    kids.sort(key=lambda r: float(r.get("sort") or 0))
    return [{"asin": r["asin"], "title": r.get("title"), "sort": r.get("sort")} for r in kids]


def sync_library(account_id: int) -> dict:
    auth = load_auth(account_id)
    items: list[dict] = []
    try:
        with audible.Client(auth=auth, timeout=60) as client:
            page = 1
            while True:
                r = client.get("1.0/library", num_results=1000, page=page,
                               response_groups=LIBRARY_GROUPS, image_sizes="500,1215",
                               sort_by="-PurchaseDate")
                batch = r.get("items", [])
                items.extend(batch)
                if len(batch) < 1000:
                    break
                page += 1
        save_auth(account_id, auth)  # persist refreshed access token
    except Exception as e:
        db.ex("UPDATE accounts SET sync_error=? WHERE id=?", (str(e)[:500], account_id))
        raise

    seen_before = {r["asin"] for r in db.q("SELECT asin FROM library WHERE account_id=?", (account_id,))}
    new = []
    for it in items:
        delivery = it.get("content_delivery_type") or ""
        if delivery in ("PodcastParent", "Periodical") or it.get("content_type") == "Podcast":
            continue
        st, sq = _series(it)
        imgs = it.get("product_images") or {}
        row = {
            "account_id": account_id, "asin": it["asin"], "title": it.get("title"),
            "subtitle": it.get("subtitle"),
            "authors": db.dumps(_names(it.get("authors"))),
            "narrators": db.dumps(_names(it.get("narrators"))),
            "series_title": st, "series_seq": sq,
            "release_date": it.get("release_date"), "purchase_date": it.get("purchase_date"),
            "runtime_min": it.get("runtime_length_min"),
            "cover_url": imgs.get("500") or imgs.get("1215"),
            "language": it.get("language"), "delivery_type": delivery,
            "is_plus": 1 if _is_plus(it) else 0,
            "children": db.dumps(_children(it)),
            "raw": db.dumps(it), "first_seen": db.now(),
        }
        cols = ",".join(row)
        upd = ",".join(f"{k}=excluded.{k}" for k in row if k not in ("account_id", "asin", "first_seen"))
        db.ex(f"INSERT INTO library({cols}) VALUES({','.join('?' * len(row))}) "
              f"ON CONFLICT(account_id, asin) DO UPDATE SET {upd}", list(row.values()))
        if it["asin"] not in seen_before:
            new.append(it["asin"])
    db.ex("UPDATE accounts SET last_sync=?, sync_error=NULL WHERE id=?", (db.now(), account_id))
    return {"total": len(items), "new": new, "first_sync": not seen_before}


def library_item(account_id: int, asin: str) -> dict | None:
    r = db.q1("SELECT * FROM library WHERE account_id=? AND asin=?", (account_id, asin))
    if not r:
        return None
    d = dict(r)
    for k in ("authors", "narrators", "children"):
        d[k] = db.loads(d[k], [])
    d["raw"] = db.loads(d["raw"], {})
    return d


def find_by_asin(asin: str, uid: int) -> dict | None:
    r = db.q1("SELECT l.account_id FROM library l JOIN accounts a ON a.id=l.account_id "
              "WHERE l.asin=? AND a.user_id=? LIMIT 1", (asin, uid))
    return library_item(r["account_id"], asin) if r else None


# ---------------------------------------------------------------- licences

LICENSE_HEADERS = {
    "X-ADP-SW": "37801821",
    "X-ADP-Transport": "WIFI",
    "X-ADP-LTO": "120",
    "X-Device-Type-Id": "A2CZJZGLK2JJVM",
    "device_idiom": "phone",
}


def product_metadata(client: audible.Client, asin: str) -> dict:
    r = client.get(f"1.0/catalog/products/{asin}",
                   response_groups="contributors,media,product_attrs,product_desc,product_details,"
                                   "product_extended_attrs,series,category_ladders",
                   image_sizes="500,1215")
    return r.get("product", {})


def license_for(account_id: int, asin: str) -> dict:
    """Request a download licence; returns url, key/iv, codec, chapters, metadata."""
    auth = load_auth(account_id)
    with audible.Client(auth=auth, timeout=60) as client:
        body = {
            "supported_drm_types": ["Mpeg", "Adrm"],
            "quality": "High",
            "consumption_type": "Download",
            "response_groups": "last_position_heard,pdf_url,content_reference,chapter_info",
        }
        headers = dict(LICENSE_HEADERS, **{"X-Amzn-RequestId": secrets.token_hex(20).upper()})
        lr = client.post(f"1.0/content/{asin}/licenserequest", body=body, headers=headers)
        cl = lr["content_license"]
        if cl.get("status_code") == "Denied":
            reasons = "; ".join(r.get("message", "") for r in cl.get("license_denial_reasons") or [])
            raise RuntimeError(f"Audible denied the licence: {cl.get('message')} {reasons}".strip())
        meta = cl.get("content_metadata") or {}
        url = (meta.get("content_url") or {}).get("offline_url")
        if not url:
            raise RuntimeError("Audible returned no download URL for this title")
        drm = cl.get("drm_type")
        out: dict[str, Any] = {
            "url": url,
            "drm_type": drm,
            "codec": (meta.get("content_reference") or {}).get("content_format"),
            "chapters": (meta.get("chapter_info") or {}),
        }
        if drm == "Adrm":
            v = decrypt_voucher_from_licenserequest(auth, lr)
            out["key"], out["iv"] = v["key"], v["iv"]
        elif drm != "Mpeg":
            raise RuntimeError(f"unsupported DRM type {drm!r} (e.g. Widevine-only title)")
        # Tree chapter titles (nested parts) from the metadata endpoint, if available
        try:
            cm = client.get(f"1.0/content/{asin}/metadata",
                            response_groups="chapter_info,content_reference",
                            quality="High", drm_type=drm or "Adrm", chapter_titles_type="Tree")
            ci = (cm.get("content_metadata") or {}).get("chapter_info")
            if ci and ci.get("chapters"):
                out["chapters"] = ci
        except Exception as e:  # noqa: BLE001 - fall back to licence chapters
            log.info("chapter metadata fetch failed for %s: %s", asin, e)
        try:
            out["product"] = product_metadata(client, asin)
        except Exception as e:  # noqa: BLE001
            log.info("product metadata fetch failed for %s: %s", asin, e)
            out["product"] = {}
    save_auth(account_id, auth)
    return out


def activation_bytes(account_id: int) -> str:
    acc = account(account_id)
    if acc.get("activation_bytes"):
        return secretbox.dec_str(acc["activation_bytes"])
    auth = load_auth(account_id)
    ab = get_activation_bytes(auth)
    db.ex("UPDATE accounts SET activation_bytes=? WHERE id=?", (secretbox.enc_str(ab), account_id))
    return ab


def _plain(text: str) -> str:
    """Audible summaries are HTML: keep paragraph breaks, drop tags, decode entities."""
    text = re.sub(r"(?i)</p>|<br\s*/?>", "\n\n", text)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def meta_from_product(p: dict, asin: str) -> dict:
    """Normalise an API product/library item into our metadata dict."""
    st, sq = _series(p)
    imgs = p.get("product_images") or {}
    genres = []
    for ladder in p.get("category_ladders") or []:
        for step in ladder.get("ladder") or []:
            if step.get("name") and step["name"] not in genres:
                genres.append(step["name"])
    return {
        "asin": asin,
        "title": p.get("title"),
        "subtitle": p.get("subtitle"),
        "authors": _names(p.get("authors")),
        "narrators": _names(p.get("narrators")),
        "series_title": st,
        "series_seq": sq,
        "release_date": p.get("release_date"),
        "publisher": p.get("publisher_name"),
        "language": p.get("language"),
        "description": _plain(p.get("publisher_summary") or p.get("merchandising_summary") or ""),
        "genres": genres,
        "copyright": html.unescape(p["copyright"]) if p.get("copyright") else None,
        "cover_url": imgs.get("1215") or imgs.get("500"),
        "is_adult": p.get("is_adult_product"),
        "format_type": p.get("format_type"),
    }
