# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
# Kobo store API usage follows kobodl (subdavis/kobo-book-downloader,
# Unlicense); see THIRD_PARTY_NOTICES.md.
"""Kobo account handling: activation-code sign-in, library sync, downloads.

Sign-in works like setting up a Kobo e-reader: BookVault registers itself as
a device, shows an activation code, and the user enters that code at
kobo.com/activate while signed in to Kobo in their own browser. BookVault
never sees the Kobo password.

Each account's device credentials (device id, user id/key, access and
refresh tokens) are stored encrypted with secretbox, one file per account.
Workers never receive them: the server unwraps each book's content keys and
proxies the download (see specs._kobo and web.w_kobo_book).
"""
from __future__ import annotations

import base64
import html
import json
import logging
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Iterator
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from . import db, secretbox
from .config import CONFIG
from .worker import kobo as kobo_crypto

log = logging.getLogger(__name__)

STORE_API = "https://storeapi.kobo.com"
AUTH_HOST = "https://auth.kobobooks.com"
ACTIVATE_URL = "https://www.kobo.com/activate"
AFFILIATE = "Kobo"
APP_VERSION = "4.38.23171"
PLATFORM_ID = "00000000-0000-0000-0000-000000000373"
DEVICE_OS = "3.0.35+"
DEVICE_OS_VERSION = "NA"
DISPLAY_PROFILE = "Android"
# Kobo e-reader user agent, as kobodl sends
USER_AGENT = ("Mozilla/5.0 (Linux; U; Android 2.0; en-us;) AppleWebKit/538.1 (KHTML, like Gecko) "
              "Version/4.0 Mobile Safari/538.1 (Kobo Touch 0373/4.38.23171)")
CLIENT_KEY = base64.b64encode(PLATFORM_ID.encode()).decode()

LOGIN_TIMEOUT = 900
POLL_EVERY = 5

_auth_lock = threading.Lock()

# Tests replace this with an httpx.MockTransport.
TRANSPORT: httpx.BaseTransport | None = None


class KoboError(RuntimeError):
    pass


# ---------------------------------------------------------------- API client

class KoboApi:
    """Minimal Kobo store client. `creds` is updated in place; on_change is
    called whenever tokens change so the caller can persist them."""

    def __init__(self, creds: dict | None = None, on_change=None):
        self.creds = creds if creds is not None else {}
        self.on_change = on_change
        self.http = httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=httpx.Timeout(60, read=300),
                                 follow_redirects=True, transport=TRANSPORT)
        self._resources: dict | None = None

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _changed(self) -> None:
        if self.on_change:
            self.on_change(self.creds)

    def _bearer(self) -> dict:
        return {"Authorization": "Bearer " + self.creds.get("AccessToken", "")}

    def _send(self, method: str, url: str, *, retry_auth: bool = True, **kw) -> httpx.Response:
        headers = {**kw.pop("headers", {}), **self._bearer()}
        r = self.http.request(method, url, headers=headers, **kw)
        if r.status_code == 401 and retry_auth and self.creds.get("RefreshToken"):
            self.refresh()
            headers.update(self._bearer())
            r = self.http.request(method, url, headers=headers, **kw)
        r.raise_for_status()
        return r

    # -- device registration and sign-in

    def authenticate_device(self, user_key: str = "") -> None:
        """Register (or re-register) the device. Without user_key the tokens are
        anonymous; with it they belong to the user who activated the device."""
        c = self.creds
        if not c.get("DeviceId"):
            c["DeviceId"] = secrets.token_hex(32)
            c["SerialNumber"] = secrets.token_hex(16)
        body = {"AffiliateName": AFFILIATE, "AppVersion": APP_VERSION, "ClientKey": CLIENT_KEY,
                "DeviceId": c["DeviceId"], "PlatformId": PLATFORM_ID, "SerialNumber": c["SerialNumber"]}
        if user_key:
            body["UserKey"] = user_key
        r = self.http.post(f"{STORE_API}/v1/auth/device", json=body)
        r.raise_for_status()
        j = r.json()
        if j.get("TokenType") != "Bearer":
            raise KoboError(f"Kobo returned an unsupported token type {j.get('TokenType')!r}")
        c["AccessToken"], c["RefreshToken"] = j["AccessToken"], j["RefreshToken"]
        if user_key:
            c["UserKey"] = j.get("UserKey") or user_key
        self._changed()

    def refresh(self) -> None:
        body = {"AppVersion": APP_VERSION, "ClientKey": CLIENT_KEY, "PlatformId": PLATFORM_ID,
                "RefreshToken": self.creds.get("RefreshToken", "")}
        r = self.http.post(f"{STORE_API}/v1/auth/refresh", json=body, headers=self._bearer())
        if r.status_code in (400, 401, 403):
            raise KoboError("Kobo refused to refresh the sign-in. Remove this Kobo account and sign in again.")
        r.raise_for_status()
        j = r.json()
        if j.get("TokenType") != "Bearer":
            raise KoboError(f"Kobo returned an unsupported token type {j.get('TokenType')!r}")
        self.creds["AccessToken"], self.creds["RefreshToken"] = j["AccessToken"], j["RefreshToken"]
        self._changed()

    def activate_on_web(self) -> tuple[str, str]:
        """Start web activation: returns (poll URL, activation code)."""
        params = {"pwspid": PLATFORM_ID, "wsa": AFFILIATE, "pwsdid": self.creds["DeviceId"],
                  "pwsav": APP_VERSION, "pwsdm": PLATFORM_ID, "pwspos": DEVICE_OS, "pwspov": DEVICE_OS_VERSION}
        r = self.http.get(f"{AUTH_HOST}/ActivateOnWeb", params=params)
        r.raise_for_status()
        page = r.text
        m = re.search(r'data-poll-endpoint="([^"]+)"', page)
        if not m:
            raise KoboError("Kobo's activation page changed: no poll endpoint found")
        poll_url = AUTH_HOST + html.unescape(m.group(1))
        m = re.search(r"qrcodegenerator/generate.+?%26code%3D(\d+)", page)
        if not m:
            raise KoboError("Kobo's activation page changed: no activation code found")
        return poll_url, m.group(1)

    def check_activation(self, poll_url: str) -> tuple[str, str, str] | None:
        """(email, user id, user key) once the user has entered the code, else None."""
        r = self.http.post(poll_url)
        r.raise_for_status()
        try:
            j = r.json()
        except ValueError as e:
            raise KoboError("unexpected answer from Kobo while waiting for activation") from e
        if j.get("Status") != "Complete":
            return None
        q = parse_qs(urlparse(j.get("RedirectUrl") or "").query)
        try:
            return q.get("email", [""])[0], q["userId"][0], q["userKey"][0]
        except (KeyError, IndexError) as e:
            raise KoboError("Kobo finished activation but returned no user id") from e

    # -- store

    def resources(self) -> dict:
        if self._resources is None:
            self._resources = self._send("GET", f"{STORE_API}/v1/initialization").json()["Resources"]
        return self._resources

    def library(self) -> list[dict]:
        """Every entitlement, following Kobo's sync tokens."""
        url = self.resources()["library_sync"]
        out: list[dict] = []
        token = ""
        for _ in range(500):
            headers = {"x-kobo-synctoken": token} if token else {}
            r = self._send("GET", url, headers=headers)
            out.extend(r.json() or [])
            token = r.headers.get("x-kobo-synctoken", "") if r.headers.get("x-kobo-sync") == "continue" else ""
            if not token:
                break
        return out

    def content_access(self, product_id: str) -> dict:
        url = self.resources()["content_access_book"].replace("{ProductId}", product_id)
        return self._send("GET", url, params={"DisplayProfile": DISPLAY_PROFILE}).json()

    def download_headers(self, url: str) -> dict:
        # storedownloads.kobo.com redirects to requester-pays S3; the header must survive the redirect
        h = {"x-amz-request-payer": "requester"}
        host = urlparse(url).hostname or ""
        if (host == "kobo.com" or host.endswith(".kobo.com")) and "amazonaws.com" not in host:
            h.update(self._bearer())
        return h


# ---------------------------------------------------------------- accounts

def accounts(uid: int | None) -> list[dict]:
    """A user's Kobo accounts; uid=None lists everyone's (scheduler only)."""
    sql = ("SELECT a.*, (SELECT COUNT(*) FROM kobo_library l WHERE l.account_id=a.id) n_items, "
           "(SELECT COUNT(*) FROM kobo_library l WHERE l.account_id=a.id AND backed_up_at IS NOT NULL) n_backed "
           "FROM kobo_accounts a")
    rows = db.q(sql + " ORDER BY name") if uid is None else db.q(sql + " WHERE a.user_id=? ORDER BY name", (uid,))
    return [dict(r) for r in rows]


def owns(uid: int, account_id: int | None) -> bool:
    return account_id is not None and db.q1("SELECT 1 FROM kobo_accounts WHERE id=? AND user_id=?",
                                            (account_id, uid)) is not None


def account(account_id: int) -> dict:
    r = db.q1("SELECT * FROM kobo_accounts WHERE id=?", (account_id,))
    if not r:
        raise KeyError(f"no Kobo account {account_id}")
    return dict(r)


def _auth_path(uid: int, name: str) -> Path:
    d = CONFIG.kobo_dir / f"u{int(uid)}"
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    # random suffix: names that sanitise alike ("my kobo", "my_kobo") must not share a file
    return d / (re.sub(r"[^A-Za-z0-9_-]", "_", name)[:60] + "-" + secrets.token_hex(4) + ".json")


def load_creds(account_id: int) -> dict:
    return json.loads(secretbox.read(account(account_id)["auth_file"]))


def _saver(path: Path):
    def save(creds: dict) -> None:
        with _auth_lock:
            secretbox.write(path, json.dumps(creds).encode())
    return save


def api_for(account_id: int) -> KoboApi:
    path = Path(account(account_id)["auth_file"])
    return KoboApi(json.loads(secretbox.read(path)), on_change=_saver(path))


def _register(uid: int, name: str, creds: dict) -> int:
    """Save a signed-in device; signing in again under the same name replaces it."""
    email = creds.get("Email") or None
    existing = db.q1("SELECT id, auth_file FROM kobo_accounts WHERE user_id=? AND name=?", (uid, name))
    if existing:
        _saver(Path(existing["auth_file"]))(creds)
        db.ex("UPDATE kobo_accounts SET email=?, sync_error=NULL WHERE id=?", (email, existing["id"]))
        return existing["id"]
    path = _auth_path(uid, name)
    _saver(path)(creds)
    return db.ex("INSERT INTO kobo_accounts(user_id, name, email, auth_file, created) VALUES(?,?,?,?,?)",
                 (uid, name, email, str(path), db.now()))


def remove_account(account_id: int) -> None:
    acc = account(account_id)
    Path(acc["auth_file"]).unlink(missing_ok=True)
    db.ex("DELETE FROM kobo_library WHERE account_id=?", (account_id,))
    db.ex("DELETE FROM kobo_accounts WHERE id=?", (account_id,))


# ---------------------------------------------------------------- activation-code sign-in

class LoginSession:
    def __init__(self, uid: int, name: str):
        self.id = secrets.token_urlsafe(12)
        self.uid = uid
        self.name = name
        self.status = "starting"     # starting|waiting|registering|done|error|canceled
        self.code: str | None = None
        self.error: str | None = None
        self.account_id: int | None = None
        self.created = time.time()
        self._stop = threading.Event()

    def cancel(self) -> None:
        self._stop.set()

    def run(self) -> None:
        try:
            with KoboApi({}) as api:
                api.authenticate_device()
                poll_url, self.code = api.activate_on_web()
                self.status = "waiting"
                deadline = time.time() + LOGIN_TIMEOUT
                found = None
                while not found:
                    if self._stop.wait(POLL_EVERY):
                        self.status = "canceled"
                        return
                    if time.time() > deadline:
                        raise KoboError("The activation code expired after 15 minutes. Start again.")
                    found = api.check_activation(poll_url)
                self.status = "registering"
                email, user_id, user_key = found
                api.creds.update(Email=email, UserId=user_id)
                api.authenticate_device(user_key)
                self.account_id = _register(self.uid, self.name, api.creds)
            self.status = "done"
        except Exception as e:  # noqa: BLE001 - shown to the user
            log.exception("kobo sign-in failed")
            self.error = str(e) or e.__class__.__name__
            self.status = "error"

    def public(self) -> dict:
        return {"id": self.id, "status": self.status, "code": self.code, "activate_url": ACTIVATE_URL,
                "error": self.error, "account_id": self.account_id}


_sessions: dict[str, LoginSession] = {}


def start_login(uid: int, name: str) -> LoginSession:
    for k, s in list(_sessions.items()):
        if time.time() - s.created > LOGIN_TIMEOUT + 300:
            s.cancel()
            _sessions.pop(k, None)
    s = LoginSession(uid, name)
    _sessions[s.id] = s
    threading.Thread(target=s.run, daemon=True, name=f"kobo-login-{s.id}").start()
    for _ in range(200):  # the code arrives after two quick requests; wait briefly for it
        if s.code or s.status in ("error", "done"):
            break
        time.sleep(0.05)
    return s


def login_session(sid: str, uid: int) -> LoginSession | None:
    s = _sessions.get(sid)
    return s if s and s.uid == uid else None


# ---------------------------------------------------------------- library

def _authors(meta: dict) -> list[str]:
    roles = meta.get("ContributorRoles") or []
    names = [c["Name"] for c in roles if c.get("Role") == "Author" and c.get("Name")]
    if not names and roles and roles[0].get("Name"):
        # library_sync often leaves Role empty; the first contributor is the best guess (as kobodl does)
        names = [roles[0]["Name"]]
    if not names and meta.get("Contributors"):
        c = meta["Contributors"]
        names = [x.strip() for x in (c if isinstance(c, list) else str(c).split(",")) if str(x).strip()]
    return names


def _image(template: str | None, image_id: str | None, w: int, h: int) -> str | None:
    if not template or not image_id:
        return None
    try:
        return template.format(ImageId=image_id, Width=w, Height=h, Quality=85, IsGreyscale="false")
    except (KeyError, IndexError, ValueError):
        return None


def parse_entitlement(ent: dict, image_template: str | None = None) -> dict | None:
    """A library row from one library_sync entry, or None for things we skip
    (previews, refunded books, Kobo Plus subscription markers, reading state)."""
    ne = ent.get("NewEntitlement") or ent.get("ChangedEntitlement")
    if not ne:
        return None
    if "BookMetadata" in ne:
        meta, audio, e = ne["BookMetadata"], False, ne.get("BookEntitlement") or {}
    elif "AudiobookMetadata" in ne:
        meta, audio, e = ne["AudiobookMetadata"], True, ne.get("AudiobookEntitlement") or {}
    else:
        return None
    if e.get("Accessibility") == "Preview" or e.get("IsLocked"):
        return None
    pid = meta.get("RevisionId") or meta.get("Id")
    if not pid:
        return None
    series = meta.get("Series") or {}
    image_id = meta.get("CoverImageId") or meta.get("ImageId")
    return {
        "product_id": pid,
        "title": meta.get("Title"),
        "subtitle": meta.get("SubTitle") or meta.get("Subtitle"),
        "authors": _authors(meta),
        "series_title": series.get("Name"),
        "series_seq": str(series.get("Number") or series.get("NumberFloat") or "") or None,
        "release_date": (meta.get("PublicationDate") or "")[:10] or None,
        "date_added": e.get("Created") or e.get("LastModified"),
        "cover_url": _image(image_template, image_id, 300, 450),
        "cover_large": _image(image_template, image_id, 1200, 1800),
        "is_audiobook": 1 if audio else 0,
        "archived": 1 if e.get("IsRemoved") else 0,
        "accessibility": e.get("Accessibility") or "Full",
        "raw": meta,
    }


def sync_library(account_id: int) -> dict:
    try:
        with api_for(account_id) as api:
            template = api.resources().get("image_url_template")
            entries = api.library()
    except Exception as e:
        db.ex("UPDATE kobo_accounts SET sync_error=? WHERE id=?", (str(e)[:500], account_id))
        raise
    seen_before = {r["product_id"] for r in db.q("SELECT product_id FROM kobo_library WHERE account_id=?",
                                                 (account_id,))}
    rows: dict[str, dict] = {}
    for ent in entries:
        row = parse_entitlement(ent, template)
        if row:
            rows[row["product_id"]] = row
    new = []
    for pid, row in rows.items():
        rec = dict(row, account_id=account_id, authors=db.dumps(row["authors"]), raw=db.dumps(row["raw"]),
                   first_seen=db.now())
        cols = ",".join(rec)
        upd = ",".join(f"{k}=excluded.{k}" for k in rec if k not in ("account_id", "product_id", "first_seen"))
        db.ex(f"INSERT INTO kobo_library({cols}) VALUES({','.join('?' * len(rec))}) "
              f"ON CONFLICT(account_id, product_id) DO UPDATE SET {upd}", list(rec.values()))
        if pid not in seen_before:
            new.append(pid)
    # books no longer in the account (returned, refunded) disappear from the list
    gone = seen_before - set(rows)
    for pid in gone:
        db.ex("DELETE FROM kobo_library WHERE account_id=? AND product_id=? AND backed_up_at IS NULL",
              (account_id, pid))
    db.ex("UPDATE kobo_accounts SET last_sync=?, sync_error=NULL WHERE id=?", (db.now(), account_id))
    return {"total": len(rows), "new": new, "first_sync": not seen_before}


def library_item(account_id: int, product_id: str) -> dict | None:
    r = db.q1("SELECT * FROM kobo_library WHERE account_id=? AND product_id=?", (account_id, product_id))
    if not r:
        return None
    d = dict(r)
    d["authors"] = db.loads(d["authors"], [])
    d["raw"] = db.loads(d["raw"], {})
    return d


def not_backed_up(account_id: int) -> list[str]:
    return [r["product_id"] for r in db.q(
        "SELECT product_id FROM kobo_library WHERE account_id=? AND backed_up_at IS NULL AND is_audiobook=0 "
        "AND archived=0 AND accessibility='Full'", (account_id,))]


def _plain(text: str) -> str:
    text = re.sub(r"(?i)</p>|<br\s*/?>", "\n\n", text or "")
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return re.sub(r"\n\s*\n+", "\n\n", re.sub(r"[ \t]+", " ", text)).strip()


def book_meta(item: dict) -> dict:
    raw = item.get("raw") or {}
    return {
        "title": item.get("title"),
        "subtitle": item.get("subtitle"),
        "authors": item.get("authors") or [],
        "series_title": item.get("series_title"),
        "series_seq": item.get("series_seq"),
        "release_date": item.get("release_date"),
        "publisher": (raw.get("Publisher") or {}).get("Name") if isinstance(raw.get("Publisher"), dict)
        else raw.get("PublisherName"),
        "language": raw.get("Language"),
        "isbn": raw.get("Isbn") or raw.get("ISBN"),
        "description": _plain(raw.get("Description") or ""),
        "cover_url": item.get("cover_large") or item.get("cover_url"),
    }


# ---------------------------------------------------------------- downloads

def _pick_url(entries: list[dict]) -> tuple[str, str]:
    """(download URL, DRM type) of the first format BookVault can handle."""
    seen = []
    for e in entries or []:
        drm = e.get("DrmType") or e.get("DRMType") or "None"
        url = e.get("DownloadUrl") or e.get("Url")
        seen.append(f"{e.get('UrlFormat') or e.get('Format')}/{drm}")
        if url and drm in ("KDRM", "None"):
            return url, drm
    if any("AdobeDrm" in s for s in seen):
        raise KoboError("Kobo only offers this book with Adobe DRM. Download it with Adobe Digital Editions "
                        "and upload the EPUB with your Adobe key instead.")
    raise KoboError("Kobo offers no downloadable format for this book" + (f" ({', '.join(seen)})" if seen else ""))


def _clean_url(url: str) -> str:
    """kobodl drops the 'b' parameter from Kobo download links."""
    p = urlparse(url)
    if "amazonaws.com" in (p.hostname or ""):
        return url
    q = parse_qs(p.query)
    q.pop("b", None)
    return p._replace(query=urlencode(q, doseq=True)).geturl()


def download_info(api: KoboApi, item: dict) -> dict:
    """Fresh download URL, DRM type and unwrapped per-file keys for one book."""
    if item["is_audiobook"]:
        raise KoboError("Kobo audiobooks aren't supported yet")
    if item["archived"]:
        raise KoboError("This book is archived on Kobo. Restore it in your Kobo library on kobo.com first, "
                        "then sync again.")
    cab = api.content_access(item["product_id"])
    entries = cab.get("ContentUrls") or cab.get("DownloadUrls")
    if not entries:  # some titles only carry URLs in the library metadata (kobodl issue #185)
        raw = item.get("raw") or {}
        entries = raw.get("ContentUrls") or raw.get("DownloadUrls")
    url, drm = _pick_url(entries or [])
    keys = {k["Name"]: k["Value"] for k in cab.get("ContentKeys") or [] if k.get("Name") and k.get("Value")}
    page_keys: dict[str, str] = {}
    if drm == "KDRM":
        if not keys:
            raise KoboError("Kobo returned no decryption keys for this book")
        c = api.creds
        page_keys = kobo_crypto.unwrap_keys(c["DeviceId"], c["UserId"], keys)
    return {"url": _clean_url(url), "drm": drm, "page_keys": page_keys}


def stream_book(account_id: int, product_id: str) -> Iterator[bytes]:
    """The encrypted kepub, streamed from Kobo (the server keeps the tokens)."""
    item = library_item(account_id, product_id)
    if not item:
        raise KoboError("This book is no longer in the Kobo library. Sync and try again.")
    api = api_for(account_id)
    try:
        url = download_info(api, item)["url"]
        for attempt in (1, 2):
            with api.http.stream("GET", url, headers=api.download_headers(url)) as r:
                if r.status_code == 401 and attempt == 1:
                    r.read()
                    api.refresh()
                    continue
                r.raise_for_status()
                yield from r.iter_bytes(1 << 20)
                return
    finally:
        api.close()
