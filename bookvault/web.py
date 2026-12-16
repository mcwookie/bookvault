# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""FastAPI app: web UI, UI JSON API, and the worker API."""
from __future__ import annotations

import hmac
import logging
import os
import socket
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlencode, urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from . import (__version__, adobe, audible_svc, db, downloads, intake, jobs, keys, kobo_svc, naming, scheduler,
               secretbox, settings, users)
from .config import CONFIG

log = logging.getLogger(__name__)
HERE = Path(__file__).parent

CONFIG.ensure_dirs()


@asynccontextmanager
async def lifespan(_app):
    startup()
    yield


app = FastAPI(title="BookVault", version=__version__, docs_url=None, redoc_url=None, lifespan=lifespan)
templates = Jinja2Templates(directory=str(HERE / "templates"))
app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

PUBLIC_PATHS = ("/static/", "/api/worker/", "/healthz")
LOGIN_PATHS = ("/login", "/invite/")


def _resolve_user(request: Request) -> tuple[dict | None, str | None]:
    """(signed-in user, unknown Cloudflare Access email)."""
    cf = users.cloudflare()
    token = request.headers.get("cf-access-jwt-assertion") or request.cookies.get("CF_Authorization")
    if cf and token:
        email = cf.email(token)
        if email:
            u = users.by_email(email)
            if not u or u["disabled"]:
                return None, email
            if request.session.get("uid") != u["id"] or request.session.get("ver") != u["session_ver"]:
                request.session.update(uid=u["id"], ver=u["session_ver"], via="cloudflare")
                users.touch_login(u["id"])
            return u, None
    u = users.get(request.session.get("uid"))
    if u and not u["disabled"] and request.session.get("ver") == u["session_ver"]:
        return u, None
    if users.open_mode():
        return users.get(1), None
    return None, None


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    request.state.user = None
    if path.startswith(PUBLIC_PATHS):
        return await call_next(request)
    # CSRF: browsers send Origin on cross-site POSTs; refuse ones from other sites
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin and origin != "null":
        if urlparse(origin).netloc.lower() != (request.headers.get("host") or "").lower():
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
    user, unknown_email = await run_in_threadpool(_resolve_user, request)
    request.state.user = user
    if user or path.startswith(LOGIN_PATHS):
        return await call_next(request)
    if path.startswith("/api/") or path.startswith("/downloads/"):
        return JSONResponse({"detail": "login required"}, status_code=401)
    if unknown_email:
        return render(request, "login.html", error=None, not_invited=unknown_email, status_code=403)
    return RedirectResponse("/login", status_code=303)


# added after the auth middleware so it wraps it (session must be decoded first)
app.add_middleware(SessionMiddleware, secret_key=CONFIG.secret_key(), session_cookie="bookvault",
                   max_age=30 * 24 * 3600, same_site="lax", https_only=False)


def me(request: Request) -> dict:
    u = request.state.user
    if not u:
        raise HTTPException(401, "login required")
    return u


def admin(request: Request) -> dict:
    u = me(request)
    if not u["is_admin"]:
        raise HTTPException(403, "admins only")
    return u


def render(request: Request, name: str, status_code: int = 200, **ctx):
    ctx.setdefault("nav", name.split(".")[0])
    u = request.state.user
    ctx["user"] = u
    ctx["is_admin"] = bool(u and u["is_admin"])
    ctx["can_logout"] = bool(u) and not users.open_mode() and request.session.get("via") != "cloudflare"
    ctx["multiuser"] = users.multiuser()
    ctx["version"] = __version__
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def _my_job(request: Request, job_id: int) -> dict:
    """A job the signed-in user may see: their own, or any job for an admin."""
    u = me(request)
    j = jobs.get(job_id)
    if not j or (j["user_id"] != u["id"] and not u["is_admin"]):
        raise HTTPException(404)
    return j


def _my_account(request: Request, account_id: int) -> None:
    if not audible_svc.owns(me(request)["id"], account_id):
        raise HTTPException(404, "no such account")


def _my_kobo(request: Request, account_id: int) -> None:
    if not kobo_svc.owns(me(request)["id"], account_id):
        raise HTTPException(404, "no such Kobo account")


# ================================================================ lifecycle

_started = False


def startup() -> None:
    global _started
    if _started:
        return
    _started = True
    db.conn()
    users.bootstrap()
    jobs.reset_local_running(f"builtin-{socket.gethostname()}")
    if CONFIG.local_worker:
        from .worker.runner import start_local
        start_local(CONFIG.local_concurrency)
    scheduler.Scheduler().start()
    if not secretbox.enabled():
        log.warning("BV_ENCRYPTION_KEY is not set: Audible credentials and ebook keys are stored unencrypted")
    log.info("BookVault %s started (local worker: %s, remote workers: %s, Cloudflare Access: %s)", __version__,
             CONFIG.local_worker, "enabled" if CONFIG.worker_token else "disabled",
             "on" if CONFIG.cf_access else "off")


@app.get("/healthz")
def healthz():
    db.q1("SELECT 1")
    return {"ok": True}


# ================================================================ login / invitations / my account

@app.get("/login")
def login_page(request: Request):
    if request.state.user:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", error=None)


@app.post("/login")
def login_post(request: Request, login: str = Form(""), password: str = Form(...)):
    key = (login or "").strip().lower()
    if users.throttled(key):
        return render(request, "login.html", error="Too many failed attempts. Try again in 15 minutes.",
                      status_code=429)
    u = users.authenticate(login, password)
    if not u:
        users.record_failure(key)
        return render(request, "login.html", error="Wrong username or password", status_code=401)
    users.clear_failures(key)
    request.session.clear()
    request.session.update(uid=u["id"], ver=u["session_ver"], via="password")
    return RedirectResponse("/", status_code=303)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/invite/{token}")
def invite_page(request: Request, token: str):
    u = users.by_invite(token)
    return render(request, "invite.html", invitee=u, token=token, error=None,
                  status_code=200 if u else 404)


@app.post("/invite/{token}")
def invite_post(request: Request, token: str, password: str = Form(...), password2: str = Form(...)):
    u = users.by_invite(token)
    if not u:
        return render(request, "invite.html", invitee=None, token=token, error=None, status_code=404)
    try:
        if password != password2:
            raise users.UserError("The passwords don't match")
        users.set_password(u["id"], password)
    except users.UserError as e:
        return render(request, "invite.html", invitee=u, token=token, error=str(e), status_code=400)
    u = users.get(u["id"])
    users.touch_login(u["id"])
    request.session.clear()
    request.session.update(uid=u["id"], ver=u["session_ver"], via="password")
    return RedirectResponse("/", status_code=303)


@app.get("/me")
def me_page(request: Request, msg: str = "", err: str = ""):
    return render(request, "me.html", msg=msg, err=err, cf=CONFIG.cf_access,
                  via=request.session.get("via"))


@app.post("/me/password")
def me_password(request: Request, current: str = Form(""), password: str = Form(...), password2: str = Form(...)):
    u = me(request)
    if u["pw_hash"] and not users.check_password(current, u["pw_hash"]):
        return RedirectResponse("/me?err=Current+password+is+wrong", status_code=303)
    if password != password2:
        return RedirectResponse("/me?err=The+passwords+don%27t+match", status_code=303)
    try:
        users.set_password(u["id"], password)
    except users.UserError as e:
        return RedirectResponse("/me?" + urlencode({"err": str(e)}), status_code=303)
    request.session.update(ver=users.get(u["id"])["session_ver"])
    return RedirectResponse("/me?msg=Password+changed", status_code=303)


@app.post("/me/logout-everywhere")
def me_logout_all(request: Request):
    users.logout_everywhere(me(request)["id"])
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ================================================================ users (admin)

@app.get("/users")
def users_page(request: Request, msg: str = "", err: str = "", link: str = ""):
    admin(request)
    return render(request, "users.html", people=users.listing(), msg=msg, err=err, link=link,
                  cf=CONFIG.cf_access, default_quota=settings.get("user_quota_gb"),
                  srv_days=settings.get("download_retention_days"))


def _invite_link(request: Request, uid: int) -> str:
    return str(request.base_url).rstrip("/") + "/invite/" + users.new_invite(uid)


@app.post("/users/create")
def users_create(request: Request, username: str = Form(...), email: str = Form(""),
                 display_name: str = Form(""), is_admin: str = Form("")):
    admin(request)
    try:
        uid = users.create(username, email or None, display_name, is_admin=bool(is_admin))
    except users.UserError as e:
        return RedirectResponse("/users?" + urlencode({"err": str(e)}), status_code=303)
    return RedirectResponse("/users?" + urlencode({"msg": f"Added {username.strip().lower()}.",
                                                   "link": _invite_link(request, uid)}), status_code=303)


@app.post("/users/{uid}/update")
async def users_update(request: Request, uid: int):
    admin(request)
    form = await request.form()
    quota = str(form.get("quota_gb", "")).strip()
    try:
        users.update(uid, email=str(form.get("email", "")) or None,
                     display_name=str(form.get("display_name", "")).strip() or None,
                     is_admin=int("is_admin" in form), disabled=int("disabled" in form),
                     quota_gb=float(quota) if quota else None)
    except (users.UserError, ValueError) as e:
        return RedirectResponse("/users?" + urlencode({"err": str(e)}), status_code=303)
    return RedirectResponse("/users?msg=Saved", status_code=303)


@app.post("/users/{uid}/invite")
def users_invite(request: Request, uid: int):
    admin(request)
    u = users.get(uid)
    if not u:
        raise HTTPException(404)
    return RedirectResponse("/users?" + urlencode({"msg": f"New password link for {u['username']} "
                                                          f"(valid {users.INVITE_DAYS} days, replaces any older link).",
                                                   "link": _invite_link(request, uid)}), status_code=303)


@app.post("/users/{uid}/delete")
def users_delete(request: Request, uid: int, deregister: str = Form("")):
    a = admin(request)
    if uid == a["id"]:
        return RedirectResponse("/users?err=You+can%27t+delete+yourself", status_code=303)
    try:
        users.delete(uid, deregister=bool(deregister))
    except users.UserError as e:
        return RedirectResponse("/users?" + urlencode({"err": str(e)}), status_code=303)
    return RedirectResponse("/users?msg=Deleted", status_code=303)


# ================================================================ pages

@app.get("/")
def dashboard(request: Request):
    u = me(request)
    scope = None if u["is_admin"] else u["id"]
    return render(request, "dashboard.html", counts=jobs.counts(scope), workers=jobs.workers(),
                  encrypted=secretbox.enabled(),
                  accounts=audible_svc.accounts(u["id"]), kobo_accounts=kobo_svc.accounts(u["id"]),
                  remote_enabled=bool(CONFIG.worker_token),
                  n_downloads=len(_download_jobs(u["id"])))


@app.get("/library")
def library_page(request: Request, account: int | None = None, q: str = "", show: str = "all"):
    u = me(request)
    accs = audible_svc.accounts(u["id"])
    if not accs:
        return render(request, "library.html", accounts=[], items=[], account=None, q=q, show=show, active=set())
    acc = next((a for a in accs if a["id"] == account), accs[0])
    sql = "SELECT * FROM library WHERE account_id=?"
    params: list = [acc["id"]]
    if q:
        sql += " AND (title LIKE ? OR authors LIKE ? OR narrators LIKE ? OR series_title LIKE ? OR asin=?)"
        params += [f"%{q}%"] * 4 + [q]
    if show == "todo":
        sql += " AND backed_up_at IS NULL AND is_plus=0"
    elif show == "done":
        sql += " AND backed_up_at IS NOT NULL"
    elif show == "plus":
        sql += " AND is_plus=1"
    sql += " ORDER BY purchase_date DESC"
    items = []
    for r in db.q(sql, params):
        d = dict(r)
        d["authors"] = db.loads(d["authors"], [])
        d["narrators"] = db.loads(d["narrators"], [])
        d["children"] = db.loads(d["children"], [])
        d.pop("raw", None)
        items.append(d)
    active = {r["asin"] for r in db.q("SELECT asin FROM jobs WHERE kind='audible' AND account_id=? "
                                      "AND status IN ('queued','running')", (acc["id"],))}
    return render(request, "library.html", accounts=accs, account=acc, items=items, q=q, show=show,
                  active=active, default_dest=intake.resolve_dest(u))


@app.get("/kobo")
def kobo_page(request: Request, account: int | None = None, q: str = "", show: str = "all"):
    u = me(request)
    accs = kobo_svc.accounts(u["id"])
    if not accs:
        return render(request, "kobo.html", accounts=[], items=[], account=None, q=q, show=show, active=set())
    acc = next((a for a in accs if a["id"] == account), accs[0])
    sql = "SELECT * FROM kobo_library WHERE account_id=?"
    params: list = [acc["id"]]
    if q:
        sql += " AND (title LIKE ? OR authors LIKE ? OR series_title LIKE ? OR product_id=?)"
        params += [f"%{q}%"] * 3 + [q]
    if show == "todo":
        sql += " AND backed_up_at IS NULL AND is_audiobook=0 AND archived=0"
    elif show == "done":
        sql += " AND backed_up_at IS NOT NULL"
    elif show == "archived":
        sql += " AND archived=1"
    elif show == "audio":
        sql += " AND is_audiobook=1"
    sql += " ORDER BY date_added DESC, title"
    items = []
    for r in db.q(sql, params):
        d = dict(r)
        d["authors"] = db.loads(d["authors"], [])
        d.pop("raw", None)
        items.append(d)
    active = {r["asin"] for r in db.q("SELECT asin FROM jobs WHERE kind='kobo' AND account_id=? "
                                      "AND status IN ('queued','running')", (acc["id"],))}
    return render(request, "kobo.html", accounts=accs, account=acc, items=items, q=q, show=show,
                  active=active, default_dest=intake.resolve_dest(u))


@app.get("/upload")
def upload_page(request: Request):
    u = me(request)
    return render(request, "upload.html", accounts=audible_svc.accounts(u["id"]),
                  kobo_accounts=kobo_svc.accounts(u["id"]), key_files=keys.files(u["id"]), lists=keys.lists(u["id"]),
                  default_dest=intake.resolve_dest(u))


@app.get("/jobs")
def jobs_page(request: Request):
    return render(request, "jobs.html")


@app.get("/jobs/{job_id}")
def job_page(request: Request, job_id: int):
    job = _my_job(request, job_id)
    return render(request, "job.html", job=job, inputs=jobs.inputs(job_id), nav="jobs",
                  owner=users.get(job["user_id"]), dl_files=downloads.files(job),
                  expires=downloads.expires_at(job))


def _download_jobs(uid: int) -> list[dict]:
    out = []
    for j in jobs.listing(500, "done", uid):
        if j["dest"] != "download" or j["expired"]:
            continue
        j["files"] = downloads.files(j)
        if not j["files"]:
            continue
        j["total"] = sum(f["size"] for f in j["files"])
        j["expires"] = downloads.expires_at(j)
        out.append(j)
    return out


@app.get("/downloads")
def downloads_page(request: Request):
    u = me(request)
    q = downloads.quota_bytes(u)
    return render(request, "downloads.html", items=_download_jobs(u["id"]), usage=downloads.usage(u["id"]),
                  quota=q, days=settings.get("download_retention_days"))


@app.get("/downloads/{job_id}/file")
def download_file(request: Request, job_id: int, path: str):
    j = _my_job(request, job_id)
    if j["user_id"] != me(request)["id"]:
        raise HTTPException(404)
    p = downloads.resolve(j, path) if not j["expired"] else None
    if not p:
        raise HTTPException(404, "file not found (it may have expired)")
    downloads.mark_downloaded(job_id)
    return FileResponse(p, filename=p.name)


@app.get("/downloads/{job_id}/zip")
def download_zip(request: Request, job_id: int):
    j = _my_job(request, job_id)
    if j["user_id"] != me(request)["id"]:
        raise HTTPException(404)
    entries = [(downloads.resolve(j, f["rel"]), f["rel"]) for f in downloads.files(j)]
    entries = [(p, rel) for p, rel in entries if p]
    if not entries:
        raise HTTPException(404, "nothing to download (it may have expired)")
    downloads.mark_downloaded(job_id)
    name = naming.clean(j["title"] or f"job-{job_id}", 100) + ".zip"
    return StreamingResponse(downloads.stream_zip(entries), media_type="application/zip",
                             headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})


@app.post("/api/downloads/{job_id}/delete")
def download_delete(request: Request, job_id: int):
    j = _my_job(request, job_id)
    if j["user_id"] != me(request)["id"] or j["dest"] != "download":
        raise HTTPException(404)
    downloads.delete(j)
    return {"ok": True}


@app.get("/accounts")
def accounts_page(request: Request):
    accs = audible_svc.accounts(me(request)["id"])
    for a in accs:
        a["device_name"] = audible_svc.device_name(a["id"])
    return render(request, "accounts.html", accounts=accs, locales=audible_svc.LOCALES,
                  kobo_accounts=kobo_svc.accounts(me(request)["id"]), encrypted=secretbox.enabled())


@app.get("/keys")
def keys_page(request: Request, msg: str = "", err: str = ""):
    uid = me(request)["id"]
    return render(request, "keys.html", files=keys.files(uid), lists=keys.lists(uid), list_labels=keys.LIST_KEYS,
                  legacy_kobo=keys.legacy_kobo_db(uid), adept=adobe.info(uid), adept_key=adobe.KEY_NAME,
                  msg=msg, err=err, encrypted=secretbox.enabled())


@app.get("/settings")
def settings_page(request: Request, msg: str = ""):
    u = me(request)
    return render(request, "settings.html", s=settings.user_settings(u["id"]),
                  srv=settings.server_settings() if u["is_admin"] else {}, msg=msg,
                  remote_enabled=bool(CONFIG.worker_token))


@app.post("/settings")
async def settings_post(request: Request):
    u = me(request)
    form = await request.form()
    # two separate forms: my preferences, and (admins only) server settings
    if form.get("_server"):
        admin(request)
        defaults, uid = settings.SERVER_DEFAULTS, None
    else:
        defaults, uid = settings.USER_DEFAULTS, u["id"]
    for key, default in defaults.items():
        if key == "default_dest" and not u["is_admin"]:
            continue
        if isinstance(default, bool):
            settings.set(key, key in form, uid)
        elif key in form:
            settings.set(key, settings.coerce(key, form.get(key)), uid)
    return RedirectResponse("/settings?msg=Saved", status_code=303)


# ================================================================ keys (form posts)

@app.post("/keys/upload")
async def keys_upload(request: Request, kind: str = Form(...), name: str = Form(""), file: UploadFile = File(...)):
    uid = me(request)["id"]
    data = await file.read(64 << 20)
    label = name or Path(file.filename or "key").stem
    try:
        if kind == "kindle":
            keys.add_kindle_key(uid, label, data)
        elif kind == "adobe":
            keys.add_adobe_key(uid, label, data)
        else:
            raise ValueError("unknown key type")
    except ValueError as e:
        return RedirectResponse("/keys?" + urlencode({"err": str(e)}), status_code=303)
    return RedirectResponse("/keys?msg=Key saved", status_code=303)


@app.post("/keys/adobe-auth")
async def keys_adobe_auth(request: Request, email: str = Form(""), password: str = Form("")):
    uid = me(request)["id"]
    try:
        acc = await run_in_threadpool(adobe.create, uid, email, password)
    except adobe.AdobeError as e:
        return RedirectResponse("/keys?" + urlencode({"err": str(e)}), status_code=303)
    except Exception as e:  # noqa: BLE001 - show server problems instead of a 500
        log.exception("Adobe authorization failed for user %s", uid)
        return RedirectResponse("/keys?" + urlencode({"err": f"Adobe authorization failed: {e}"}), status_code=303)
    who = acc["username"] if acc["method"] != "anonymous" else "an anonymous ID"
    return RedirectResponse("/keys?" + urlencode({"msg": f"Adobe authorization created for {who}"}), status_code=303)


@app.post("/keys/adobe-auth/delete")
def keys_adobe_auth_delete(request: Request):
    adobe.delete(me(request)["id"])
    return RedirectResponse("/keys?msg=Adobe authorization removed", status_code=303)


@app.post("/keys/lists")
async def keys_lists(request: Request):
    uid = me(request)["id"]
    form = await request.form()
    keys.save_lists(uid, {k: str(form.get(k, "")).splitlines() for k in keys.LIST_KEYS})
    return RedirectResponse("/keys?msg=Saved", status_code=303)


@app.post("/keys/delete")
def keys_delete(request: Request, kind: str = Form(...), name: str = Form("")):
    keys.delete(me(request)["id"], kind, name)
    return RedirectResponse("/keys?msg=Deleted", status_code=303)


# ================================================================ UI JSON API

@app.get("/api/status")
def api_status(request: Request):
    u = me(request)
    scope = None if u["is_admin"] else u["id"]
    running = jobs.listing(50, "running", scope)
    return {"counts": jobs.counts(scope), "workers": jobs.workers() if u["is_admin"] else [],
            "running": [{k: j[k] for k in ("id", "title", "progress", "message", "worker", "owner")}
                        for j in running]}


@app.get("/api/jobs")
def api_jobs(request: Request, limit: int = 200):
    u = me(request)
    out = []
    for j in jobs.listing(limit, user_id=None if u["is_admin"] else u["id"]):
        row = {k: j[k] for k in ("id", "kind", "status", "title", "prefer", "worker", "attempts",
                                 "progress", "message", "created", "started", "finished", "dest", "owner")}
        row["mine"] = j["user_id"] == u["id"]
        row["outputs"] = (j["result"] or {}).get("outputs", []) if j["dest"] == "library" or row["mine"] else []
        row["expired"] = bool(j["expired"])
        out.append(row)
    return out


@app.get("/api/jobs/{job_id}/log")
def api_job_log(request: Request, job_id: int, after: int = 0):
    j = _my_job(request, job_id)
    return {"status": j["status"], "progress": j["progress"], "message": j["message"],
            "lines": jobs.logs(job_id, after)}


@app.post("/api/jobs/{job_id}/{action}")
async def api_job_action(job_id: int, action: str, request: Request):
    j = _my_job(request, job_id)
    if action == "cancel":
        jobs.cancel(job_id)
    elif action == "retry":
        u = users.get(j["user_id"])
        if j["dest"] == "download" and u:
            try:
                downloads.check_quota(u)
            except downloads.QuotaExceeded as e:
                raise HTTPException(409, str(e)) from e
        jobs.retry(job_id)
    elif action == "prefer":
        admin(request)
        jobs.set_prefer(job_id, (await request.json()).get("prefer", "any"))
    else:
        raise HTTPException(400)
    return {"ok": True}


@app.post("/api/jobs-clear")
def api_jobs_clear(request: Request):
    u = me(request)
    jobs.clear_finished(None if u["is_admin"] else u["id"])
    return {"ok": True}


_sync_lock = threading.Lock()


@app.post("/api/library/{account_id}/sync")
def api_sync(request: Request, account_id: int):
    _my_account(request, account_id)
    if not _sync_lock.acquire(blocking=False):
        raise HTTPException(409, "a sync is already running")
    try:
        res = audible_svc.sync_library(account_id)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"sync failed: {e}") from e
    finally:
        _sync_lock.release()
    return {"total": res["total"], "new": len(res["new"])}


@app.post("/api/library/{account_id}/queue")
async def api_queue(account_id: int, request: Request):
    u = me(request)
    _my_account(request, account_id)
    body = await request.json()
    asins = body.get("asins") or []
    if body.get("all_todo"):
        asins = intake.not_backed_up(account_id, include_plus=bool(body.get("include_plus")))
    reencode = body.get("reencode")
    try:
        return intake.queue_audible(u, account_id, asins, dest=body.get("dest"),
                                    reencode=None if reencode is None else bool(reencode),
                                    force=bool(body.get("force")))
    except downloads.QuotaExceeded as e:
        raise HTTPException(409, str(e)) from e


@app.post("/api/upload")
def api_upload(request: Request, files: list[UploadFile] = File(...), force: str = Form(""),
               reencode: str = Form("default"), account_id: str = Form(""), dest: str = Form("")):
    u = me(request)
    try:
        if intake.resolve_dest(u, dest or None) == "download":
            downloads.check_quota(u)
    except downloads.QuotaExceeded as e:
        raise HTTPException(409, str(e)) from e
    batch = intake.new_batch_dir()
    paths = []
    for f in files:
        paths.append(intake.save_stream(batch, f.filename or "upload", f.file))
    re_ = None if reencode == "default" else reencode == "yes"
    res = intake.queue_files(paths, user=u, dest=dest or None, force=force == "1", reencode=re_,
                             account_id=int(account_id) if account_id else None)
    if not res["created"]:
        for p in paths:
            p.unlink(missing_ok=True)
        try:
            batch.rmdir()
        except OSError:
            pass
    return res


@app.post("/api/accounts/login")
async def api_login_start(request: Request):
    u = me(request)
    body = await request.json()
    name = (body.get("name") or "").strip()
    locale = body.get("locale") or "us"
    if not name:
        raise HTTPException(400, "name required")
    if locale not in audible_svc.LOCALES:
        raise HTTPException(400, "unknown marketplace")
    s = audible_svc.start_login(u["id"], name, locale, bool(body.get("with_username")))
    return s.public()


@app.get("/api/accounts/login/{sid}")
def api_login_state(request: Request, sid: str):
    s = audible_svc.login_session(sid, me(request)["id"])
    if not s:
        raise HTTPException(404)
    return s.public()


@app.post("/api/accounts/login/{sid}")
async def api_login_submit(sid: str, request: Request):
    s = audible_svc.login_session(sid, me(request)["id"])
    if not s:
        raise HTTPException(404)
    try:
        s.submit((await request.json()).get("redirect_url", ""))
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    return s.public()


@app.post("/api/accounts/import")
async def api_account_import(request: Request, name: str = Form(...), password: str = Form(""),
                             file: UploadFile = File(...)):
    u = me(request)
    try:
        aid = audible_svc.import_auth_file(u["id"], name.strip(), await file.read(8 << 20), password or None)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"import failed: {e}") from e
    return {"account_id": aid}


@app.post("/api/accounts/{account_id}/delete")
async def api_account_delete(account_id: int, request: Request):
    _my_account(request, account_id)
    body = await request.json()
    audible_svc.remove_account(account_id, bool(body.get("deregister")))
    return {"ok": True}


# ---------------------------------------------------------------- Kobo

@app.post("/api/kobo/login")
async def api_kobo_login(request: Request):
    u = me(request)
    name = ((await request.json()).get("name") or "").strip()
    if not name:
        raise HTTPException(400, "name required")
    s = await run_in_threadpool(kobo_svc.start_login, u["id"], name)
    return s.public()


@app.get("/api/kobo/login/{sid}")
def api_kobo_login_state(request: Request, sid: str):
    s = kobo_svc.login_session(sid, me(request)["id"])
    if not s:
        raise HTTPException(404)
    return s.public()


@app.post("/api/kobo/login/{sid}/cancel")
def api_kobo_login_cancel(request: Request, sid: str):
    s = kobo_svc.login_session(sid, me(request)["id"])
    if not s:
        raise HTTPException(404)
    s.cancel()
    return {"ok": True}


@app.post("/api/kobo/{account_id}/delete")
def api_kobo_delete(request: Request, account_id: int):
    _my_kobo(request, account_id)
    kobo_svc.remove_account(account_id)
    return {"ok": True}


_kobo_sync_lock = threading.Lock()


@app.post("/api/kobo/{account_id}/sync")
def api_kobo_sync(request: Request, account_id: int):
    _my_kobo(request, account_id)
    if not _kobo_sync_lock.acquire(blocking=False):
        raise HTTPException(409, "a Kobo sync is already running")
    try:
        res = kobo_svc.sync_library(account_id)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"sync failed: {e}") from e
    finally:
        _kobo_sync_lock.release()
    return {"total": res["total"], "new": len(res["new"])}


@app.post("/api/kobo/{account_id}/queue")
async def api_kobo_queue(account_id: int, request: Request):
    u = me(request)
    _my_kobo(request, account_id)
    body = await request.json()
    ids = body.get("ids") or []
    if body.get("all_todo"):
        ids = kobo_svc.not_backed_up(account_id)
    try:
        return intake.queue_kobo(u, account_id, ids, dest=body.get("dest"), force=bool(body.get("force")))
    except downloads.QuotaExceeded as e:
        raise HTTPException(409, str(e)) from e


# ================================================================ worker API

def worker_auth(request: Request) -> str:
    if not CONFIG.worker_token:
        raise HTTPException(403, "remote workers are disabled (set BV_WORKER_TOKEN)")
    auth = request.headers.get("authorization", "")
    if not hmac.compare_digest(auth, f"Bearer {CONFIG.worker_token}"):
        raise HTTPException(401, "bad worker token")
    name = request.headers.get("x-worker", "remote")
    return naming.clean(name, 60)


def _owned(job_id: int, worker: str) -> dict:
    j = jobs.get(job_id)
    if not j or j["worker"] != worker:
        raise HTTPException(409, "job not owned by this worker")
    return j


@app.post("/api/worker/claim")
async def w_claim(request: Request, worker: str = Depends(worker_auth)):
    body = await request.json() if await request.body() else {}
    jobs.touch_worker(worker, "remote", info=body.get("info"))
    # claim builds the spec, which can call Audible or fulfill an .acsm: keep it off the event loop
    return {"claim": await run_in_threadpool(jobs.claim, worker, "remote")}


@app.post("/api/worker/jobs/{job_id}/heartbeat")
async def w_heartbeat(job_id: int, request: Request, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    body = await request.json()
    jobs.touch_worker(worker, "remote", current_job=job_id)
    return jobs.heartbeat(job_id, worker, body.get("progress"), body.get("message"))


@app.post("/api/worker/jobs/{job_id}/log")
async def w_log(job_id: int, request: Request, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    jobs.log_line(job_id, f"[{worker}] {(await request.json()).get('line', '')}")
    return {}


@app.post("/api/worker/jobs/{job_id}/complete")
async def w_complete(job_id: int, request: Request, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    result = await request.json()
    result["outputs"] = [naming.safe_rel(p) for p in result.get("outputs", [])]
    jobs.complete(job_id, result)
    return {}


@app.post("/api/worker/jobs/{job_id}/fail")
async def w_fail(job_id: int, request: Request, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    body = await request.json()
    jobs.fail(job_id, body.get("message", "failed"), bool(body.get("retry")))
    return {}


@app.get("/api/worker/jobs/{job_id}/inputs/{file_id}")
def w_input(job_id: int, file_id: int, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    f = db.q1("SELECT * FROM files WHERE id=? AND job_id=?", (file_id, job_id))
    if not f or not Path(f["path"]).exists():
        raise HTTPException(404)
    return FileResponse(f["path"], filename=f["name"])


@app.get("/api/worker/jobs/{job_id}/kobo-book")
def w_kobo_book(job_id: int, worker: str = Depends(worker_auth)):
    """The encrypted Kobo file, proxied so remote workers never hold Kobo tokens."""
    j = _owned(job_id, worker)
    p = j["payload"]
    if j["kind"] != "kobo" or j["status"] != "running" or not kobo_svc.owns(j["user_id"], p.get("account_id")):
        raise HTTPException(404)
    stream = kobo_svc.stream_book(p["account_id"], p["product_id"])
    try:
        first = next(stream)  # surface Kobo errors as an HTTP error, not a truncated body
    except StopIteration:
        first = b""
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"Kobo download failed: {e}") from e

    def body():
        yield first
        yield from stream
    return StreamingResponse(body(), media_type="application/octet-stream")


@app.put("/api/worker/output")
async def w_output(request: Request, path: str, job: int, worker: str = Depends(worker_auth)):
    j = _owned(job, worker)
    if j["status"] != "running":
        raise HTTPException(409, "job is not running")
    try:
        rel = naming.safe_rel(path)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    root = downloads.job_dir(j["user_id"], j["id"]) if j["dest"] == "download" else CONFIG.output_dir
    dest = root / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".partial")
    with open(tmp, "wb") as f:
        async for chunk in request.stream():
            f.write(chunk)
    os.replace(tmp, dest)
    return {"path": rel}
