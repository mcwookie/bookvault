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

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import __version__, audible_svc, db, intake, jobs, keys, naming, scheduler, settings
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

OPEN_PATHS = ("/login", "/static/", "/api/worker/", "/healthz")


@app.middleware("http")
async def require_login(request: Request, call_next):
    if CONFIG.ui_password and not request.url.path.startswith(OPEN_PATHS):
        if not request.session.get("auth"):
            if request.url.path.startswith("/api/"):
                return JSONResponse({"detail": "login required"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
    return await call_next(request)


# added after the auth middleware so it wraps it (session must be decoded first)
app.add_middleware(SessionMiddleware, secret_key=CONFIG.secret_key(), session_cookie="bookvault",
                   max_age=30 * 24 * 3600, same_site="lax", https_only=False)


def render(request: Request, name: str, **ctx):
    ctx.setdefault("nav", name.split(".")[0])
    ctx["password_enabled"] = bool(CONFIG.ui_password)
    ctx["version"] = __version__
    return templates.TemplateResponse(request, name, ctx)


# ================================================================ lifecycle

_started = False


def startup() -> None:
    global _started
    if _started:
        return
    _started = True
    db.conn()
    jobs.reset_local_running(f"builtin-{socket.gethostname()}")
    if CONFIG.local_worker:
        from .worker.runner import start_local
        start_local(CONFIG.local_concurrency)
    scheduler.Scheduler().start()
    log.info("BookVault %s started (local worker: %s, remote workers: %s)", __version__,
             CONFIG.local_worker, "enabled" if CONFIG.worker_token else "disabled")


@app.get("/healthz")
def healthz():
    db.q1("SELECT 1")
    return {"ok": True}


# ================================================================ login

@app.get("/login")
def login_page(request: Request):
    if not CONFIG.ui_password:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", error=None)


@app.post("/login")
def login_post(request: Request, password: str = Form(...)):
    if CONFIG.ui_password and hmac.compare_digest(password, CONFIG.ui_password):
        request.session["auth"] = True
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", error="Wrong password")


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ================================================================ pages

@app.get("/")
def dashboard(request: Request):
    return render(request, "dashboard.html", counts=jobs.counts(), workers=jobs.workers(),
                  accounts=audible_svc.accounts(), remote_enabled=bool(CONFIG.worker_token))


@app.get("/library")
def library_page(request: Request, account: int | None = None, q: str = "", show: str = "all"):
    accs = audible_svc.accounts()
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
    active = {r["asin"] for r in db.q("SELECT asin FROM jobs WHERE account_id=? AND status IN ('queued','running')",
                                      (acc["id"],))}
    return render(request, "library.html", accounts=accs, account=acc, items=items, q=q, show=show,
                  active=active)


@app.get("/upload")
def upload_page(request: Request):
    return render(request, "upload.html", accounts=audible_svc.accounts(),
                  has_kobo=bool(keys.kobo_db()), key_files=keys.files(), lists=keys.lists())


@app.get("/jobs")
def jobs_page(request: Request):
    return render(request, "jobs.html")


@app.get("/jobs/{job_id}")
def job_page(request: Request, job_id: int):
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(404)
    return render(request, "job.html", job=job, inputs=jobs.inputs(job_id), nav="jobs")


@app.get("/accounts")
def accounts_page(request: Request):
    return render(request, "accounts.html", accounts=audible_svc.accounts(), locales=audible_svc.LOCALES)


@app.get("/keys")
def keys_page(request: Request, msg: str = "", err: str = ""):
    return render(request, "keys.html", files=keys.files(), lists=keys.lists(), list_labels=keys.LIST_KEYS,
                  kobo=keys.kobo_db(), msg=msg, err=err)


@app.get("/settings")
def settings_page(request: Request, msg: str = ""):
    return render(request, "settings.html", s=settings.all_settings(), msg=msg,
                  remote_enabled=bool(CONFIG.worker_token))


@app.post("/settings")
async def settings_post(request: Request):
    form = await request.form()
    for key in settings.DEFAULTS:
        if isinstance(settings.DEFAULTS[key], bool):
            settings.set(key, key in form)
        elif key in form:
            settings.set(key, settings.coerce(key, form.get(key)))
    return RedirectResponse("/settings?msg=Saved", status_code=303)


# ================================================================ keys (form posts)

@app.post("/keys/upload")
async def keys_upload(kind: str = Form(...), name: str = Form(""), file: UploadFile = File(...)):
    data = await file.read()
    label = name or Path(file.filename or "key").stem
    try:
        if kind == "kindle":
            keys.add_kindle_key(label, data)
        elif kind == "adobe":
            keys.add_adobe_key(label, data)
        elif kind == "kobo":
            keys.set_kobo_db(data)
        else:
            raise ValueError("unknown key type")
    except ValueError as e:
        return RedirectResponse(f"/keys?err={e}", status_code=303)
    return RedirectResponse("/keys?msg=Key saved", status_code=303)


@app.post("/keys/lists")
async def keys_lists(request: Request):
    form = await request.form()
    keys.save_lists({k: str(form.get(k, "")).splitlines() for k in keys.LIST_KEYS})
    return RedirectResponse("/keys?msg=Saved", status_code=303)


@app.post("/keys/delete")
def keys_delete(kind: str = Form(...), name: str = Form("")):
    keys.delete(kind, name)
    return RedirectResponse("/keys?msg=Deleted", status_code=303)


# ================================================================ UI JSON API

@app.get("/api/status")
def api_status():
    running = [j for j in jobs.listing(50, "running")]
    return {"counts": jobs.counts(), "workers": jobs.workers(),
            "running": [{k: j[k] for k in ("id", "title", "progress", "message", "worker")} for j in running]}


@app.get("/api/jobs")
def api_jobs(limit: int = 200):
    out = []
    for j in jobs.listing(limit):
        out.append({k: j[k] for k in ("id", "kind", "status", "title", "prefer", "worker", "attempts",
                                      "progress", "message", "created", "started", "finished")}
                   | {"outputs": (j["result"] or {}).get("outputs", [])})
    return out


@app.get("/api/jobs/{job_id}/log")
def api_job_log(job_id: int, after: int = 0):
    j = jobs.get(job_id)
    if not j:
        raise HTTPException(404)
    return {"status": j["status"], "progress": j["progress"], "message": j["message"],
            "lines": jobs.logs(job_id, after)}


@app.post("/api/jobs/{job_id}/{action}")
async def api_job_action(job_id: int, action: str, request: Request):
    if action == "cancel":
        jobs.cancel(job_id)
    elif action == "retry":
        jobs.retry(job_id)
    elif action == "prefer":
        jobs.set_prefer(job_id, (await request.json()).get("prefer", "any"))
    else:
        raise HTTPException(400)
    return {"ok": True}


@app.post("/api/jobs-clear")
def api_jobs_clear():
    jobs.clear_finished()
    return {"ok": True}


_sync_lock = threading.Lock()


@app.post("/api/library/{account_id}/sync")
def api_sync(account_id: int):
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
    body = await request.json()
    asins = body.get("asins") or []
    if body.get("all_todo"):
        asins = intake.not_backed_up(account_id, include_plus=bool(body.get("include_plus")))
    reencode = body.get("reencode")
    return intake.queue_audible(account_id, asins, reencode=None if reencode is None else bool(reencode),
                                force=bool(body.get("force")))


@app.post("/api/upload")
def api_upload(files: list[UploadFile] = File(...), force: str = Form(""),
                     reencode: str = Form("default"), account_id: str = Form("")):
    batch = intake.new_batch_dir()
    paths = []
    for f in files:
        paths.append(intake.save_stream(batch, f.filename or "upload", f.file))
    re_ = None if reencode == "default" else reencode == "yes"
    res = intake.queue_files(paths, force=force == "1", reencode=re_,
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
    body = await request.json()
    name = (body.get("name") or "").strip()
    locale = body.get("locale") or "us"
    if not name:
        raise HTTPException(400, "name required")
    if locale not in audible_svc.LOCALES:
        raise HTTPException(400, "unknown marketplace")
    s = audible_svc.start_login(name, locale, bool(body.get("with_username")))
    return s.public()


@app.get("/api/accounts/login/{sid}")
def api_login_state(sid: str):
    s = audible_svc.login_session(sid)
    if not s:
        raise HTTPException(404)
    return s.public()


@app.post("/api/accounts/login/{sid}")
async def api_login_submit(sid: str, request: Request):
    s = audible_svc.login_session(sid)
    if not s:
        raise HTTPException(404)
    try:
        s.submit((await request.json()).get("redirect_url", ""))
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    return s.public()


@app.post("/api/accounts/import")
async def api_account_import(name: str = Form(...), password: str = Form(""), file: UploadFile = File(...)):
    try:
        aid = audible_svc.import_auth_file(name.strip(), await file.read(), password or None)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"import failed: {e}") from e
    return {"account_id": aid}


@app.post("/api/accounts/{account_id}/delete")
async def api_account_delete(account_id: int, request: Request):
    body = await request.json()
    audible_svc.remove_account(account_id, bool(body.get("deregister")))
    return {"ok": True}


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
    return {"claim": jobs.claim(worker, "remote")}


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


@app.get("/api/worker/jobs/{job_id}/kobo-db")
def w_kobo_db(job_id: int, worker: str = Depends(worker_auth)):
    _owned(job_id, worker)
    p = keys.kobo_db()
    if not p:
        raise HTTPException(404)
    return FileResponse(p)


@app.put("/api/worker/output")
async def w_output(request: Request, path: str, worker: str = Depends(worker_auth)):
    if not db.q1("SELECT 1 FROM jobs WHERE worker=? AND status='running'", (worker,)):
        raise HTTPException(409, "no running job for this worker")
    try:
        rel = naming.safe_rel(path)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    dest = CONFIG.output_dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".partial")
    with open(tmp, "wb") as f:
        async for chunk in request.stream():
            f.write(chunk)
    os.replace(tmp, dest)
    return {"path": rel}
