# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Job queue shared by the built-in worker and remote workers.

Workers *pull* jobs. A job's `prefer` field decides who may take it:
  any    - first worker to ask gets it
  local  - only the built-in worker
  remote - remote workers; the built-in worker takes it as a fallback when no
           remote worker is online, or after the job has waited
           `remote_grace_seconds`.
The executable spec (download URLs, keys) is built at claim time so URLs and
licences are fresh.
"""
from __future__ import annotations

import logging

from . import db, settings

log = logging.getLogger(__name__)

REMOTE_ONLINE_SECONDS = 90
STALE_SECONDS = 300
MAX_ATTEMPTS = 3
ACTIVE = ("queued", "running")


DESTS = ("library", "download")


def create(kind: str, payload: dict, *, user_id: int, dest: str = "library", title: str = "",
           account_id: int | None = None, asin: str | None = None, prefer: str = "any") -> int:
    if dest not in DESTS:
        raise ValueError(f"bad destination {dest!r}")
    return db.ex(
        "INSERT INTO jobs(kind, user_id, dest, title, account_id, asin, prefer, payload, created) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (kind, user_id, dest, title, account_id, asin, prefer, db.dumps(payload), db.now()))


def get(job_id: int) -> dict | None:
    r = db.q1("SELECT * FROM jobs WHERE id=?", (job_id,))
    return _row(r) if r else None


def _row(r) -> dict:
    d = dict(r)
    d["payload"] = db.loads(d["payload"], {})
    d["result"] = db.loads(d["result"], None)
    return d


def listing(limit: int = 200, status: str | None = None, user_id: int | None = None) -> list[dict]:
    """Jobs, newest first (running and queued on top). user_id=None means everyone's."""
    where, params = [], []
    if status:
        where.append("j.status=?")
        params.append(status)
    if user_id is not None:
        where.append("j.user_id=?")
        params.append(user_id)
    sql = ("SELECT j.*, COALESCE(u.display_name, u.username) owner FROM jobs j LEFT JOIN users u ON u.id=j.user_id"
           + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY CASE j.status WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END, j.id DESC LIMIT ?")
    return [_row(r) for r in db.q(sql, (*params, limit))]


def active_for_asin(account_id: int, asin: str, kind: str = "audible") -> bool:
    """A queued/running job for this library item (asin = Kobo product id for kind 'kobo')."""
    return db.q1("SELECT 1 FROM jobs WHERE kind=? AND account_id=? AND asin=? AND status IN ('queued','running')",
                 (kind, account_id, asin)) is not None


def set_payload(job_id: int, payload: dict) -> None:
    db.ex("UPDATE jobs SET payload=? WHERE id=?", (db.dumps(payload), job_id))


def log_line(job_id: int, line: str) -> None:
    db.ex("INSERT INTO job_log(job_id, ts, line) VALUES(?,?,?)", (job_id, db.now(), line[:4000]))


def logs(job_id: int, after: int = 0) -> list[dict]:
    return [dict(r) for r in db.q("SELECT id, ts, line FROM job_log WHERE job_id=? AND id>? ORDER BY id",
                                  (job_id, after))]


def inputs(job_id: int) -> list[dict]:
    return [dict(r) for r in db.q("SELECT * FROM files WHERE job_id=? ORDER BY id", (job_id,))]


# ---------------------------------------------------------------- workers

def touch_worker(name: str, kind: str, info: dict | None = None, current_job: int | None = None) -> None:
    db.ex("INSERT INTO workers(name, kind, last_seen, current_job, info) VALUES(?,?,?,?,?) "
          "ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, last_seen=excluded.last_seen, "
          "current_job=excluded.current_job, info=COALESCE(excluded.info, workers.info)",
          (name, kind, db.now(), current_job, db.dumps(info) if info else None))


def workers() -> list[dict]:
    out = []
    for r in db.q("SELECT * FROM workers ORDER BY kind, name"):
        d = dict(r)
        d["info"] = db.loads(d["info"], {})
        d["online"] = db.now() - d["last_seen"] < REMOTE_ONLINE_SECONDS
        out.append(d)
    return out


def remote_online() -> bool:
    return db.q1("SELECT 1 FROM workers WHERE kind='remote' AND last_seen>?",
                 (db.now() - REMOTE_ONLINE_SECONDS,)) is not None


# ---------------------------------------------------------------- claim / lifecycle

def _eligible(job, worker_kind: str, remote_up: bool, grace: int) -> bool:
    prefer = job["prefer"]
    if worker_kind == "remote":
        return prefer != "local"
    # built-in worker
    if prefer != "remote":
        return True
    return (not remote_up) or (db.now() - job["created"] > grace)


def claim(worker: str, worker_kind: str) -> dict | None:
    """Atomically take the next eligible job and build its spec."""
    remote_up = remote_online()
    grace = int(settings.get("remote_grace_seconds") or 30)
    job = None
    with db.tx() as c:
        rows = c.execute("SELECT * FROM jobs WHERE status='queued' AND cancel=0 ORDER BY id LIMIT 100").fetchall()
        for r in rows:
            if _eligible(r, worker_kind, remote_up, grace):
                c.execute("UPDATE jobs SET status='running', worker=?, attempts=attempts+1, started=?, "
                          "heartbeat=?, progress=0, message='starting' WHERE id=?",
                          (worker, db.now(), db.now(), r["id"]))
                job = _row(c.execute("SELECT * FROM jobs WHERE id=?", (r["id"],)).fetchone())
                break
    touch_worker(worker, worker_kind, current_job=job["id"] if job else None)
    if not job:
        return None
    log_line(job["id"], f"claimed by {worker} ({worker_kind}), attempt {job['attempts']}")
    from . import specs  # late import: specs pulls in audible
    try:
        spec = specs.build(job)
    except Exception as e:  # noqa: BLE001 - surface any prep failure on the job
        log.exception("spec build failed for job %s", job["id"])
        fail(job["id"], f"preparation failed: {e}", retry=False)
        return None
    return {"job": {k: job[k] for k in ("id", "kind", "title", "asin", "attempts")}, "spec": spec}


def heartbeat(job_id: int, worker: str, progress: float | None = None,
              message: str | None = None) -> dict:
    db.ex("UPDATE jobs SET heartbeat=?, progress=COALESCE(?, progress), message=COALESCE(?, message) "
          "WHERE id=? AND status='running'", (db.now(), progress, message, job_id))
    r = db.q1("SELECT cancel, status FROM jobs WHERE id=?", (job_id,))
    return {"cancel": bool(r and (r["cancel"] or r["status"] != "running"))}


def complete(job_id: int, result: dict) -> None:
    job = get(job_id)
    if not job or job["status"] != "running":
        return
    db.ex("UPDATE jobs SET status='done', progress=1, message='done', finished=?, result=? WHERE id=?",
          (db.now(), db.dumps(result), job_id))
    outputs = result.get("outputs", [])
    key = result.get("backup_key") or job.get("asin") or str(job_id)
    title = result.get("title") or job["title"]
    db.ex("INSERT INTO backups(user_id, dest, kind, key, title, outputs, job_id, created) VALUES(?,?,?,?,?,?,?,?)",
          (job["user_id"], job["dest"], result.get("backup_kind", job["kind"]), key, title,
           db.dumps(outputs), job_id, db.now()))
    for sha in result.get("input_sha256", []):
        db.ex("INSERT INTO backups(user_id, dest, kind, key, title, outputs, job_id, created) "
              "VALUES(?,?,'sha256',?,?,?,?,?)", (job["user_id"], job["dest"], sha, title, db.dumps(outputs),
                                                  job_id, db.now()))
    if job["kind"] == "audible" and job["account_id"]:
        db.ex("UPDATE library SET backed_up_at=?, backup_path=? WHERE account_id=? AND asin=?",
              (db.now(), outputs[0] if outputs else None, job["account_id"], job["asin"]))
    elif job["kind"] == "kobo" and job["account_id"]:
        db.ex("UPDATE kobo_library SET backed_up_at=?, backup_path=? WHERE account_id=? AND product_id=?",
              (db.now(), outputs[0] if outputs else None, job["account_id"], job["asin"]))
    if result.get("title") and result["title"] != job["title"]:
        db.ex("UPDATE jobs SET title=? WHERE id=?", (result["title"], job_id))
    log_line(job_id, "completed: " + ", ".join(outputs))
    from . import notify
    notify.job_finished(job_id, True)


def fail(job_id: int, message: str, retry: bool = False) -> None:
    job = get(job_id)
    if not job:
        return
    log_line(job_id, f"failed: {message}")
    if retry and job["attempts"] < MAX_ATTEMPTS and not job["cancel"]:
        db.ex("UPDATE jobs SET status='queued', worker=NULL, message=? WHERE id=?",
              (f"retrying after: {message}", job_id))
        return
    status = "canceled" if job["cancel"] else "failed"
    db.ex("UPDATE jobs SET status=?, message=?, finished=? WHERE id=?",
          (status, message[:1000], db.now(), job_id))
    if status == "failed":
        from . import notify
        notify.job_finished(job_id, False)


def cancel(job_id: int) -> None:
    db.ex("UPDATE jobs SET cancel=1 WHERE id=?", (job_id,))
    db.ex("UPDATE jobs SET status='canceled', finished=?, message='canceled' WHERE id=? AND status='queued'",
          (db.now(), job_id))


def retry(job_id: int) -> None:
    db.ex("UPDATE jobs SET status='queued', cancel=0, attempts=0, worker=NULL, progress=0, "
          "message='requeued', finished=NULL, expired=0, downloaded_at=NULL WHERE id=? AND status IN ('failed','canceled','done')",
          (job_id,))


def set_prefer(job_id: int, prefer: str) -> None:
    if prefer in ("any", "local", "remote"):
        db.ex("UPDATE jobs SET prefer=? WHERE id=? AND status='queued'", (prefer, job_id))


def clear_finished(user_id: int | None = None, include_downloads: bool = False) -> None:
    """Remove done/canceled jobs, their logs, and their uploaded input files.

    Jobs whose downloads are still waiting are kept (they are the Downloads
    page) unless include_downloads, which deletes those files too.
    """
    from pathlib import Path
    from . import downloads
    from .config import CONFIG
    sql = "SELECT * FROM jobs WHERE status IN ('done','canceled')"
    params: tuple = ()
    if user_id is not None:
        sql += " AND user_id=?"
        params = (user_id,)
    ids = []
    for r in db.q(sql, params):
        if r["dest"] == "download" and not r["expired"]:
            if not include_downloads:
                continue
            downloads.delete(_row(r))
        ids.append(r["id"])
    for i in ids:
        for f in db.q("SELECT path FROM files WHERE job_id=?", (i,)):
            p = Path(f["path"])
            if CONFIG.uploads_dir in p.parents:
                p.unlink(missing_ok=True)
                try:
                    p.parent.rmdir()
                except OSError:
                    pass
        db.ex("DELETE FROM files WHERE job_id=?", (i,))
        db.ex("DELETE FROM job_log WHERE job_id=?", (i,))
        db.ex("DELETE FROM jobs WHERE id=?", (i,))


def requeue_stale() -> int:
    """Jobs whose worker stopped heart-beating (desktop slept, container restarted)."""
    n = 0
    for r in db.q("SELECT id FROM jobs WHERE status='running' AND heartbeat<?",
                  (db.now() - STALE_SECONDS,)):
        fail(r["id"], "worker stopped responding", retry=True)
        n += 1
    return n


def reset_local_running(worker_prefix: str) -> None:
    """On server start, jobs owned by the previous built-in worker are orphaned."""
    for r in db.q("SELECT id FROM jobs WHERE status='running' AND worker LIKE ?", (worker_prefix + "%",)):
        fail(r["id"], "server restarted during job", retry=True)


def counts(user_id: int | None = None) -> dict[str, int]:
    if user_id is None:
        rows = db.q("SELECT status, COUNT(*) n FROM jobs GROUP BY status")
    else:
        rows = db.q("SELECT status, COUNT(*) n FROM jobs WHERE user_id=? GROUP BY status", (user_id,))
    return {r["status"]: r["n"] for r in rows}


def route_for(kind: str, reencode: bool = False) -> str:
    if kind == "ebook":
        return settings.get("route_ebook") or "local"
    return settings.get("route_audio_reencode" if reencode else "route_audio_copy") or "any"
