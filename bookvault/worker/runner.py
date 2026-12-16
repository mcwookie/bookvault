# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Worker loop. Same code runs as the server's built-in worker (LocalSource)
and as a remote worker on another machine (HttpSource)."""
from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

import httpx

log = logging.getLogger(__name__)

HEARTBEAT_EVERY = 5.0


class Canceled(Exception):
    pass


class Retryable(Exception):
    """Transient failure (network etc.); job goes back in the queue."""


# ---------------------------------------------------------------- sources

class LocalSource:
    kind = "local"

    def __init__(self, name: str):
        self.name = name
        from ..config import CONFIG
        self.output_root = CONFIG.output_dir
        self.downloads_root = CONFIG.downloads_dir
        self.work_root = CONFIG.work_dir

    def claim(self):
        from .. import jobs
        return jobs.claim(self.name, "local")

    def idle(self):
        from .. import jobs
        jobs.touch_worker(self.name, "local", info=_info())

    def heartbeat(self, job_id, progress, message):
        from .. import jobs
        jobs.touch_worker(self.name, "local", current_job=job_id)
        return jobs.heartbeat(job_id, self.name, progress, message)

    def log(self, job_id, line):
        from .. import jobs
        jobs.log_line(job_id, line)

    def complete(self, job_id, result):
        from .. import jobs
        jobs.complete(job_id, result)

    def fail(self, job_id, message, retry):
        from .. import jobs
        jobs.fail(job_id, message, retry)

    def fetch(self, entry: dict, dest_dir: Path) -> Path:
        return Path(entry["path"])

    def fetch_url(self, rel_url: str, local_path: str | None, dest: Path) -> Path:
        if local_path:
            return Path(local_path)
        m = re.fullmatch(r"/api/worker/jobs/(\d+)/kobo-book", rel_url)
        if m:  # the server holds the Kobo tokens: fetch the book directly
            from .. import jobs, kobo_svc
            p = jobs.get(int(m.group(1)))["payload"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            with open(dest, "wb") as f:
                for chunk in kobo_svc.stream_book(p["account_id"], p["product_id"]):
                    f.write(chunk)
        return dest

    def put_output(self, rel: str, src: Path, job_id: int, download: str | None = None) -> str:
        dest = (self.downloads_root / download / rel) if download else (self.output_root / rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".partial")
        shutil.copyfile(src, tmp)
        os.replace(tmp, dest)
        return rel


class HttpSource:
    kind = "remote"

    def __init__(self, server: str, token: str, name: str, output_dir: str | None, work_dir: str | None):
        self.server = server.rstrip("/")
        self.name = name
        self.http = httpx.Client(base_url=self.server, timeout=httpx.Timeout(60, read=600),
                                 headers={"Authorization": f"Bearer {token}", "X-Worker": name})
        self.output_root = Path(output_dir) if output_dir else None
        self.work_root = Path(work_dir or tempfile.gettempdir())

    def _post(self, path, **kw):
        r = self.http.post(path, **kw)
        r.raise_for_status()
        return r.json() if r.content else {}

    def claim(self):
        return self._post("/api/worker/claim", json={"info": _info()}).get("claim")

    def idle(self):
        pass  # claim() already registers presence

    def heartbeat(self, job_id, progress, message):
        return self._post(f"/api/worker/jobs/{job_id}/heartbeat",
                          json={"progress": progress, "message": message})

    def log(self, job_id, line):
        try:
            self._post(f"/api/worker/jobs/{job_id}/log", json={"line": line})
        except httpx.HTTPError:
            pass

    def complete(self, job_id, result):
        self._post(f"/api/worker/jobs/{job_id}/complete", json=result)

    def fail(self, job_id, message, retry):
        self._post(f"/api/worker/jobs/{job_id}/fail", json={"message": message, "retry": retry})

    def _download(self, url: str, dest: Path) -> Path:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self.http.stream("GET", url) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
        return dest

    def fetch(self, entry: dict, dest_dir: Path) -> Path:
        return self._download(entry["url"], dest_dir / Path(entry["name"]).name)

    def fetch_url(self, rel_url: str, local_path: str | None, dest: Path) -> Path:
        return self._download(rel_url, dest)

    def put_output(self, rel: str, src: Path, job_id: int, download: str | None = None) -> str:
        # direct write only into the shared library; downloads always go to the server
        if self.output_root and not download:
            dest = self.output_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(dest.name + ".partial")
            shutil.copyfile(src, tmp)
            os.replace(tmp, dest)
            return rel
        with open(src, "rb") as f:
            r = self.http.put("/api/worker/output", params={"path": rel, "job": job_id}, content=f,
                              timeout=httpx.Timeout(60, write=3600))
        r.raise_for_status()
        return rel


def _info() -> dict:
    return {"host": socket.gethostname(), "cpus": os.cpu_count(), "platform": platform.platform()}


# ---------------------------------------------------------------- job context

class Ctx:
    def __init__(self, source, job: dict, workdir: Path, download: str | None = None):
        self.source = source
        self.job = job
        self.download = download  # "u<user>/j<job>" when the result is a download
        self.workdir = workdir
        self._last_beat = 0.0
        self._progress = 0.0
        self._message = ""
        self.outputs: list[str] = []
        self.procs: list = []

    def log(self, line: str) -> None:
        log.info("[job %s] %s", self.job["id"], line)
        self.source.log(self.job["id"], line)

    def progress(self, frac: float | None = None, message: str | None = None, force: bool = False) -> None:
        if frac is not None:
            self._progress = max(0.0, min(1.0, frac))
        if message is not None:
            self._message = message
        if force or time.monotonic() - self._last_beat >= HEARTBEAT_EVERY:
            self._last_beat = time.monotonic()
            try:
                r = self.source.heartbeat(self.job["id"], round(self._progress, 4), self._message)
            except httpx.HTTPError as e:
                log.warning("heartbeat failed: %s", e)
                return
            if r.get("cancel"):
                for p in self.procs:
                    try:
                        p.kill()
                    except OSError:
                        pass
                raise Canceled()

    def input(self, entry: dict) -> Path:
        return self.source.fetch(entry, self.workdir / "in")

    def output(self, rel: str, src: Path) -> str:
        self.progress(message=f"saving {Path(rel).name}", force=True)
        self.source.put_output(rel, src, self.job["id"], self.download)
        self.outputs.append(rel)
        return rel


# ---------------------------------------------------------------- loop

def _handler(kind: str) -> Callable:
    if kind == "audio":
        from . import audio
        return audio.run
    if kind == "ebook":
        from . import ebook
        return ebook.run
    if kind == "kobo":
        from . import ebook
        return ebook.run_kobo
    raise ValueError(f"unknown spec kind {kind}")


def process(source, claim: dict) -> None:
    job, spec = claim["job"], claim["spec"]
    source.work_root.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix=f"job{job['id']}-", dir=source.work_root))
    ctx = Ctx(source, job, workdir, spec.get("download"))
    try:
        ctx.progress(0, "starting", force=True)
        result = _handler(spec["kind"])(spec, ctx)
        result.setdefault("outputs", ctx.outputs)
        source.complete(job["id"], result)
    except Canceled:
        source.fail(job["id"], "canceled", False)
    except Retryable as e:
        ctx.log(f"transient error: {e}")
        source.fail(job["id"], str(e), True)
    except httpx.HTTPError as e:
        ctx.log(f"network error: {e}")
        source.fail(job["id"], f"network error: {e}", True)
    except Exception as e:  # noqa: BLE001 - report everything to the job
        log.exception("job %s failed", job["id"])
        try:
            source.fail(job["id"], str(e) or e.__class__.__name__, False)
        except Exception:  # noqa: BLE001
            log.exception("could not report failure")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def loop(source, stop: threading.Event, poll: float = 3.0) -> None:
    source.work_root.mkdir(parents=True, exist_ok=True)
    while not stop.is_set():
        try:
            claim = source.claim()
        except Exception as e:  # noqa: BLE001 - server may be restarting
            log.warning("claim failed: %s", e)
            stop.wait(15)
            continue
        if not claim:
            try:
                source.idle()
            except Exception:  # noqa: BLE001
                pass
            stop.wait(poll)
            continue
        process(source, claim)


def start_local(n: int) -> threading.Event:
    stop = threading.Event()
    for i in range(n):
        src = LocalSource(f"builtin-{socket.gethostname()}-{i}")
        threading.Thread(target=loop, args=(src, stop), daemon=True, name=f"local-worker-{i}").start()
    return stop


def main_remote() -> None:
    server = os.environ.get("BV_SERVER")
    token = os.environ.get("BV_WORKER_TOKEN")
    if not server or not token:
        raise SystemExit("BV_SERVER and BV_WORKER_TOKEN are required for worker mode")
    name = os.environ.get("BV_WORKER_NAME") or f"remote-{socket.gethostname()}"
    n = max(1, int(os.environ.get("BV_CONCURRENCY", "2")))
    out = os.environ.get("BV_WORKER_OUTPUT_DIR") or None
    work = os.environ.get("BV_WORK_DIR", "/work")
    stop = threading.Event()
    threads = []
    for i in range(n):
        src = HttpSource(server, token, name if n == 1 else f"{name}-{i}", out, work)
        t = threading.Thread(target=loop, args=(src, stop), daemon=True)
        t.start()
        threads.append(t)
    log.info("remote worker %s: %d slot(s) -> %s (output: %s)", name, n, server, out or "upload")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop.set()
