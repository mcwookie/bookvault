# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Finished books that are downloaded through the browser instead of being
written into the shared libraries.

Files live in /data/downloads/u<user>/j<job>/<rendered path>. They are deleted
`download_retention_days` after the job finishes, or when the user deletes them.
"""
from __future__ import annotations

import io
import logging
import os
import shutil
import zipfile
from pathlib import Path
from typing import Iterator

from . import db, settings
from .config import CONFIG

log = logging.getLogger(__name__)

GB = 1024 ** 3


class QuotaExceeded(Exception):
    pass


def job_dir(user_id: int, job_id: int) -> Path:
    return CONFIG.downloads_dir / f"u{int(user_id)}" / f"j{int(job_id)}"


def prefix(user_id: int, job_id: int) -> str:
    return f"u{int(user_id)}/j{int(job_id)}"


def _du(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def usage(user_id: int) -> int:
    return _du(CONFIG.downloads_dir / f"u{int(user_id)}")


def quota_bytes(user: dict) -> int | None:
    """None = unlimited. Admins are never limited."""
    if user.get("is_admin"):
        return None
    gb = user.get("quota_gb")
    if gb is None:
        gb = settings.get("user_quota_gb")
    return int(float(gb) * GB) if gb and float(gb) > 0 else None


def check_quota(user: dict) -> None:
    q = quota_bytes(user)
    if q is not None and usage(user["id"]) >= q:
        raise QuotaExceeded(f"Your download space is full ({q / GB:.0f} GB). Download and delete finished "
                            "books on the Downloads page first.")


def files(job: dict) -> list[dict]:
    """The job's downloadable files (those that still exist)."""
    if job.get("dest") != "download" or job.get("expired") or job.get("status") != "done":
        return []
    root = job_dir(job["user_id"], job["id"])
    out = []
    for rel in (job.get("result") or {}).get("outputs", []):
        p = root / rel
        if p.is_file():
            out.append({"rel": rel, "name": Path(rel).name, "size": p.stat().st_size})
    return out


def resolve(job: dict, rel: str) -> Path | None:
    """Absolute path of one of the job's outputs, refusing anything not listed."""
    if rel not in (job.get("result") or {}).get("outputs", []):
        return None
    root = job_dir(job["user_id"], job["id"]).resolve()
    p = (root / rel).resolve()
    if root not in p.parents or not p.is_file():
        return None
    return p


def expires_at(job: dict) -> float | None:
    if job.get("dest") != "download" or not job.get("finished"):
        return None
    return job["finished"] + int(settings.get("download_retention_days") or 14) * 86400


def mark_downloaded(job_id: int) -> None:
    db.ex("UPDATE jobs SET downloaded_at=COALESCE(downloaded_at, ?) WHERE id=?", (db.now(), job_id))


def delete(job: dict) -> None:
    """Delete a job's download files. If they were never downloaded, the book
    counts as not backed up again (so it shows up in 'not backed up')."""
    shutil.rmtree(job_dir(job["user_id"], job["id"]), ignore_errors=True)
    db.ex("UPDATE jobs SET expired=1 WHERE id=?", (job["id"],))
    if not job.get("downloaded_at"):
        db.ex("DELETE FROM backups WHERE job_id=?", (job["id"],))
        if job.get("account_id") and job.get("asin"):
            db.ex("UPDATE library SET backed_up_at=NULL, backup_path=NULL WHERE account_id=? AND asin=?",
                  (job["account_id"], job["asin"]))


def delete_user(user_id: int) -> None:
    shutil.rmtree(CONFIG.downloads_dir / f"u{int(user_id)}", ignore_errors=True)


def expire() -> int:
    """Delete downloads past the retention period. Called by the scheduler."""
    from . import jobs
    days = int(settings.get("download_retention_days") or 14)
    n = 0
    for r in db.q("SELECT id FROM jobs WHERE dest='download' AND expired=0 AND status IN ('done','failed','canceled') "
                  "AND finished<?", (db.now() - days * 86400,)):
        job = jobs.get(r["id"])
        if job:
            delete(job)
            n += 1
    if n:
        log.info("expired downloads for %d job(s)", n)
    return n


# ---------------------------------------------------------------- streaming zip

class _Sink(io.RawIOBase):
    """Write-only, non-seekable buffer: zipfile writes into it, we drain it."""

    def __init__(self):
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        self.buf += b
        return len(b)

    def drain(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


def stream_zip(entries: list[tuple[Path, str]]) -> Iterator[bytes]:
    """Zip (stored, no compression: audio and EPUBs are already compressed)
    written on the fly, so large audiobooks aren't copied first."""
    sink = _Sink()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        for path, arc in entries:
            zi = zipfile.ZipInfo.from_file(path, arc)
            zi.compress_type = zipfile.ZIP_STORED
            with open(path, "rb") as src, z.open(zi, "w", force_zip64=True) as dst:
                while chunk := src.read(1 << 20):
                    dst.write(chunk)
                    if len(sink.buf) >= 1 << 20:
                        yield sink.drain()
            yield sink.drain()
    yield sink.drain()
