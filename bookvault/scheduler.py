# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Background housekeeping: stale-job reaper, nightly Audible sync, watch folder."""
from __future__ import annotations

import datetime as dt
import logging
import shutil
import threading
from pathlib import Path

from . import audible_svc, intake, jobs, notify, settings
from .config import CONFIG

log = logging.getLogger(__name__)


def sync_account(account_id: int, auto_queue: bool) -> dict:
    res = audible_svc.sync_library(account_id)
    queued = []
    if auto_queue and not res["first_sync"]:
        include_plus = not settings.get("skip_plus_catalog")
        want = set(res["new"]) & set(intake.not_backed_up(account_id, include_plus))
        if want:
            queued = intake.queue_audible(account_id, sorted(want))["created"]
    res["queued"] = queued
    return res


def nightly() -> None:
    for acc in audible_svc.accounts():
        try:
            res = sync_account(acc["id"], bool(settings.get("nightly_auto_download")))
            log.info("nightly sync %s: %d items, %d new, %d queued", acc["name"], res["total"],
                     len(res["new"]), len(res["queued"]))
            if res["new"] and not res["first_sync"]:
                notify.send(f"📚 Audible sync ({acc['name']}): {len(res['new'])} new title(s)"
                            + (f", {len(res['queued'])} queued for backup" if res["queued"] else ""))
        except Exception as e:  # noqa: BLE001
            log.exception("nightly sync failed for %s", acc["name"])
            notify.send(f"⚠️ Audible sync failed for {acc['name']}: {e}")


_watch_sizes: dict[Path, int] = {}


def scan_watch() -> None:
    """Pick up files dropped in the watch folder once their size is stable."""
    root = CONFIG.watch_dir
    if not root.exists():
        return
    stable: list[Path] = []
    current = {}
    for p in root.rglob("*"):
        if not p.is_file() or p.name.startswith(".") or p.suffix in (".partial", ".part", ".crdownload"):
            continue
        size = p.stat().st_size
        current[p] = size
        if _watch_sizes.get(p) == size:
            stable.append(p)
    _watch_sizes.clear()
    _watch_sizes.update(current)
    if not stable:
        return
    # don't split a book: only take a folder once every file in it is stable
    by_dir: dict[Path, list[Path]] = {}
    for p in stable:
        by_dir.setdefault(p.parent, []).append(p)
    for d, files in by_dir.items():
        if any(q.parent == d and q not in stable for q in current):
            continue
        batch = intake.new_batch_dir()
        moved = []
        for p in files:
            dest = batch / p.name
            shutil.move(str(p), dest)
            _watch_sizes.pop(p, None)
            moved.append(dest)
        res = intake.queue_files(moved)
        log.info("watch folder: %d job(s) from %s; skipped %s; ignored %s",
                 len(res["created"]), d, res["skipped"], res["ignored"])
        if d != root:
            try:
                d.rmdir()
            except OSError:
                pass


class Scheduler:
    def __init__(self):
        self.stop = threading.Event()
        self._last_nightly: dt.date | None = None

    def _due(self) -> bool:
        if not settings.get("nightly_sync"):
            return False
        try:
            hh, mm = (int(x) for x in str(settings.get("nightly_sync_time") or "03:00").split(":"))
        except ValueError:
            hh, mm = 3, 0
        now = dt.datetime.now()
        if now.hour * 60 + now.minute < hh * 60 + mm or self._last_nightly == now.date():
            return False
        if self._last_nightly is None:
            # first check after start: only run if we're within an hour of the slot
            if now.hour * 60 + now.minute > hh * 60 + mm + 60:
                self._last_nightly = now.date()
                return False
        self._last_nightly = now.date()
        return True

    def run(self) -> None:
        tick = 0
        while not self.stop.wait(15):
            tick += 1
            try:
                if tick % 4 == 0:
                    jobs.requeue_stale()
                if settings.get("watch_folder"):
                    scan_watch()
                if self._due():
                    threading.Thread(target=nightly, daemon=True, name="nightly-sync").start()
            except Exception:  # noqa: BLE001 - keep the scheduler alive
                log.exception("scheduler tick failed")

    def start(self) -> None:
        threading.Thread(target=self.run, daemon=True, name="scheduler").start()
