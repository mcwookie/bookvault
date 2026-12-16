# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Background housekeeping: stale-job reaper, nightly Audible and Kobo sync, watch folder."""
from __future__ import annotations

import datetime as dt
import logging
import shutil
import threading
from pathlib import Path

from . import audible_svc, downloads, intake, jobs, kobo_svc, notify, settings, users
from .config import CONFIG

log = logging.getLogger(__name__)


def sync_account(account_id: int, user: dict) -> dict:
    """Sync one account; queue new purchases if its owner turned that on."""
    uid = user["id"]
    res = audible_svc.sync_library(account_id)
    queued = []
    if settings.get("nightly_auto_download", uid) and not res["first_sync"]:
        include_plus = not settings.get("skip_plus_catalog", uid)
        want = set(res["new"]) & set(intake.not_backed_up(account_id, include_plus))
        if want:
            try:
                queued = intake.queue_audible(user, account_id, sorted(want))["created"]
            except downloads.QuotaExceeded as e:
                log.info("auto-backup skipped for %s: %s", users.label(user), e)
    res["queued"] = queued
    return res


def sync_kobo_account(account_id: int, user: dict) -> dict:
    """Sync one Kobo account; queue new purchases if its owner turned that on."""
    res = kobo_svc.sync_library(account_id)
    queued = []
    if settings.get("nightly_auto_download", user["id"]) and not res["first_sync"]:
        want = set(res["new"]) & set(kobo_svc.not_backed_up(account_id))
        if want:
            try:
                queued = intake.queue_kobo(user, account_id, sorted(want))["created"]
            except downloads.QuotaExceeded as e:
                log.info("Kobo auto-backup skipped for %s: %s", users.label(user), e)
    res["queued"] = queued
    return res


def nightly_kobo() -> None:
    for acc in kobo_svc.accounts(None):
        user = users.get(acc["user_id"])
        if not user or user["disabled"]:
            continue
        mine = bool(user["is_admin"]) or bool(settings.get("notify_other_users"))
        who = acc["name"] if user["is_admin"] else f"{users.label(user)}/{acc['name']}"
        try:
            res = sync_kobo_account(acc["id"], user)
            log.info("nightly Kobo sync %s: %d items, %d new, %d queued", who, res["total"],
                     len(res["new"]), len(res["queued"]))
            if mine and res["new"] and not res["first_sync"]:
                notify.send(f"📚 Kobo sync ({who}): {len(res['new'])} new title(s)"
                            + (f", {len(res['queued'])} queued for backup" if res["queued"] else ""))
        except Exception as e:  # noqa: BLE001
            log.exception("nightly Kobo sync failed for %s", who)
            if mine:
                notify.send(f"⚠️ Kobo sync failed for {who}: {e}")


def nightly() -> None:
    try:
        nightly_kobo()
    except Exception:  # noqa: BLE001 - never block the Audible sync
        log.exception("nightly Kobo sync failed")
    for acc in audible_svc.accounts(None):
        user = users.get(acc["user_id"])
        if not user or user["disabled"]:
            continue
        mine = bool(user["is_admin"]) or bool(settings.get("notify_other_users"))
        who = acc["name"] if user["is_admin"] else f"{users.label(user)}/{acc['name']}"
        try:
            res = sync_account(acc["id"], user)
            log.info("nightly sync %s: %d items, %d new, %d queued", who, res["total"],
                     len(res["new"]), len(res["queued"]))
            if mine and res["new"] and not res["first_sync"]:
                notify.send(f"📚 Audible sync ({who}): {len(res['new'])} new title(s)"
                            + (f", {len(res['queued'])} queued for backup" if res["queued"] else ""))
        except Exception as e:  # noqa: BLE001
            log.exception("nightly sync failed for %s", who)
            if mine:
                notify.send(f"⚠️ Audible sync failed for {who}: {e}")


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
        admin = users.get(1) or {"id": 1, "is_admin": 1}
        res = intake.queue_files(moved, user=admin)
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
                if tick % 240 == 1:  # hourly
                    downloads.expire()
                if settings.get("watch_folder"):
                    scan_watch()
                if self._due():
                    threading.Thread(target=nightly, daemon=True, name="nightly-sync").start()
            except Exception:  # noqa: BLE001 - keep the scheduler alive
                log.exception("scheduler tick failed")

    def start(self) -> None:
        threading.Thread(target=self.run, daemon=True, name="scheduler").start()
