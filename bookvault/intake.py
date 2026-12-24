# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Turn library selections and uploaded files into jobs."""
from __future__ import annotations

import hashlib
import secrets
import shutil
from pathlib import Path
from typing import BinaryIO

from . import audible_svc, db, downloads, jobs, kobo_svc, settings
from .config import CONFIG

AUDIO_EXT = (".aax", ".aaxc")
AUDIO_SIDE = (".voucher",)
EBOOK_EXT = (".azw", ".azw3", ".azw4", ".azw8", ".kfx", ".kfx-zip", ".mobi", ".prc", ".tpz", ".azw1",
             ".epub", ".kepub", ".pdf", ".acsm", ".zip")
LCP_MESSAGE = ("Readium LCP DRM (.lcpl, e.g. from ebooks.com) is not supported: no open-source tool "
               "can remove it. Read it in Thorium Reader, or ask the store for a DRM-free copy.")


def new_batch_dir() -> Path:
    d = CONFIG.uploads_dir / secrets.token_hex(6)
    d.mkdir(parents=True)
    return d


def save_stream(batch: Path, name: str, stream: BinaryIO) -> Path:
    dest = batch / Path(name).name
    with open(dest, "wb") as f:
        shutil.copyfileobj(stream, f, 1 << 20)
    return dest


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def attach_one(job_id: int, p: Path) -> int:
    return db.ex("INSERT INTO files(job_id, name, path, size, sha256, created) VALUES(?,?,?,?,?,?)",
                 (job_id, p.name, str(p), p.stat().st_size, _sha(p), db.now()))


def _attach(job_id: int, paths: list[Path]) -> None:
    for p in paths:
        attach_one(job_id, p)


def already_backed_up(path: Path, uid: int) -> dict | None:
    r = db.q1("SELECT * FROM backups WHERE kind='sha256' AND key=? AND user_id=? ORDER BY id DESC LIMIT 1",
              (_sha(path), uid))
    return dict(r) if r else None


def resolve_dest(user: dict, requested: str | None = None) -> str:
    """Only admins may write into the shared libraries; everyone else downloads."""
    if not user.get("is_admin"):
        return "download"
    want = requested or settings.get("default_dest", user["id"])
    return want if want in jobs.DESTS else "library"


def _stem(name: str) -> str:
    return name.split(".")[0]


def queue_files(paths: list[Path], *, user: dict, dest: str | None = None, force: bool = False,
                reencode: bool | None = None, account_id: int | None = None) -> dict:
    """Group uploaded files into books and create one job per book."""
    uid = user["id"]
    dest = resolve_dest(user, dest)
    if dest == "download":
        downloads.check_quota(user)
    if account_id is not None and not audible_svc.owns(uid, account_id):
        account_id = None
    created, skipped, ignored = [], [], []
    remaining = list(paths)

    # audiobooks: .aax/.aaxc + matching .voucher + optional *-chapters.json
    for audio in [p for p in paths if p.suffix.lower() in AUDIO_EXT]:
        group = [audio]
        v = audio.with_suffix(".voucher")
        if v in remaining:
            group.append(v)
        for p in remaining:
            if p.name.lower().endswith("-chapters.json") and audio.stem.startswith(p.name[:-len("-chapters.json")]):
                group.append(p)
                break
        for p in group:
            if p in remaining:
                remaining.remove(p)
        if not force and (prev := already_backed_up(audio, uid)):
            skipped.append({"file": audio.name, "reason": f"already backed up (job {prev['job_id']})"})
            continue
        payload = {"account_id": account_id}
        if reencode is not None:
            payload["reencode"] = reencode
        re_ = reencode if reencode is not None else bool(settings.get("audio_reencode", uid))
        jid = jobs.create("audio_file", payload, user_id=uid, dest=dest, title=audio.stem,
                          prefer=jobs.route_for("audio", re_))
        _attach(jid, group)
        created.append(jid)
    for p in [p for p in remaining if p.suffix.lower() in AUDIO_SIDE or p.name.lower().endswith("-chapters.json")]:
        remaining.remove(p)
        ignored.append({"file": p.name, "reason": "no matching .aax/.aaxc in this upload"})

    # ebooks: group files sharing a stem (Kindle for PC: X.azw + X.azw.res + X.md ...)
    groups: dict[str, list[Path]] = {}
    for p in remaining:
        groups.setdefault(_stem(p.name), []).append(p)
    for stem, group in groups.items():
        from .worker.kobo import is_kobo_candidate
        if any(p.suffix.lower() == ".lcpl" for p in group):
            ignored.extend({"file": p.name, "reason": LCP_MESSAGE} for p in group)
            continue
        if not any(p.name.lower().endswith(EBOOK_EXT) or is_kobo_candidate(p) for p in group):
            ignored.extend({"file": p.name, "reason": "not a recognised ebook/audiobook file"} for p in group)
            continue
        main = group[0]
        if not force and (prev := already_backed_up(main, uid)):
            skipped.append({"file": main.name, "reason": f"already backed up (job {prev['job_id']})"})
            continue
        title = stem
        acsm = next((p for p in group if p.suffix.lower() == ".acsm"), None)
        if acsm:
            from . import adobe
            try:
                title = adobe.acsm_info(acsm)["title"]
            except adobe.AdobeError as e:
                ignored.append({"file": acsm.name, "reason": str(e)})
                continue
        jid = jobs.create("ebook", {}, user_id=uid, dest=dest, title=title, prefer=jobs.route_for("ebook"))
        _attach(jid, group)
        created.append(jid)
    return {"created": created, "skipped": skipped, "ignored": ignored}


def queue_audible(user: dict, account_id: int, asins: list[str], *, dest: str | None = None,
                  reencode: bool | None = None, force: bool = False) -> dict:
    uid = user["id"]
    if not audible_svc.owns(uid, account_id):
        raise PermissionError("not your Audible account")
    dest = resolve_dest(user, dest)
    if dest == "download":
        downloads.check_quota(user)
    created, skipped = [], []
    re_ = reencode if reencode is not None else bool(settings.get("audio_reencode", uid))
    prefer = jobs.route_for("audio", re_)
    for asin in asins:
        item = audible_svc.library_item(account_id, asin)
        if not item:
            skipped.append({"asin": asin, "reason": "not in library (sync first)"})
            continue
        if jobs.active_for_asin(account_id, asin):
            skipped.append({"asin": asin, "reason": "already queued"})
            continue
        if item["backed_up_at"] and not force:
            skipped.append({"asin": asin, "reason": "already backed up"})
            continue
        base = {"account_id": account_id}
        if reencode is not None:
            base["reencode"] = reencode
        # "MultiPartBook" titles download as one file from the parent ASIN; Audible
        # rejects the legacy part ASINs ("Audio Part asins are no longer supported").
        created.append(jobs.create("audible", dict(base, asin=asin), user_id=uid, dest=dest, title=item["title"],
                                   account_id=account_id, asin=asin, prefer=prefer))
    return {"created": created, "skipped": skipped}


def not_backed_up(account_id: int, include_plus: bool) -> list[str]:
    sql = "SELECT asin FROM library WHERE account_id=? AND backed_up_at IS NULL"
    if not include_plus:
        sql += " AND is_plus=0"
    return [r["asin"] for r in db.q(sql, (account_id,))]


def queue_kobo(user: dict, account_id: int, product_ids: list[str], *, dest: str | None = None,
               force: bool = False) -> dict:
    uid = user["id"]
    if not kobo_svc.owns(uid, account_id):
        raise PermissionError("not your Kobo account")
    dest = resolve_dest(user, dest)
    if dest == "download":
        downloads.check_quota(user)
    created, skipped = [], []
    prefer = jobs.route_for("ebook")
    for pid in product_ids:
        item = kobo_svc.library_item(account_id, pid)
        if not item:
            skipped.append({"id": pid, "reason": "not in library (sync first)"})
            continue
        title = item["title"] or pid
        if item["is_audiobook"]:
            skipped.append({"id": pid, "title": title, "reason": "Kobo audiobooks aren't supported yet"})
            continue
        if item["archived"]:
            skipped.append({"id": pid, "title": title, "reason": "archived on Kobo (restore it on kobo.com)"})
            continue
        if jobs.active_for_asin(account_id, pid, kind="kobo"):
            skipped.append({"id": pid, "title": title, "reason": "already queued"})
            continue
        if item["backed_up_at"] and not force:
            skipped.append({"id": pid, "title": title, "reason": "already backed up"})
            continue
        created.append(jobs.create("kobo", {"account_id": account_id, "product_id": pid}, user_id=uid, dest=dest,
                                   title=title, account_id=account_id, asin=pid, prefer=prefer))
    return {"created": created, "skipped": skipped}
