# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Turn a queued job into an executable spec for a worker.

A spec is plain JSON: everything a worker needs, including secrets (content
keys, DeDRM prefs), so remote workers never need Audible credentials.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import audible_svc, downloads, jobs, keys, kobo_svc, settings


def _input_entries(job_id: int) -> list[dict]:
    return [{"id": f["id"], "name": f["name"], "path": f["path"], "size": f["size"],
             "sha256": f["sha256"], "url": f"/api/worker/jobs/{job_id}/inputs/{f['id']}"}
            for f in jobs.inputs(job_id)]


def _audio_common(job: dict, payload: dict) -> dict:
    uid = job["user_id"]
    return {
        "ext": payload.get("ext") or settings.get("audio_ext", uid),
        "reencode": bool(payload.get("reencode", settings.get("audio_reencode", uid))),
        "bitrate": settings.get("audio_bitrate", uid),
        "sidecars": bool(settings.get("audio_sidecars", uid)),
        "keep_original": bool(payload.get("keep_original", settings.get("audio_keep_original", uid))),
        "template": settings.get("audio_template", uid),
    }


def build(job: dict) -> dict:
    kind = job["kind"]
    p = job["payload"]
    if kind == "audible":
        spec = _audible(job, p)
    elif kind == "audio_file":
        spec = _audio_file(job, p)
    elif kind == "ebook":
        spec = _ebook(job, p)
    elif kind == "kobo":
        spec = _kobo(job, p)
    else:
        raise ValueError(f"unknown job kind {kind}")
    # where the worker writes: the shared library, or this job's download folder
    spec["download"] = downloads.prefix(job["user_id"], job["id"]) if job["dest"] == "download" else None
    return spec


def _audible(job: dict, p: dict) -> dict:
    account_id, asin = p["account_id"], p["asin"]
    if not audible_svc.owns(job["user_id"], account_id):
        raise ValueError("this Audible account does not belong to the job's user")
    jobs.log_line(job["id"], f"requesting licence for {asin}")
    lic = audible_svc.license_for(account_id, asin)
    lib = audible_svc.library_item(account_id, asin)
    meta = audible_svc.meta_from_product(lic.get("product") or {}, asin)
    if lib:
        fallback = audible_svc.meta_from_product(lib["raw"], asin)
        for k, v in fallback.items():
            if not meta.get(k):
                meta[k] = v
    source = {"type": "url", "url": lic["url"], "drm_type": lic["drm_type"]}
    if lic.get("key"):
        source.update(key=lic["key"], iv=lic["iv"])
    jobs.log_line(job["id"], f"licence ok: drm={lic['drm_type']} codec={lic.get('codec')}")
    return {"kind": "audio", "source": source, "meta": meta, "chapters": lic.get("chapters") or {},
            "cover_url": meta.get("cover_url"), **_audio_common(job, p)}


def _audio_file(job: dict, p: dict) -> dict:
    inputs = _input_entries(job["id"])
    audio = next((i for i in inputs if Path(i["name"]).suffix.lower() in (".aax", ".aaxc")), None)
    if not audio:
        raise ValueError("no .aax or .aaxc file in this job")
    source: dict = {"type": "input", "input_id": audio["id"]}
    meta: dict = {}
    chapters: dict = {}
    voucher = next((i for i in inputs if i["name"].lower().endswith(".voucher")), None)
    asin = None
    if audio["name"].lower().endswith(".aaxc"):
        if not voucher:
            raise ValueError(".aaxc files need their matching .voucher file (from audible-cli or Libation)")
        v = json.loads(Path(voucher["path"]).read_text())
        cl = v.get("content_license", v)
        lr = cl.get("license_response", {})
        if not isinstance(lr, dict) or "key" not in lr:
            raise ValueError("voucher does not contain a decrypted key/iv")
        source.update(key=lr["key"], iv=lr["iv"])
        asin = cl.get("asin")
    else:
        uid = job["user_id"]
        ab = None
        if p.get("account_id") and audible_svc.owns(uid, p["account_id"]):
            ab = audible_svc.activation_bytes(p["account_id"])
        else:
            ab = settings.get("activation_bytes", uid)
            if not ab:
                accs = audible_svc.accounts(uid)
                if accs:
                    ab = audible_svc.activation_bytes(accs[0]["id"])
        if not ab:
            raise ValueError(".aax files need activation bytes: link an Audible account or set them in Settings")
        source["activation_bytes"] = ab
    chap_file = next((i for i in inputs if i["name"].lower().endswith("chapters.json")), None)
    if chap_file:
        cj = json.loads(Path(chap_file["path"]).read_text())
        chapters = (cj.get("content_metadata") or {}).get("chapter_info") or {}
    if not asin:
        import re
        m = re.search(r"\b(B0[0-9A-Z]{8}|\d{9}[\dX])\b", audio["name"])
        asin = m.group(1) if m else None
    if asin:
        lib = audible_svc.find_by_asin(asin, job["user_id"])
        if lib:
            meta = audible_svc.meta_from_product(lib["raw"], asin)
    return {"kind": "audio", "source": source, "inputs": inputs, "meta": meta, "chapters": chapters,
            "cover_url": meta.get("cover_url"), **_audio_common(job, p)}


def _fulfill_acsm(job: dict, p: dict) -> None:
    """Turn an uploaded .acsm into the encrypted book, on the server, once per job.

    The book is added to the job's inputs next to the .acsm (which stays first,
    so its hash keeps working for duplicate detection). Retries reuse it.
    """
    files = jobs.inputs(job["id"])
    acsm = next((f for f in files if f["name"].lower().endswith(".acsm")), None)
    if not acsm:
        return
    done = p.get("fulfilled_file_id")
    if done and any(f["id"] == done and Path(f["path"]).exists() for f in files):
        return
    from . import adobe, intake
    jobs.log_line(job["id"], f"fulfilling {acsm['name']} with your Adobe authorization")
    book = adobe.fulfill(job["user_id"], Path(acsm["path"]), Path(acsm["path"]).parent)
    fid = intake.attach_one(job["id"], book)
    p["fulfilled_file_id"] = fid
    jobs.set_payload(job["id"], p)
    jobs.log_line(job["id"], f"fulfilled: {book.name} (still Adobe-protected; DeDRM removes that next)")


def _ebook(job: dict, p: dict) -> dict:
    uid = job["user_id"]
    _fulfill_acsm(job, p)
    inputs = _input_entries(job["id"])
    spec = {
        "kind": "ebook",
        "inputs": inputs,
        "dedrm": keys.dedrm_prefs(uid),
        "keep_original": bool(p.get("keep_original", settings.get("ebook_keep_original", uid))),
        "template": settings.get("ebook_template", uid),
    }
    return spec


def _kobo(job: dict, p: dict) -> dict:
    """A book from a signed-in Kobo library. The spec carries only this book's
    unwrapped file keys; the worker fetches the encrypted file through the
    server (book_url), which holds the account's tokens."""
    account_id, pid = p["account_id"], p["product_id"]
    if not kobo_svc.owns(job["user_id"], account_id):
        raise ValueError("this Kobo account does not belong to the job's user")
    item = kobo_svc.library_item(account_id, pid)
    if not item:
        raise ValueError("this book is no longer in the Kobo library (sync again)")
    jobs.log_line(job["id"], f"requesting Kobo download for {pid}")
    with kobo_svc.api_for(account_id) as api:
        info = kobo_svc.download_info(api, item)
    jobs.log_line(job["id"], f"Kobo download ok: drm={info['drm']}, {len(info['page_keys'])} encrypted file(s)")
    return {
        "kind": "kobo",
        "product_id": pid,
        "book_url": f"/api/worker/jobs/{job['id']}/kobo-book",
        "page_keys": info["page_keys"],
        "meta": kobo_svc.book_meta(item),
        "template": settings.get("ebook_template", job["user_id"]),
    }
