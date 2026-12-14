# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Turn a queued job into an executable spec for a worker.

A spec is plain JSON: everything a worker needs, including secrets (content
keys, DeDRM prefs), so remote workers never need Audible credentials.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import audible_svc, jobs, keys, settings


def _input_entries(job_id: int) -> list[dict]:
    return [{"id": f["id"], "name": f["name"], "path": f["path"], "size": f["size"],
             "sha256": f["sha256"], "url": f"/api/worker/jobs/{job_id}/inputs/{f['id']}"}
            for f in jobs.inputs(job_id)]


def _audio_common(payload: dict) -> dict:
    return {
        "ext": payload.get("ext") or settings.get("audio_ext"),
        "reencode": bool(payload.get("reencode", settings.get("audio_reencode"))),
        "bitrate": settings.get("audio_bitrate"),
        "sidecars": bool(settings.get("audio_sidecars")),
        "keep_original": bool(payload.get("keep_original", settings.get("audio_keep_original"))),
        "template": settings.get("audio_template"),
    }


def build(job: dict) -> dict:
    kind = job["kind"]
    p = job["payload"]
    if kind == "audible":
        return _audible(job, p)
    if kind == "audio_file":
        return _audio_file(job, p)
    if kind == "ebook":
        return _ebook(job, p)
    raise ValueError(f"unknown job kind {kind}")


def _audible(job: dict, p: dict) -> dict:
    account_id, asin = p["account_id"], p["asin"]
    jobs.log_line(job["id"], f"requesting licence for {asin}")
    lic = audible_svc.license_for(account_id, asin)
    parent_asin = p.get("parent_asin")
    lib = audible_svc.library_item(account_id, parent_asin or asin)
    meta = audible_svc.meta_from_product(lic.get("product") or {}, asin)
    if parent_asin and lib:
        # multi-part book: name everything after the parent, number the part
        parent = audible_svc.meta_from_product(lib["raw"], parent_asin)
        part_title = meta.get("title")
        meta.update({k: v for k, v in parent.items() if v})
        meta["asin"] = asin
        meta["part"] = {"index": p.get("part_index"), "count": p.get("part_count"), "title": part_title}
    elif lib:
        fallback = audible_svc.meta_from_product(lib["raw"], asin)
        for k, v in fallback.items():
            if not meta.get(k):
                meta[k] = v
    source = {"type": "url", "url": lic["url"], "drm_type": lic["drm_type"]}
    if lic.get("key"):
        source.update(key=lic["key"], iv=lic["iv"])
    jobs.log_line(job["id"], f"licence ok: drm={lic['drm_type']} codec={lic.get('codec')}")
    return {"kind": "audio", "source": source, "meta": meta, "chapters": lic.get("chapters") or {},
            "cover_url": meta.get("cover_url"), **_audio_common(p)}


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
        ab = None
        if p.get("account_id"):
            ab = audible_svc.activation_bytes(p["account_id"])
        else:
            ab = settings.get("activation_bytes")
            if not ab:
                accs = audible_svc.accounts()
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
        lib = audible_svc.find_by_asin(asin)
        if lib:
            meta = audible_svc.meta_from_product(lib["raw"], asin)
    return {"kind": "audio", "source": source, "inputs": inputs, "meta": meta, "chapters": chapters,
            "cover_url": meta.get("cover_url"), **_audio_common(p)}


def _ebook(job: dict, p: dict) -> dict:
    inputs = _input_entries(job["id"])
    spec = {
        "kind": "ebook",
        "inputs": inputs,
        "dedrm": keys.dedrm_prefs(),
        "keep_original": bool(p.get("keep_original", settings.get("ebook_keep_original"))),
        "template": settings.get("ebook_template"),
        "kobo": None,
    }
    kdb = keys.kobo_db()
    ids = keys.lists()["kobo_ids"]
    if kdb:
        spec["kobo"] = {"db_path": str(kdb), "db_url": f"/api/worker/jobs/{job['id']}/kobo-db", "ids": ids}
    return spec
