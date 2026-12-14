# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
# Portions derived from audible-convert.sh, Copyright (c) 2021 Jan van Brügge,
# MIT License; see THIRD_PARTY_NOTICES.md.
"""Audible AAX/AAXC -> MP4/M4B. Python port of audible-convert.sh:
decrypt with ffmpeg, add cover, chapters (Tree titles flattened) and tags."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import httpx

from .. import naming
from .runner import Canceled, Ctx, Retryable


def _decrypt_args(src: dict) -> list[str]:
    if src.get("key"):
        return ["-audible_key", src["key"], "-audible_iv", src["iv"]]
    if src.get("activation_bytes"):
        return ["-activation_bytes", src["activation_bytes"]]
    return []


def ffprobe(path: Path, decrypt: list[str]) -> dict:
    r = subprocess.run(["ffprobe", "-v", "error", *decrypt, "-print_format", "json",
                        "-show_format", "-show_streams", "-show_chapters", str(path)],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(f"ffprobe failed: {r.stderr.strip()[-500:]}")
    return json.loads(r.stdout)


def flatten_chapters(chapters: list[dict]) -> list[dict]:
    """Same as the jq `flat` in audible-convert.sh: parents then their children."""
    out = []
    for c in chapters or []:
        kids = c.get("chapters")
        out.append({k: v for k, v in c.items() if k != "chapters"})
        if kids:
            out.extend(flatten_chapters(kids))
    return out


def _esc(v) -> str:
    return re.sub(r"([=;#\\\n])", r"\\\1", str(v))


def ffmetadata(meta: dict, chapters: list[dict], copyright_: str | None) -> str:
    tags = {
        "title": meta.get("title_full") or meta.get("title"),
        "album": meta.get("title"),
        "artist": ", ".join(meta.get("authors") or []),
        "album_artist": ", ".join(meta.get("authors") or []),
        "composer": ", ".join(meta.get("narrators") or []),
        "date": (meta.get("release_date") or "")[:4],
        "year": (meta.get("release_date") or "")[:4],
        "genre": "Audiobook",
        "publisher": meta.get("publisher"),
        "copyright": copyright_ or meta.get("copyright"),
        "description": meta.get("description"),
        "comment": meta.get("description"),
        "asin": meta.get("asin"),
        "media_type": "2",
    }
    if meta.get("series_title"):
        tags["series"] = meta["series_title"]
        tags["series-part"] = meta.get("series_seq") or ""
        tags["grouping"] = f"{meta['series_title']} #{meta.get('series_seq') or ''}".strip(" #")
    lines = [";FFMETADATA1"]
    lines += [f"{k}={_esc(v)}" for k, v in tags.items() if v]
    for c in chapters:
        start = int(c.get("start_offset_ms", 0))
        lines += ["", "[CHAPTER]", "TIMEBASE=1/1000", f"START={start}",
                  f"END={start + int(c.get('length_ms', 0))}", f"title={_esc(c.get('title') or '')}"]
    return "\n".join(lines) + "\n"


def _download(ctx: Ctx, url: str, dest: Path, lo: float, hi: float) -> None:
    try:
        with httpx.stream("GET", url, follow_redirects=True,
                          timeout=httpx.Timeout(60, read=300),
                          headers={"User-Agent": "Audible/671 CFNetwork/1240.0.4 Darwin/20.6.0"}) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length") or 0)
            got = 0
            with open(dest, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
                    got += len(chunk)
                    if total:
                        ctx.progress(lo + (hi - lo) * got / total,
                                     f"downloading {got >> 20}/{total >> 20} MB")
    except httpx.HTTPError as e:
        raise Retryable(f"download failed: {e}") from e


def _run_ffmpeg(ctx: Ctx, args: list[str], duration: float, lo: float, hi: float, label: str) -> None:
    cmd = ["ffmpeg", "-hide_banner", "-nostdin", "-y", "-loglevel", "error",
           "-progress", "pipe:1", "-nostats", *args]
    ctx.log("ffmpeg " + " ".join("<redacted>" if i > 0 and cmd[i - 1] in
                                 ("-audible_key", "-audible_iv", "-activation_bytes") else a
                                 for i, a in enumerate(cmd[1:], 1)))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ctx.procs.append(p)
    try:
        for line in p.stdout:
            if line.startswith("out_time_us=") and duration > 0:
                try:
                    t = int(line.split("=", 1)[1]) / 1e6
                except ValueError:
                    continue
                ctx.progress(lo + (hi - lo) * min(1.0, t / duration), f"{label} {int(100 * t / duration)}%")
        err = p.stderr.read()
        rc = p.wait()
    finally:
        ctx.procs.remove(p)
    if rc != 0:
        raise RuntimeError(f"ffmpeg failed ({rc}): {err.strip()[-800:]}")


def run(spec: dict, ctx: Ctx) -> dict:
    src = spec["source"]
    decrypt = _decrypt_args(src)
    work = ctx.workdir
    meta = dict(spec.get("meta") or {})
    input_sha = []

    # 1. get the encrypted file
    if src["type"] == "url":
        ext = ".aaxc" if src.get("drm_type") == "Adrm" else ".mp3"
        enc = work / f"source{ext}"
        ctx.log("downloading from Audible CDN")
        _download(ctx, src["url"], enc, 0.0, 0.45)
    else:
        entry = next(i for i in spec["inputs"] if i["id"] == src["input_id"])
        enc = ctx.input(entry)
        if entry.get("sha256"):
            input_sha.append(entry["sha256"])
    ctx.progress(0.45, "inspecting")

    probe = ffprobe(enc, decrypt)
    duration = float(probe.get("format", {}).get("duration") or 0)
    ftags = {k.lower(): v for k, v in (probe.get("format", {}).get("tags") or {}).items()}
    if not meta.get("title"):
        meta.update({
            "title": ftags.get("album") or ftags.get("title") or Path(enc).stem,
            "authors": [a.strip() for a in (ftags.get("artist") or "").split(",") if a.strip()],
            "narrators": [a.strip() for a in (ftags.get("composer") or "").split(",") if a.strip()],
            "release_date": ftags.get("date") or ftags.get("year"),
            "description": ftags.get("comment") or ftags.get("description"),
            "copyright": ftags.get("copyright"),
        })
        ctx.log("no Audible metadata for this file; using embedded tags")

    # 2. chapters
    api_chapters = flatten_chapters((spec.get("chapters") or {}).get("chapters") or [])
    use_api_chapters = bool(api_chapters)
    ctx.log(f"duration {duration / 3600:.2f} h, chapters: "
            f"{len(api_chapters) if use_api_chapters else len(probe.get('chapters', []))} "
            f"({'Audible API' if use_api_chapters else 'embedded'})")

    # 3. cover
    cover = work / "cover.jpg"
    if spec.get("cover_url"):
        try:
            r = httpx.get(spec["cover_url"], timeout=60, follow_redirects=True)
            r.raise_for_status()
            cover.write_bytes(r.content)
        except httpx.HTTPError as e:
            ctx.log(f"cover download failed: {e}")
    if not cover.exists() and any(s.get("codec_type") == "video" for s in probe.get("streams", [])):
        subprocess.run(["ffmpeg", "-v", "error", "-y", *decrypt, "-i", str(enc), "-map", "0:v:0",
                        "-frames:v", "1", "-c", "copy", str(cover)], capture_output=True, timeout=120)
    have_cover = cover.exists() and cover.stat().st_size > 0

    # 4. names
    title = meta.get("title") or "Untitled"
    part = meta.get("part")
    rel_dir = naming.render(spec["template"], meta)
    fname = naming.clean(title)
    if part and part.get("index"):
        fname += f" - Part {int(part['index']):02d}"
        meta["title_full"] = f"{title} (Part {part['index']})"
    out_ext = spec.get("ext", "mp4").lstrip(".")
    rel_main = f"{rel_dir}/{fname}.{out_ext}"

    # 5. ffmetadata + mux
    metafile = work / "metadata.txt"
    metafile.write_text(ffmetadata(meta, api_chapters if use_api_chapters else [], ftags.get("copyright")),
                        encoding="utf-8")
    out = work / f"out.{out_ext}"
    args = [*decrypt, "-i", str(enc)]
    idx = 1
    if have_cover:
        args += ["-i", str(cover)]
        cover_idx = idx
        idx += 1
    args += ["-i", str(metafile)]
    meta_idx = idx
    args += ["-map", "0:a"]
    if have_cover:
        args += ["-map", f"{cover_idx}:v", "-c:v", "copy", "-disposition:v", "attached_pic",
                 "-metadata:s:v", "title=Album cover", "-metadata:s:v", "comment=Cover (front)"]
    args += ["-map_metadata", str(meta_idx),
             "-map_chapters", str(meta_idx if use_api_chapters else 0)]
    if spec.get("reencode"):
        args += ["-c:a", "aac", "-b:a", spec.get("bitrate") or "128k"]
    else:
        args += ["-c:a", "copy"]
    lang = (meta.get("language") or "")[:3].lower()
    if lang:
        args += ["-metadata:s:a", f"language={lang}"]
    # Note: not using +use_metadata_tags (audible-convert.sh did): it makes the mp4 muxer
    # drop the cover art. Standard iTunes atoms carry title/artist/composer/etc.;
    # series and ASIN also go into the metadata.json sidecar.
    args += ["-movflags", "+faststart", "-f", "mp4", str(out)]
    _run_ffmpeg(ctx, args, duration, 0.5, 0.95, "re-encoding" if spec.get("reencode") else "remuxing")

    # 6. verify
    check = ffprobe(out, [])
    got = float(check.get("format", {}).get("duration") or 0)
    if duration and abs(got - duration) > max(5.0, duration * 0.005):
        raise RuntimeError(f"output duration {got:.0f}s does not match source {duration:.0f}s")
    ctx.log(f"output ok: {out.stat().st_size >> 20} MB, {got / 3600:.2f} h")

    # 7. publish
    outputs = [ctx.output(rel_main, out)]
    if spec.get("sidecars") and not (part and int(part.get("index") or 1) > 1):
        if have_cover:
            outputs.append(ctx.output(f"{rel_dir}/cover.jpg", cover))
        side = work / "side"
        side.mkdir(exist_ok=True)
        abs_meta = {
            "title": title, "subtitle": meta.get("subtitle"),
            "authors": meta.get("authors") or [], "narrators": meta.get("narrators") or [],
            "series": [f"{meta['series_title']} #{meta.get('series_seq')}".rstrip(" #")]
            if meta.get("series_title") else [],
            "genres": meta.get("genres") or [], "publishedYear": (meta.get("release_date") or "")[:4] or None,
            "publishedDate": meta.get("release_date"), "publisher": meta.get("publisher"),
            "description": meta.get("description"), "asin": meta.get("asin"),
            "language": meta.get("language"), "explicit": bool(meta.get("is_adult")),
            "abridged": (meta.get("format_type") or "").lower() == "abridged",
        }
        (side / "metadata.json").write_text(json.dumps(abs_meta, indent=2, ensure_ascii=False))
        outputs.append(ctx.output(f"{rel_dir}/metadata.json", side / "metadata.json"))
        if meta.get("description"):
            (side / "desc.txt").write_text(meta["description"])
            outputs.append(ctx.output(f"{rel_dir}/desc.txt", side / "desc.txt"))
        if meta.get("narrators"):
            (side / "reader.txt").write_text(", ".join(meta["narrators"]))
            outputs.append(ctx.output(f"{rel_dir}/reader.txt", side / "reader.txt"))
    if spec.get("keep_original"):
        key = meta.get("asin") or naming.clean(title)
        outputs.append(ctx.output(f"originals/audible/{key}/{key}{enc.suffix}", enc))
        if src.get("key"):
            v = work / "voucher.json"
            v.write_text(json.dumps({"asin": meta.get("asin"), "key": src["key"], "iv": src["iv"]}))
            outputs.append(ctx.output(f"originals/audible/{key}/{key}.voucher.json", v))
    ctx.progress(1.0, "done", force=True)
    shutil.rmtree(work / "side", ignore_errors=True)
    return {"title": meta.get("title_full") or title, "outputs": outputs,
            "backup_kind": "audible", "backup_key": meta.get("asin") or rel_main,
            "input_sha256": input_sha}


__all__ = ["run", "flatten_chapters", "ffmetadata", "Canceled"]
