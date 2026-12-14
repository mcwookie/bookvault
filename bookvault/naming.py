# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Output path templates. Shared by server and workers (no DB access here)."""
from __future__ import annotations

import re
import unicodedata

_BAD = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def clean(part: str, maxlen: int = 120) -> str:
    part = unicodedata.normalize("NFC", str(part or "")).strip()
    part = _BAD.sub("_", part)
    part = re.sub(r"\s+", " ", part).strip(" .")
    return part[:maxlen].rstrip(" .") or "Unknown"


def fmt_seq(seq: str | None) -> str:
    if not seq:
        return ""
    try:
        f = float(seq)
        return f"{int(f):02d}" if f.is_integer() else f"{f:04.1f}"
    except ValueError:
        return clean(seq, 20)


def render(template: str, meta: dict) -> str:
    """Render a template like 'audiobooks/{author}/{series}/{series_seq_prefix}{title}'.

    Empty path segments (e.g. no series) are dropped. Returns a relative path
    with no extension.
    """
    authors = meta.get("authors") or []
    seq = fmt_seq(meta.get("series_seq"))
    values = {
        "author": clean(authors[0] if authors else meta.get("author") or "Unknown Author"),
        "authors": clean(", ".join(authors[:3]) if authors else "Unknown Author"),
        "title": clean(meta.get("title") or "Untitled"),
        "series": clean(meta["series_title"]) if meta.get("series_title") else "",
        "series_seq": seq,
        "series_seq_prefix": f"{seq} - " if seq and meta.get("series_title") else "",
        "narrator": clean((meta.get("narrators") or [""])[0]) if meta.get("narrators") else "",
        "year": (meta.get("release_date") or "")[:4],
        "asin": meta.get("asin") or "",
    }
    parts = []
    for seg in template.strip("/").split("/"):
        try:
            rendered = seg.format(**values).strip()
        except (KeyError, IndexError, ValueError):
            rendered = seg
        if rendered:
            parts.append(clean(rendered, 180))
    return "/".join(parts) or values["title"]


def safe_rel(path: str) -> str:
    """Reject absolute paths and traversal for paths received from workers."""
    p = path.replace("\\", "/").lstrip("/")
    segs = [s for s in p.split("/") if s not in ("", ".")]
    if any(s == ".." for s in segs) or not segs:
        raise ValueError(f"unsafe path: {path!r}")
    return "/".join(segs)
