# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Ebook decryption keys supplied by the user (never generated here).

Layout under /config/keys:
  kindle/<name>.k4i     Kindle for PC/Mac key (JSON, from DeDRM's kindlekey.py)
  adobe/<name>.der      Adobe/ADE key (from DeDRM's adobekey.py)
  kobo/Kobo.sqlite      Kobo desktop (or KoboReader.sqlite from an e-reader)
  lists.json            e-ink Kindle serials, Kindle PIDs, Kobo MACs/serials,
                        LCP passphrases
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .config import CONFIG

LIST_KEYS = {
    "kindle_serials": "E-ink Kindle serial numbers",
    "kindle_pids": "Mobipocket / Kindle PIDs",
    "kobo_ids": "Kobo desktop MAC addresses or Kobo e-reader serials",
    "lcp_passphrases": "Readium LCP passphrases",
}


def _dir(sub: str) -> Path:
    d = CONFIG.keys_dir / sub
    d.mkdir(parents=True, exist_ok=True)
    return d


def _name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "key"


def lists() -> dict[str, list[str]]:
    p = CONFIG.keys_dir / "lists.json"
    data = json.loads(p.read_text()) if p.exists() else {}
    return {k: data.get(k, []) for k in LIST_KEYS}


def save_lists(data: dict[str, list[str]]) -> None:
    clean = {}
    for k in LIST_KEYS:
        vals = [v.strip() for v in data.get(k, []) if v and v.strip()]
        if k == "kobo_ids":
            vals = [v.upper().replace("-", ":") if re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", v) else v
                    for v in vals]
        clean[k] = list(dict.fromkeys(vals))
    p = CONFIG.keys_dir / "lists.json"
    p.write_text(json.dumps(clean, indent=2))
    p.chmod(0o600)


def add_kindle_key(name: str, data: bytes) -> None:
    obj = json.loads(data.decode("utf-8"))  # validates it is a k4i JSON file
    if not isinstance(obj, dict):
        raise ValueError("not a .k4i key file")
    p = _dir("kindle") / (_name(name) + ".k4i")
    p.write_text(json.dumps(obj))
    p.chmod(0o600)


def add_adobe_key(name: str, data: bytes) -> None:
    if len(data) < 100 or data[0] != 0x30:  # DER SEQUENCE
        raise ValueError("not a DER key file")
    p = _dir("adobe") / (_name(name) + ".der")
    p.write_bytes(data)
    p.chmod(0o600)


def set_kobo_db(data: bytes) -> None:
    if not data.startswith(b"SQLite format 3"):
        raise ValueError("not an SQLite database")
    p = _dir("kobo") / "Kobo.sqlite"
    p.write_bytes(data)
    p.chmod(0o600)


def kobo_db() -> Path | None:
    p = CONFIG.keys_dir / "kobo" / "Kobo.sqlite"
    return p if p.exists() else None


def files() -> dict[str, list[str]]:
    return {
        "kindle": sorted(p.stem for p in _dir("kindle").glob("*.k4i")),
        "adobe": sorted(p.stem for p in _dir("adobe").glob("*.der")),
    }


def delete(kind: str, name: str) -> None:
    if kind == "kobo":
        (CONFIG.keys_dir / "kobo" / "Kobo.sqlite").unlink(missing_ok=True)
        return
    ext = {"kindle": ".k4i", "adobe": ".der"}[kind]
    (_dir(kind) / (_name(name) + ext)).unlink(missing_ok=True)


def dedrm_prefs() -> dict:
    """Contents for calibre's plugins/dedrm.json (format from DeDRM prefs.py)."""
    lst = lists()
    return {
        "configured": True,
        "deobfuscate_fonts": True,
        "remove_watermarks": False,
        "bandnkeys": {},
        "adeptkeys": {p.stem: p.read_bytes().hex() for p in _dir("adobe").glob("*.der")},
        "ereaderkeys": {},
        "kindlekeys": {p.stem: json.loads(p.read_text()) for p in _dir("kindle").glob("*.k4i")},
        "androidkeys": {},
        "pids": lst["kindle_pids"],
        "serials": lst["kindle_serials"],
        "lcp_passphrases": lst["lcp_passphrases"],
        "adobe_pdf_passphrases": [],
        "adobewineprefix": "",
        "kindlewineprefix": "",
    }
