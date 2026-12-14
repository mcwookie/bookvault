# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Ebook decryption keys supplied by the user (never generated here).

Each user has their own keys. Layout under /config/keys/u<user id>/:
  kindle/<name>.k4i     Kindle for PC/Mac key (JSON, from DeDRM's kindlekey.py)
  adobe/<name>.der      Adobe/ADE key (from DeDRM's adobekey.py)
  kobo/Kobo.sqlite      Kobo desktop (or KoboReader.sqlite from an e-reader)
  lists.json            e-ink Kindle serials, Kindle PIDs, Kobo MACs/serials,
                        LCP passphrases
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from . import secretbox
from .config import CONFIG

LIST_KEYS = {
    "kindle_serials": "E-ink Kindle serial numbers",
    "kindle_pids": "Mobipocket / Kindle PIDs",
    "kobo_ids": "Kobo desktop MAC addresses or Kobo e-reader serials",
    "lcp_passphrases": "Readium LCP passphrases",
}


def _root(uid: int) -> Path:
    d = CONFIG.keys_dir / f"u{int(uid)}"
    d.mkdir(parents=True, exist_ok=True)
    try:
        d.chmod(0o700)
    except OSError:
        pass
    return d


def _dir(uid: int, sub: str) -> Path:
    d = _root(uid) / sub
    d.mkdir(parents=True, exist_ok=True)
    return d


def migrate_legacy() -> None:
    """Single-user installs kept keys directly in /config/keys; they belong to user 1."""
    for name in ("kindle", "adobe", "kobo", "lists.json"):
        src = CONFIG.keys_dir / name
        if not src.exists():
            continue
        dest = _root(1) / name
        if src.is_dir():
            dest.mkdir(exist_ok=True)
            for f in src.iterdir():
                if not (dest / f.name).exists():
                    shutil.move(str(f), dest / f.name)
            shutil.rmtree(src, ignore_errors=True)
        elif not dest.exists():
            shutil.move(str(src), dest)


def _name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "key"


def lists(uid: int) -> dict[str, list[str]]:
    p = _root(uid) / "lists.json"
    data = json.loads(secretbox.read(p)) if p.exists() else {}
    return {k: data.get(k, []) for k in LIST_KEYS}


def save_lists(uid: int, data: dict[str, list[str]]) -> None:
    clean = {}
    for k in LIST_KEYS:
        vals = [v.strip() for v in data.get(k, []) if v and v.strip()]
        if k == "kobo_ids":
            vals = [v.upper().replace("-", ":") if re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", v) else v
                    for v in vals]
        clean[k] = list(dict.fromkeys(vals))
    secretbox.write(_root(uid) / "lists.json", json.dumps(clean, indent=2).encode())


def add_kindle_key(uid: int, name: str, data: bytes) -> None:
    obj = json.loads(data.decode("utf-8"))  # validates it is a k4i JSON file
    if not isinstance(obj, dict):
        raise ValueError("not a .k4i key file")
    secretbox.write(_dir(uid, "kindle") / (_name(name) + ".k4i"), json.dumps(obj).encode())


def add_adobe_key(uid: int, name: str, data: bytes) -> None:
    if len(data) < 100 or data[0] != 0x30:  # DER SEQUENCE
        raise ValueError("not a DER key file")
    secretbox.write(_dir(uid, "adobe") / (_name(name) + ".der"), data)


def set_kobo_db(uid: int, data: bytes) -> None:
    if not data.startswith(b"SQLite format 3"):
        raise ValueError("not an SQLite database")
    secretbox.write(_dir(uid, "kobo") / "Kobo.sqlite", data)


def kobo_db(uid: int) -> Path | None:
    p = _root(uid) / "kobo" / "Kobo.sqlite"
    return p if p.exists() else None


def read_kobo_db(uid: int) -> bytes:
    p = kobo_db(uid)
    if not p:
        raise FileNotFoundError("no Kobo database uploaded")
    return secretbox.read(p)


def files(uid: int) -> dict[str, list[str]]:
    return {
        "kindle": sorted(p.stem for p in _dir(uid, "kindle").glob("*.k4i")),
        "adobe": sorted(p.stem for p in _dir(uid, "adobe").glob("*.der")),
    }


def delete(uid: int, kind: str, name: str) -> None:
    if kind == "kobo":
        (_root(uid) / "kobo" / "Kobo.sqlite").unlink(missing_ok=True)
        return
    ext = {"kindle": ".k4i", "adobe": ".der"}[kind]
    (_dir(uid, kind) / (_name(name) + ext)).unlink(missing_ok=True)


def dedrm_prefs(uid: int) -> dict:
    """Contents for calibre's plugins/dedrm.json (format from DeDRM prefs.py)."""
    lst = lists(uid)
    return {
        "configured": True,
        "deobfuscate_fonts": True,
        "remove_watermarks": False,
        "bandnkeys": {},
        "adeptkeys": {p.stem: secretbox.read(p).hex() for p in _dir(uid, "adobe").glob("*.der")},
        "ereaderkeys": {},
        "kindlekeys": {p.stem: json.loads(secretbox.read(p)) for p in _dir(uid, "kindle").glob("*.k4i")},
        "androidkeys": {},
        "pids": lst["kindle_pids"],
        "serials": lst["kindle_serials"],
        "lcp_passphrases": lst["lcp_passphrases"],
        "adobe_pdf_passphrases": [],
        "adobewineprefix": "",
        "kindlewineprefix": "",
    }
