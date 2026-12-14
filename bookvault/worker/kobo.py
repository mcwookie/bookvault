# SPDX-License-Identifier: GPL-3.0-only
# Derived from Obok (DeDRM_tools), Copyright (C) 2012-2023 Physisticated et al.,
# GPL v3; see THIRD_PARTY_NOTICES.md. Distributed with BookVault under AGPL-3.0
# section 13.
"""Kobo kepub decryption (algorithm from DeDRM's obok.py).

Needs the Kobo desktop database (Kobo.sqlite) or an e-reader's
KoboReader.sqlite, plus the MAC address of the PC running Kobo desktop (or the
e-reader's serial number).
"""
from __future__ import annotations

import base64
import hashlib
import re
import shutil
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from Crypto.Cipher import AES

KOBO_HASH_KEYS = ["88b3a2e13", "XzUhGYdFp", "NoCanLook", "QJhwzAtXL"]


class KoboError(Exception):
    pass


def _open_db(db_path: Path) -> tuple[sqlite3.Connection, Path]:
    """Copy the DB and flip the WAL header bytes so sqlite can read it read-only."""
    tmp = Path(tempfile.mkstemp(suffix=".sqlite")[1])
    data = bytearray(Path(db_path).read_bytes())
    if len(data) > 20:
        data[18:20] = b"\x01\x01"
    tmp.write_bytes(bytes(data))
    c = sqlite3.connect(tmp)
    c.text_factory = lambda b: b.decode("utf-8", errors="ignore")
    return c, tmp


def _userkeys(c: sqlite3.Connection, ids: list[str]) -> list[bytes]:
    userids = [r[0] for r in c.execute("SELECT UserID FROM user") if r[0]]
    keys = []
    for ident in ids:
        for h in KOBO_HASH_KEYS:
            deviceid = hashlib.sha256((h + ident).encode("ascii")).hexdigest()
            for uid in userids:
                uk = hashlib.sha256((deviceid + uid).encode("ascii")).hexdigest()
                keys.append(bytes.fromhex(uk[32:]))
    return keys


def _unpad(b: bytes) -> bytes:
    n = b[-1] if b else 0
    if not 1 <= n <= 16:
        raise ValueError("bad padding")
    return b[:-n]


def _check(name: str, mimetype: str, data: bytes) -> None:
    if mimetype == "application/xhtml+xml" or name.endswith((".xhtml", ".html", ".htm")):
        i = 3 if data[:3] == b"\xef\xbb\xbf" else 0
        if not all(32 <= ch <= 127 or ch in (9, 10, 13) for ch in data[i:i + 5]):
            raise ValueError("bad text")
    elif mimetype == "image/jpeg" and data[:3] != b"\xff\xd8\xff":
        raise ValueError("bad jpeg")


def find_volume(c: sqlite3.Connection, book: Path) -> str | None:
    vols = {r[0] for r in c.execute("SELECT DISTINCT volumeid FROM content_keys")}
    if book.name in vols:
        return book.name
    stem = book.name.split(".")[0]
    if stem in vols:
        return stem
    try:
        names = set(zipfile.ZipFile(book).namelist())
    except zipfile.BadZipFile:
        return None
    for v in vols:
        elems = {r[0] for r in c.execute("SELECT elementid FROM content_keys WHERE volumeid=?", (v,))}
        if elems and elems <= names:
            return v
    return None


def book_info(c: sqlite3.Connection, volumeid: str) -> dict:
    r = c.execute("SELECT Title, Attribution, Series, SeriesNumber FROM content WHERE ContentID=?",
                  (volumeid,)).fetchone()
    if not r:
        return {}
    return {"title": r[0], "authors": [a.strip() for a in (r[1] or "").split(",") if a.strip()],
            "series_title": r[2], "series_seq": r[3]}


def is_kobo_candidate(path: Path) -> bool:
    """Kobo desktop stores kepubs as UUID-named files with no extension."""
    return bool(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\.kepub(\.epub)?)?",
                             path.name, re.I)) or path.name.lower().endswith(".kepub")


def decrypt(db_path: Path, ids: list[str], book: Path, out: Path) -> dict:
    if not ids:
        raise KoboError("No Kobo MAC address / serial configured on the Keys page")
    c, tmp = _open_db(db_path)
    try:
        vol = find_volume(c, book)
        if not vol:
            raise KoboError("This book is not in the uploaded Kobo database (re-upload a newer Kobo.sqlite)")
        info = book_info(c, vol)
        enc = {r[0]: base64.b64decode(r[1]) for r in
               c.execute("SELECT elementid, elementkey FROM content_keys WHERE volumeid=?", (vol,))}
        keys = _userkeys(c, ids)
    finally:
        c.close()
        tmp.unlink(missing_ok=True)
    if not keys:
        raise KoboError("No user found in the Kobo database")

    zin = zipfile.ZipFile(book)
    mimes: dict[str, str] = {}
    try:
        ns = {"ocf": "urn:oasis:names:tc:opendocument:xmlns:container", "opf": "http://www.idpf.org/2007/opf"}
        opfpath = ET.fromstring(zin.read("META-INF/container.xml")).find(".//ocf:rootfile", ns).attrib["full-path"]
        base = re.sub(r"[^/]+$", "", opfpath)
        for item in ET.fromstring(zin.read(opfpath)).findall(".//opf:item", ns):
            href = item.attrib["href"]
            mimes[href if href.startswith("/") else base + href] = item.attrib.get("media-type", "")
    except (KeyError, ET.ParseError, AttributeError):
        pass

    for uk in keys:
        tmp_out = out.with_suffix(".tmp")
        try:
            with zipfile.ZipFile(tmp_out, "w", zipfile.ZIP_DEFLATED) as zout:
                names = zin.namelist()
                if "mimetype" in names:  # must be first and stored for valid EPUB
                    zout.writestr(zipfile.ZipInfo("mimetype"), zin.read("mimetype"), zipfile.ZIP_STORED)
                for name in names:
                    if name == "mimetype":
                        continue
                    data = zin.read(name)
                    if name in enc:
                        page_key = AES.new(uk, AES.MODE_ECB).decrypt(enc[name])
                        data = _unpad(AES.new(page_key, AES.MODE_ECB).decrypt(data))
                        _check(name, mimes.get(name, ""), data)
                    zout.writestr(name, data)
            shutil.move(tmp_out, out)
            return info
        except ValueError:
            tmp_out.unlink(missing_ok=True)
    raise KoboError("Decryption failed with every configured MAC/serial. Check the Kobo IDs on the Keys page.")
