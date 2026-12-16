# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
# Kobo's KDRM scheme as documented by kobodl (subdavis/kobo-book-downloader,
# Unlicense); see THIRD_PARTY_NOTICES.md.
"""Kobo kepub (KDRM) decryption for books downloaded from the Kobo store.

The server unwraps each file's content key with the account's device key
(kobo_svc.page_keys) and puts only those per-book keys in the job spec, so a
worker never sees the account's credentials.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import shutil
import zipfile
from pathlib import Path

from Crypto.Cipher import AES


class KoboError(Exception):
    pass


def device_key(device_id: str, user_id: str) -> bytes:
    """The key that wraps every content key for this (device, user)."""
    return binascii.a2b_hex(hashlib.sha256((device_id + user_id).encode()).hexdigest()[32:])


def unwrap_keys(device_id: str, user_id: str, content_keys: dict[str, str]) -> dict[str, str]:
    """{file name: base64 wrapped key} -> {file name: hex AES key}."""
    k = AES.new(device_key(device_id, user_id), AES.MODE_ECB)
    return {name: k.decrypt(base64.b64decode(v)).hex() for name, v in content_keys.items()}


def _unpad(b: bytes) -> bytes:
    n = b[-1] if b else 0
    if not 1 <= n <= 16 or b[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return b[:-n]


def is_kobo_candidate(path: Path) -> bool:
    """Kobo desktop stores kepubs as UUID-named files with no extension."""
    return bool(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\.kepub(\.epub)?)?",
                             path.name, re.I)) or path.name.lower().endswith(".kepub")


def decrypt(book: Path, out: Path, page_keys: dict[str, str]) -> None:
    """Write a DRM-free EPUB. page_keys: {file name in the zip: hex AES key}."""
    tmp = out.with_name(out.name + ".tmp")
    try:
        with zipfile.ZipFile(book) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
            names = zin.namelist()
            if "mimetype" in names:  # must be first and stored for a valid EPUB
                zout.writestr(zipfile.ZipInfo("mimetype"), zin.read("mimetype"), zipfile.ZIP_STORED)
            for name in names:
                if name == "mimetype":
                    continue
                data = zin.read(name)
                if name in page_keys:
                    try:
                        data = _unpad(AES.new(bytes.fromhex(page_keys[name]), AES.MODE_ECB).decrypt(data))
                    except ValueError as e:
                        raise KoboError(f"could not decrypt {name}: wrong key for this book") from e
                zout.writestr(name, data)
    except zipfile.BadZipFile as e:
        tmp.unlink(missing_ok=True)
        raise KoboError("the downloaded Kobo book is not a valid kepub") from e
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    shutil.move(tmp, out)
