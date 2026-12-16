# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Encryption at rest for credentials: Audible and Kobo auth files, ebook
keys, activation bytes.

The key comes from BV_ENCRYPTION_KEY (kept in .env, outside the /config
volume), so a copy of the volume or a backup of it is useless on its own.
This does NOT protect against whoever runs the server: the server must
decrypt these unattended (nightly sync, licence requests), so the operator
can too.

Format: b"BVENC1\\n" + 12-byte nonce + AES-256-GCM ciphertext + 16-byte tag.
Files without the header are legacy plaintext and are encrypted on startup.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
from pathlib import Path

from Crypto.Cipher import AES

from .config import CONFIG

log = logging.getLogger(__name__)

MAGIC = b"BVENC1\n"
STR_PREFIX = "enc1:"
CHECK_PLAIN = b"bookvault key check"


class SecretError(RuntimeError):
    pass


def _key() -> bytes | None:
    secret = CONFIG.encryption_key
    if not secret:
        return None
    if len(secret) < 16:
        raise SecretError("BV_ENCRYPTION_KEY must be at least 16 characters")
    return hashlib.sha256(b"bookvault-at-rest-v1\0" + secret.encode()).digest()


def enabled() -> bool:
    return _key() is not None


def is_encrypted(blob: bytes) -> bool:
    return blob.startswith(MAGIC)


def encrypt(data: bytes) -> bytes:
    k = _key()
    if k is None:
        return data
    nonce = os.urandom(12)
    c = AES.new(k, AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(data)
    return MAGIC + nonce + ct + tag


def decrypt(blob: bytes) -> bytes:
    if not is_encrypted(blob):
        return blob
    k = _key()
    if k is None:
        raise SecretError("This data is encrypted but BV_ENCRYPTION_KEY is not set")
    body = blob[len(MAGIC):]
    nonce, ct, tag = body[:12], body[12:-16], body[-16:]
    try:
        return AES.new(k, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
    except ValueError as e:
        raise SecretError("Could not decrypt: wrong BV_ENCRYPTION_KEY, or the data is damaged") from e


def write(path: Path, data: bytes) -> None:
    """Atomically write (encrypted when a key is set), readable only by us."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(encrypt(data))
    os.replace(tmp, path)


def read(path: Path) -> bytes:
    return decrypt(Path(path).read_bytes())


def enc_str(value: str | None) -> str | None:
    if not value or not enabled() or value.startswith(STR_PREFIX):
        return value
    return STR_PREFIX + base64.b64encode(encrypt(value.encode())).decode()


def dec_str(value: str | None) -> str | None:
    if not value or not value.startswith(STR_PREFIX):
        return value
    return decrypt(base64.b64decode(value[len(STR_PREFIX):])).decode()


# ---------------------------------------------------------------- startup

def check_key() -> None:
    """Fail fast on a missing or wrong key instead of failing every job."""
    p = CONFIG.config_dir / ".key_check"
    if p.exists():
        blob = p.read_bytes()
        if not is_encrypted(blob):
            if enabled():
                write(p, CHECK_PLAIN)
            return
        if not enabled():
            raise SecretError("Credentials in /config are encrypted, but BV_ENCRYPTION_KEY is not set. "
                            "Put the original key back in .env.")
        if decrypt(blob) != CHECK_PLAIN:
            raise SecretError("BV_ENCRYPTION_KEY does not match the key the credentials were encrypted with")
    elif enabled():
        write(p, CHECK_PLAIN)


def _secret_files() -> list[Path]:
    out = [p for d in (CONFIG.audible_dir, CONFIG.kobo_dir) for p in d.rglob("*.json") if p.is_file()]
    for p in CONFIG.keys_dir.rglob("*"):
        if p.is_file() and p.parent != CONFIG.keys_dir:
            out.append(p)
    return out


def migrate() -> int:
    """Encrypt credentials still stored in plaintext (first start with a key)."""
    if not enabled():
        return 0
    from . import db
    n = 0
    for p in _secret_files():
        blob = p.read_bytes()
        if not is_encrypted(blob):
            write(p, blob)
            n += 1
    for r in db.q("SELECT id, activation_bytes FROM accounts WHERE activation_bytes IS NOT NULL"):
        if not r["activation_bytes"].startswith(STR_PREFIX):
            db.ex("UPDATE accounts SET activation_bytes=? WHERE id=?", (enc_str(r["activation_bytes"]), r["id"]))
            n += 1
    for r in db.q("SELECT user_id, value FROM user_settings WHERE key='activation_bytes'"):
        v = db.loads(r["value"], "")
        if v and not v.startswith(STR_PREFIX):
            db.ex("UPDATE user_settings SET value=? WHERE user_id=? AND key='activation_bytes'",
                  (db.dumps(enc_str(v)), r["user_id"]))
            n += 1
    if n:
        log.info("encrypted %d stored credential(s)", n)
    return n
