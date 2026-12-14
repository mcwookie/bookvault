# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Preferences.

USER_DEFAULTS are each user's own (conversion and naming choices, stored in
user_settings). SERVER_DEFAULTS are server-wide and only admins change them
(stored in settings).
"""
from __future__ import annotations

from typing import Any

from . import db, secretbox

SECRET_KEYS = {"activation_bytes"}  # stored encrypted

USER_DEFAULTS: dict[str, Any] = {
    # audiobooks
    "audio_ext": "mp4",               # mp4 | m4b
    "audio_reencode": False,          # False = stream copy (lossless, fast)
    "audio_bitrate": "128k",          # only used when re-encoding
    "audio_keep_original": False,     # keep encrypted aaxc + voucher
    "audio_sidecars": True,           # metadata.json / desc.txt / reader.txt / cover.jpg
    "audio_template": "audiobooks/{author}/{series}/{series_seq_prefix}{title}",
    "skip_plus_catalog": True,        # auto-sync ignores Plus catalog titles
    # ebooks
    "ebook_keep_original": False,     # keep DRM-free original format next to EPUB
    "ebook_template": "ebooks/{author}/{title}",
    # automation
    "nightly_auto_download": False,   # queue new purchases after nightly sync
    # where finished books go by default: library (admins only) | download
    "default_dest": "library",
    # manual activation bytes for .aax uploads with no linked account
    "activation_bytes": "",
}

SERVER_DEFAULTS: dict[str, Any] = {
    "nightly_sync": True,
    "nightly_sync_time": "03:00",
    "watch_folder": True,
    # routing: any | local | remote
    "route_audio_copy": "any",
    "route_audio_reencode": "remote",
    "route_ebook": "local",
    "remote_grace_seconds": 30,
    # downloads
    "download_retention_days": 14,
    "user_quota_gb": 25,              # per non-admin user; 0 = unlimited
    # notifications (Discord goes to the server owner)
    "discord_webhook": "",
    "notify_success": True,
    "notify_failure": True,
    "notify_other_users": False,      # also notify for other users' jobs
}

DEFAULTS: dict[str, Any] = {**USER_DEFAULTS, **SERVER_DEFAULTS}


def get(key: str, uid: int | None = None) -> Any:
    """A user's value (falling back to the default), or a server-wide value."""
    if key in USER_DEFAULTS:
        if uid is None:
            raise ValueError(f"{key} is a per-user setting; pass the user id")
        row = db.q1("SELECT value FROM user_settings WHERE user_id=? AND key=?", (uid, key))
    else:
        row = db.q1("SELECT value FROM settings WHERE key=?", (key,))
    if row is None:
        return DEFAULTS.get(key)
    v = db.loads(row["value"], DEFAULTS.get(key))
    return secretbox.dec_str(v) if key in SECRET_KEYS else v


def server_settings() -> dict[str, Any]:
    out = dict(SERVER_DEFAULTS)
    for row in db.q("SELECT key, value FROM settings"):
        if row["key"] in SERVER_DEFAULTS:
            out[row["key"]] = db.loads(row["value"], SERVER_DEFAULTS[row["key"]])
    return out


def user_settings(uid: int) -> dict[str, Any]:
    out = dict(USER_DEFAULTS)
    for row in db.q("SELECT key, value FROM user_settings WHERE user_id=?", (uid,)):
        if row["key"] in USER_DEFAULTS:
            v = db.loads(row["value"], USER_DEFAULTS[row["key"]])
            out[row["key"]] = secretbox.dec_str(v) if row["key"] in SECRET_KEYS else v
    return out


def set(key: str, value: Any, uid: int | None = None) -> None:  # noqa: A001 - module-level setter
    if key in SECRET_KEYS:
        value = secretbox.enc_str(value)
    if key in USER_DEFAULTS:
        if uid is None:
            raise ValueError(f"{key} is a per-user setting; pass the user id")
        db.ex("INSERT INTO user_settings(user_id, key, value) VALUES(?,?,?) "
              "ON CONFLICT(user_id, key) DO UPDATE SET value=excluded.value", (uid, key, db.dumps(value)))
    else:
        db.ex("INSERT INTO settings(key, value) VALUES(?, ?) "
              "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, db.dumps(value)))


def coerce(key: str, raw: str | None) -> Any:
    """Convert a form string into the type of the default value."""
    default = DEFAULTS[key]
    if isinstance(default, bool):
        return raw in ("1", "on", "true", "yes")
    if isinstance(default, (int, float)):
        try:
            v = float(raw or 0)
            return int(v) if isinstance(default, int) else v
        except ValueError:
            return default
    return (raw or "").strip()


def migrate_legacy() -> None:
    """Single-user installs kept user preferences in `settings`; they belong to user 1."""
    for row in db.q("SELECT key, value FROM settings"):
        if row["key"] in USER_DEFAULTS:
            db.ex("INSERT OR IGNORE INTO user_settings(user_id, key, value) VALUES(1,?,?)",
                  (row["key"], row["value"]))
            db.ex("DELETE FROM settings WHERE key=?", (row["key"],))
