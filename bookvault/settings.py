# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""User-editable preferences stored in the settings table."""
from __future__ import annotations

from typing import Any

from . import db

DEFAULTS: dict[str, Any] = {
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
    "nightly_sync": True,
    "nightly_sync_time": "03:00",
    "nightly_auto_download": False,   # queue new purchases after nightly sync
    "watch_folder": True,
    # routing: any | local | remote
    "route_audio_copy": "any",
    "route_audio_reencode": "remote",
    "route_ebook": "local",
    "remote_grace_seconds": 30,
    # notifications
    "discord_webhook": "",
    "notify_success": True,
    "notify_failure": True,
    # manual activation bytes for .aax uploads with no linked account
    "activation_bytes": "",
}


def get(key: str) -> Any:
    row = db.q1("SELECT value FROM settings WHERE key=?", (key,))
    if row is None:
        return DEFAULTS.get(key)
    return db.loads(row["value"], DEFAULTS.get(key))


def all_settings() -> dict[str, Any]:
    out = dict(DEFAULTS)
    for row in db.q("SELECT key, value FROM settings"):
        out[row["key"]] = db.loads(row["value"], DEFAULTS.get(row["key"]))
    return out


def set(key: str, value: Any) -> None:  # noqa: A001 - module-level setter
    db.ex("INSERT INTO settings(key, value) VALUES(?, ?) "
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, db.dumps(value)))


def coerce(key: str, raw: str | None) -> Any:
    """Convert a form string into the type of the default value."""
    default = DEFAULTS[key]
    if isinstance(default, bool):
        return raw in ("1", "on", "true", "yes")
    if isinstance(default, int):
        try:
            return int(raw or 0)
        except ValueError:
            return default
    return (raw or "").strip()
