# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Process-level configuration, read from environment variables.

User-editable preferences live in the database (see settings.py); this module
only holds paths and secrets that must be known before the DB is opened.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Config:
    config_dir: Path
    data_dir: Path
    output_dir: Path
    watch_dir: Path
    work_dir: Path
    worker_token: str
    ui_password: str
    local_worker: bool
    local_concurrency: int
    host: str
    port: int

    @property
    def db_path(self) -> Path:
        return self.config_dir / "bookvault.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def keys_dir(self) -> Path:
        return self.config_dir / "keys"

    @property
    def audible_dir(self) -> Path:
        return self.config_dir / "audible"

    def secret_key(self) -> str:
        """Session-signing key, generated once and persisted."""
        p = self.config_dir / ".secret_key"
        if p.exists():
            return p.read_text().strip()
        key = secrets.token_urlsafe(48)
        p.write_text(key)
        p.chmod(0o600)
        return key

    def ensure_dirs(self) -> None:
        for d in (self.config_dir, self.data_dir, self.output_dir, self.watch_dir,
                  self.work_dir, self.uploads_dir, self.keys_dir, self.audible_dir):
            d.mkdir(parents=True, exist_ok=True)
        for d in (self.config_dir, self.keys_dir, self.audible_dir):
            try:
                d.chmod(0o700)
            except OSError:
                pass


def load() -> Config:
    return Config(
        config_dir=Path(os.environ.get("BV_CONFIG_DIR", "/config")),
        data_dir=Path(os.environ.get("BV_DATA_DIR", "/data")),
        output_dir=Path(os.environ.get("BV_OUTPUT_DIR", "/output")),
        watch_dir=Path(os.environ.get("BV_WATCH_DIR", "/watch")),
        work_dir=Path(os.environ.get("BV_WORK_DIR", "/work")),
        worker_token=os.environ.get("BV_WORKER_TOKEN", ""),
        ui_password=os.environ.get("BV_PASSWORD", ""),
        local_worker=_bool("BV_LOCAL_WORKER", True),
        local_concurrency=max(1, int(os.environ.get("BV_LOCAL_CONCURRENCY", "1"))),
        host=os.environ.get("BV_HOST", "0.0.0.0"),
        port=int(os.environ.get("BV_PORT", "8080")),
    )


CONFIG = load()
