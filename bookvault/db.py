# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""SQLite storage. One connection per thread, WAL mode."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any, Iterable

from .config import CONFIG

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    locale TEXT NOT NULL,
    auth_file TEXT NOT NULL,
    activation_bytes TEXT,
    created REAL NOT NULL,
    last_sync REAL,
    sync_error TEXT
);
CREATE TABLE IF NOT EXISTS library (
    account_id INTEGER NOT NULL,
    asin TEXT NOT NULL,
    title TEXT,
    subtitle TEXT,
    authors TEXT,
    narrators TEXT,
    series_title TEXT,
    series_seq TEXT,
    release_date TEXT,
    purchase_date TEXT,
    runtime_min INTEGER,
    cover_url TEXT,
    language TEXT,
    delivery_type TEXT,
    is_plus INTEGER DEFAULT 0,
    children TEXT,
    raw TEXT,
    first_seen REAL,
    backed_up_at REAL,
    backup_path TEXT,
    PRIMARY KEY (account_id, asin)
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    title TEXT,
    account_id INTEGER,
    asin TEXT,
    prefer TEXT NOT NULL DEFAULT 'any',
    payload TEXT NOT NULL,
    worker TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    progress REAL NOT NULL DEFAULT 0,
    message TEXT,
    cancel INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    started REAL,
    heartbeat REAL,
    finished REAL,
    result TEXT
);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status);
CREATE TABLE IF NOT EXISTS job_log (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    line TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS job_log_job ON job_log(job_id);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    job_id INTEGER,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    size INTEGER,
    sha256 TEXT,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS workers (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    last_seen REAL NOT NULL,
    current_job INTEGER,
    info TEXT
);
CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    title TEXT,
    outputs TEXT,
    job_id INTEGER,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS backups_key ON backups(kind, key);
"""

_local = threading.local()
_init_lock = threading.Lock()
_initialized = False


def conn() -> sqlite3.Connection:
    global _initialized
    c = getattr(_local, "conn", None)
    if c is None:
        c = sqlite3.connect(CONFIG.db_path, timeout=30, isolation_level=None,
                            check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA foreign_keys=ON")
        _local.conn = c
        with _init_lock:
            if not _initialized:
                c.executescript(SCHEMA)
                _initialized = True
    return c


def q(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    return conn().execute(sql, tuple(params)).fetchall()


def q1(sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
    return conn().execute(sql, tuple(params)).fetchone()


def ex(sql: str, params: Iterable[Any] = ()) -> int:
    cur = conn().execute(sql, tuple(params))
    return cur.lastrowid if cur.lastrowid else cur.rowcount


class tx:
    """BEGIN IMMEDIATE transaction context; serialises writers (used by claim)."""

    def __enter__(self):
        conn().execute("BEGIN IMMEDIATE")
        return conn()

    def __exit__(self, exc_type, *_):
        conn().execute("ROLLBACK" if exc_type else "COMMIT")
        return False


def dumps(v: Any) -> str:
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def loads(v: str | None, default: Any = None) -> Any:
    if not v:
        return default
    try:
        return json.loads(v)
    except ValueError:
        return default


def now() -> float:
    return time.time()
