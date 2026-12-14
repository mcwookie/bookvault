# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(tempfile.mkdtemp(prefix="bookvault-test-"))
for k, sub in [("BV_CONFIG_DIR", "config"), ("BV_DATA_DIR", "data"), ("BV_OUTPUT_DIR", "output"),
               ("BV_WATCH_DIR", "watch"), ("BV_WORK_DIR", "work")]:
    os.environ[k] = str(ROOT / sub)
os.environ["BV_LOCAL_WORKER"] = "false"
os.environ["BV_WORKER_TOKEN"] = "test-token"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bookvault.config import CONFIG  # noqa: E402

CONFIG.ensure_dirs()

from bookvault import users  # noqa: E402

users.bootstrap()  # admin = user 1, no password (open mode) unless a test sets one
