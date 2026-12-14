# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Discord webhook notifications."""
from __future__ import annotations

import logging
import threading

import httpx

from . import settings

log = logging.getLogger(__name__)


def send(content: str) -> None:
    url = settings.get("discord_webhook")
    if not url:
        return

    def _post():
        try:
            httpx.post(url, json={"content": content[:1900], "username": "BookVault"}, timeout=15)
        except httpx.HTTPError as e:
            log.warning("discord notify failed: %s", e)

    threading.Thread(target=_post, daemon=True).start()


def job_finished(job_id: int, ok: bool) -> None:
    from . import jobs
    job = jobs.get(job_id)
    if not job:
        return
    if ok and settings.get("notify_success"):
        outs = (job.get("result") or {}).get("outputs", [])
        send(f"✅ **{job['title'] or job['kind']}** backed up" + (f"\n`{outs[0]}`" if outs else ""))
    elif not ok and settings.get("notify_failure"):
        send(f"❌ **{job['title'] or job['kind']}** failed: {job.get('message') or ''}")
