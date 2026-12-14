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
    from . import users
    owner = users.get(job.get("user_id"))
    if owner and not owner["is_admin"] and not settings.get("notify_other_users"):
        return
    who = "" if not owner or owner["is_admin"] else f" (for {users.label(owner)})"
    if ok and settings.get("notify_success"):
        outs = (job.get("result") or {}).get("outputs", [])
        where = "ready to download" if job.get("dest") == "download" else "backed up"
        send(f"✅ **{job['title'] or job['kind']}** {where}{who}"
             + (f"\n`{outs[0]}`" if outs and job.get("dest") != "download" else ""))
    elif not ok and settings.get("notify_failure"):
        send(f"❌ **{job['title'] or job['kind']}** failed{who}: {job.get('message') or ''}")
