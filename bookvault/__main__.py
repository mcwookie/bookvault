# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Entry point: `python -m bookvault serve` (default) or `python -m bookvault worker`."""
from __future__ import annotations

import logging
import os
import sys


def main() -> None:
    logging.basicConfig(level=os.environ.get("BV_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    mode = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("BV_MODE", "serve")
    if mode == "worker":
        from .worker.runner import main_remote
        main_remote()
    elif mode == "serve":
        import uvicorn
        from .config import CONFIG
        uvicorn.run("bookvault.web:app", host=CONFIG.host, port=CONFIG.port,
                    proxy_headers=True, forwarded_allow_ips="*", log_level="info")
    else:
        raise SystemExit(f"unknown mode {mode!r}: use 'serve' or 'worker'")


if __name__ == "__main__":
    main()
