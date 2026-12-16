# Third-party notices

BookVault is licensed under the GNU Affero General Public License v3.0 or
later (see `LICENSE`). It includes code derived from, and runs, the
third-party works listed below.

## Code derived from other projects

### audible-convert.sh (MIT)

`bookvault/worker/audio.py` is a Python port of `scripts/audible-convert.sh`
from <https://github.com/jvanbruegge/nix-config>. It follows the script's
decryption, chapter-flattening, tagging and ffmpeg muxing approach.

```
MIT License

Copyright (c) 2021 Jan van Brügge

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### kobodl (Unlicense)

`bookvault/kobo_svc.py` (activation-code sign-in, library sync, downloads)
and `bookvault/worker/kobo.py` (KDRM decryption) follow the Kobo store
protocol as implemented by kobodl
(<https://github.com/subdavis/kobo-book-downloader>), which is released
into the public domain under the Unlicense. kobodl's own decryption is in
turn based on obok.py by Physisticated. BookVault's code is a fresh
implementation and is licensed under the AGPL-3.0.

### DeACSM / acsm-calibre-plugin (GPL-3.0-or-later)

`bookvault/vendor/deacsm/` contains `libadobe.py`, `libadobeAccount.py`,
`libadobeFulfill.py`, `libpdf.py` and `customRSA.py`, unchanged, from the ACSM
Input plugin (<https://github.com/Leseratte10/acsm-calibre-plugin>, commit
`b4441b5`), Copyright © 2021-2026 Leseratte10, licensed under the GNU General
Public License v3 or later (full text in `bookvault/vendor/deacsm/LICENSE`).
It is a Python port of libgourou (LGPL-3.0) by Grégory Soutadé. Combining it
with BookVault under the AGPL-3.0 is permitted by section 13 of both licenses.

`bookvault/vendor/deacsm/customcrypto/` is derived from oscrypto and
asn1crypto by Will Bond, MIT licensed; its notice is in
`bookvault/vendor/deacsm/customcrypto/LICENSE`.

## Python libraries imported by BookVault

| Package | License |
|---|---|
| audible (mkb79/Audible) | AGPL-3.0-only |
| fastapi | MIT |
| starlette | BSD-3-Clause |
| uvicorn | BSD-3-Clause |
| httpx | BSD-3-Clause |
| jinja2 | BSD-3-Clause |
| itsdangerous | BSD-3-Clause |
| python-multipart | Apache-2.0 |
| pycryptodome | BSD-2-Clause / Public Domain |
| lxml | BSD-3-Clause |

The full license texts ship with each package in the image's virtualenv
(`/opt/venv/lib/python3*/site-packages/*.dist-info/`).

## Separate programs in the Docker image

BookVault runs these as separate programs. They are not linked into
BookVault, and their licenses do not change BookVault's.

| Program | License | Source |
|---|---|---|
| Calibre 9.20.0 | GPL-3.0 | <https://github.com/kovidgoyal/calibre> |
| DeDRM plugin (noDRM, commit 7379b45) | GPL-3.0 | <https://github.com/noDRM/DeDRM_tools> |
| KFX Input plugin | GPL-3.0 | <https://www.mobileread.com/forums/showthread.php?t=291290> |
| FFmpeg (Debian package) | GPL-2.0+ / LGPL-2.1+ | <https://ffmpeg.org>, Debian source packages |
| Debian base packages | various | `/usr/share/doc/*/copyright` in the image |

If you distribute a built image (for example by pushing it to a public
registry), you are distributing these GPL programs and must provide their
corresponding source or a written offer for it. Building the image yourself
from the `Dockerfile` does not distribute anything.
