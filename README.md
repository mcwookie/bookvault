# BookVault

A self-hosted web app for backing up ebooks and audiobooks you've **bought**: it removes the DRM and saves standard files.

- **Ebooks** (Kindle, Adobe ADEPT, LCP) → EPUB (PDFs stay PDF), using Calibre with the DeDRM and KFX Input plugins. Adobe `.acsm` files are downloaded by BookVault itself, without Adobe Digital Editions.
- **Kobo** → EPUB, straight from your Kobo account: sign in with an activation code, pick books, done.
- **Audiobooks** (Audible AAX/AAXC) → MP4/M4B with chapters, cover and tags. This is a Python port of `audible-convert.sh`.

Everything runs in one Docker image. The server runs the web UI, the job queue and a built-in worker. A faster machine can run the same image as a **remote worker** that pulls jobs from the server.

It's **multi-user**: invite family and friends so they can back up their own purchases. Each person has their own Audible accounts, ebook keys and preferences, and gets their finished books as **downloads** instead of having them land in your libraries.

> For personal backups of content you own. Keep the instance private: LAN only, passwords, or behind Cloudflare Access, and only invite people you trust. `/config` holds everyone's Audible device credentials and ebook keys.

## Features

- **Users**: an admin invites people with a one-time link to set a password, or just by email when Cloudflare Access is in front. Each user only ever sees their own accounts, keys, jobs and downloads.
- **Two destinations**: *shared library* (written into `/output`, e.g. straight into Audiobookshelf; admins only) or *Downloads* (kept on the server for a set number of days, default 14, then deleted; download single files or the whole book as a .zip). Admins pick per backup, with a default in their preferences. Everyone else always gets downloads.
- **Per-user download space limit** (default 25 GB, overridable per person). New backups are refused while someone is over it.
- **Audible library browser**: link an account through Amazon's own sign-in page (BookVault never sees your password), sync the library, and filter by *not backed up*, *backed up* or *Plus catalog*. Select titles and back them up.
- **Plus-catalog titles** are flagged and skipped by auto-backup. Titles Audible lists as "multi-part" are downloaded as one complete file, as Audible now delivers them.
- **Kobo library browser**: sign in the way a Kobo e-reader does (enter a code at kobo.com/activate; BookVault never sees your password), sync the library, select books and back them up. No Kobo desktop database, MAC address or file uploads needed.
- **File uploads**: `.aaxc` + `.voucher` (audible-cli/Libation), `.aax` (uses your account's activation bytes), Kindle files (`.azw`/`.azw3`/`.kfx`, or a zipped Kindle for PC book folder), Adobe `.acsm` files or EPUB/PDF. Files are grouped into books automatically.
- **Lossless by default**: audio is stream-copied (fast, no quality loss). Re-encoding to AAC (what `audible-convert.sh` did) is a per-job or default option.
- **Output layout for Audiobookshelf**: `audiobooks/Author/Series/01 - Title/Title.m4b`, plus `cover.jpg`, `metadata.json`, `desc.txt` and `reader.txt`. Ebooks go to `ebooks/Author/Title.epub`. Both templates are configurable.
- **Optional extras**: keep the encrypted Audible original plus its key, and/or the DRM-free AZW3/KFX next to the EPUB (useful for fixed-layout books).
- **Nightly library sync** (Audible and Kobo), optionally backing up new purchases automatically.
- **Watch folder**: files dropped into `/watch` are processed automatically.
- **Duplicate detection** by ASIN and file hash. Re-running a backup has to be done on purpose.
- **Job queue** with live progress, per-job logs, cancel/retry, stale-job recovery and Discord notifications.
- **Remote workers** with routing per job type and automatic fallback to the built-in worker.

## Quick start (server)

```bash
cp example.env .env           # set BV_PASSWORD; set BV_WORKER_TOKEN if you'll use remote workers
vi .env
docker compose up -d --build  # UI on http://<host>:8095
```

Volumes (all overridable in `.env`):

| Path | What |
|---|---|
| `/config` | SQLite DB, Audible auth files, ebook keys. **Secrets**: include in backups, never in git. |
| `/data` | uploaded files waiting to be processed, and other users' finished books waiting to be downloaded (`/data/downloads`) |
| `/watch` | drop folder |
| `/output` | the shared library: finished books for admins. Point `BV_OUTPUT_PATH` at the NAS share. |
| `/work` | scratch space |

The container runs as uid/gid 1000 by default. Set `BV_PUID`/`BV_PGID` in `.env` (they're build args) to match the owner of your output folders, then `docker compose build`. Keep `/config` on local disk or a Docker volume rather than NFS, because SQLite doesn't work reliably over NFS. To add host-specific mounts, such as separate audiobook and ebook libraries, use a `docker-compose.override.yml` (git-ignored):

```yaml
services:
  bookvault:
    volumes:
      - /path/to/audiobookshelf/audiobooks:/output/audiobooks
      - /path/to/grimmory/bookdrop:/output/ebooks
```

## Users and sign-in

On first start BookVault creates an admin called **admin** with the password from `BV_PASSWORD`. Sign in with username `admin`. After that, the password lives in the database: change it on your account page (your name, top right). `BV_PASSWORD` is not read again.

**Users** (admins only): add someone with a username and, if they'll use Cloudflare, their email. BookVault shows a one-time **invite link** (valid 7 days) for them to set a password. The same button later makes a password-reset link. You can also disable or delete users, make them admins, and change their download space limit. Deleting a user removes their Audible accounts, keys, jobs and waiting downloads from BookVault. It doesn't deregister their Audible device, and doesn't touch anything already in the shared libraries.

What admins see: everyone's job titles and status on the Jobs page (so you can tell what the workers are doing), but not other people's Audible accounts, keys, downloads or preferences.

Passwords are hashed with scrypt. Eight wrong passwords for the same username lock it for 15 minutes. Changing a password or disabling a user signs out their other sessions.

### Who can see what

The app never shows anyone's Audible or Kobo credentials or ebook keys, to other users or to admins. **Whoever runs the server can read them**, though: BookVault has to use them unattended (nightly sync, licence requests), so it can always decrypt them. Only invite people who are OK with that. Anyone can cut BookVault off by deregistering its device in Amazon's *Manage Your Content and Devices → Devices*; the Accounts page shows the device name. When you delete a user you can deregister their devices too.

Set `BV_ENCRYPTION_KEY` (any random string, 16+ characters) to encrypt Audible and Kobo sign-ins, ebook keys and activation bytes on disk (AES-256-GCM). The key lives in `.env`, not in `/config`, so a copy of the config volume or its backup can't be read on its own. Existing plaintext files are encrypted on the next start. Keep a copy of the key: without it the stored credentials are lost (re-link the accounts and re-upload the keys). Starting with a wrong or missing key refuses to run instead of failing every job.

An imported audible-cli auth file shares its device with audible-cli, so deregistering it also logs out that audible-cli.

### Cloudflare Access

To put BookVault on the internet, run it behind a Cloudflare Tunnel with an Access application in front, then set in `.env`:

```bash
BV_CF_ACCESS_TEAM=myteam        # <myteam>.cloudflareaccess.com
BV_CF_ACCESS_AUD=<the Access application's AUD tag>
BV_ADMIN_EMAIL=you@example.com  # or set your email on the Users page
```

BookVault then checks the signed token Cloudflare adds to every request (signature, audience, issuer, expiry) and signs the person in as the user with that email. They need no BookVault password. Someone whose email isn't a BookVault user sees "not invited". Your Access policy decides who reaches the page at all: either list each person's email there too, or allow a wider group (e.g. anyone who completes a one-time email code) and let BookVault's user list do the rest.

On the LAN address (no Cloudflare in front) people sign in with their password as before. Members who only use the internet address don't need one.

**Upload limit**: Cloudflare's free plan caps a single request at 100 MB, so large `.aax` uploads fail through the tunnel. Ebooks and linked Audible libraries aren't affected, because the server downloads audiobooks from Audible itself.

## Remote worker (e.g. linuxdesktop2)

1. On the server, set `BV_WORKER_TOKEN` in `.env` and restart.
2. On the worker machine, create `worker.env`:

   ```bash
   BV_SERVER=http://<server-ip>:8095
   BV_WORKER_TOKEN=<same token>
   BV_WORKER_NAME=linuxdesktop2
   BV_CONCURRENCY=2
   # optional: write results straight to the same NAS share instead of uploading them
   # BV_WORKER_OUTPUT_DIR=/output
   # BV_OUTPUT_PATH=/mnt/nas/books
   ```

3. Start it:

   ```bash
   docker compose -f docker-compose.worker.yml --env-file worker.env up -d --build
   ```

The worker connects out to the server, so it needs no open ports. It never sees your Audible credentials: the server requests each licence and hands the worker only that title's download URL and content key. Download-destination results are always uploaded back to the server (`BV_WORKER_OUTPUT_DIR` only applies to the shared library).

**Routing** (Settings → Workers), per job type: *any worker*, *this server only*, or *prefer remote*. A "prefer remote" job falls back to the built-in worker straight away if no remote worker is online, or once it has waited longer than the grace period (default 30 s). A job whose worker stops sending heartbeats (desktop asleep, container restarted) goes back into the queue after 5 minutes, up to 3 attempts.

## Linking Audible

**Accounts → Link an account**:
1. Open the Amazon sign-in link and sign in in your own browser.
2. Amazon ends on a "page not found" page. Copy that page's full URL and paste it back into BookVault.

This registers BookVault as a device on your Audible account. Removing the account can optionally deregister that device.

If you already use audible-cli, you can **import its auth file** (`~/.audible/audible.json`) instead.

## Signing in to Kobo

**Accounts → Kobo → Get activation code**:
1. BookVault registers itself as a Kobo device and shows a code.
2. Open <https://www.kobo.com/activate>, sign in to Kobo if asked, and enter the code.
3. The page finishes by itself. Open **Kobo library**, sync, select books and click **Back up selected**.

The sign-in (device id, user id and tokens) is stored per user, encrypted with `BV_ENCRYPTION_KEY`, in `/config/kobo/u<user id>/`. The server downloads each book and unwraps its keys itself, so remote workers only ever get that one book's decryption keys, never the Kobo sign-in. Removing the account deletes the stored sign-in.

Not supported yet: Kobo audiobooks, books Kobo only offers with Adobe DRM (download those with Adobe Digital Editions and upload the EPUB with your Adobe key), and archived books (restore them on kobo.com first, then sync).

## Ebook keys

Keys come from your own devices, extracted with DeDRM's scripts, and are uploaded on the **Ebook keys** page.

| Store | What to provide |
|---|---|
| Kindle for PC/Mac | `kindlekey.k4i` from DeDRM's `kindlekey.py`, run on the machine with Kindle for PC. Newer Kindle for PC versions use DRM that DeDRM can't remove; use an older version kept from auto-updating. |
| E-ink Kindle | The device serial number (older firmware only). Amazon removed "Download & Transfer via USB" in Feb 2025. |
| Adobe `.acsm` (Google Play, some Kobo titles, eBooks.com, …) | An **Adobe authorization**, created on the Keys page. See below. |
| Adobe EPUB/PDF already downloaded with Digital Editions | `adobekey.der` from DeDRM's `adobekey.py`. |

Kobo books need no keys; see *Signing in to Kobo*.

If a book still has DRM after import, the job fails with a "no matching key" message rather than saving a locked file.

### Adobe `.acsm` files

Many stores sell EPUB/PDF books as a small `.acsm` file. Normally Adobe Digital Editions (now run by ByteBooks) opens it and downloads the protected book. BookVault does this itself with [DeDRM's companion DeACSM](https://github.com/Leseratte10/acsm-calibre-plugin), so you can just upload the `.acsm`.

On **Ebook keys → Adobe authorization**, each user creates one authorization, either way:

- **Signed in with a ByteBooks / Adobe ID.** Use this if you already use Digital Editions: `.acsm` files you've already opened there still work. It uses one of that ID's device activations. The password goes to the activation server once and isn't stored.
- **Anonymous.** Nothing to enter, but each `.acsm` can only be downloaded by one authorization, so books already opened in Digital Editions won't work. Upload those as EPUB/PDF with that computer's `adobekey.der` instead.

The authorization is stored per user and encrypted like the other keys, and its decryption key appears in the Adobe key list. The download from the store always runs on the server when the job starts, so remote workers never see the authorization. Removing it only deletes it from BookVault: Adobe has no way to deregister an authorization.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q   # the calibre test is skipped outside the image
# full suite inside the image:
docker build -t bookvault:dev .
docker run --rm -u 0 -v "$PWD/tests:/app/tests:ro" --entrypoint sh bookvault:dev \
  -c 'pip install -q pytest && cd /app && python -m pytest -q -p no:cacheprovider tests'
```

Layout:
- `bookvault/web.py`: UI and APIs
- `users.py`: users, passwords, invites, Cloudflare Access
- `downloads.py`: per-user download folders, quotas, expiry, zip streaming
- `jobs.py`: queue, claiming and routing
- `specs.py`: builds each job's spec at claim time
- `audible_svc.py`: login, library sync, licences
- `adobe.py`: Adobe authorizations and `.acsm` fulfillment (DeACSM is vendored in `vendor/deacsm`)
- `kobo_svc.py`: Kobo activation-code sign-in, library sync, downloads
- `intake.py`: uploads and library selections → jobs
- `scheduler.py`: nightly sync, watch folder, stale-job reaper
- `worker/`: `runner.py` (local and remote worker loop), `audio.py`, `ebook.py`, `kobo.py`

Pinned components (Dockerfile build args):
- Calibre `9.20.0`
- DeDRM, from noDRM master at commit `7379b45` (its last tagged release predates current Calibre)
- KFX Input, latest from the Calibre plugin index
- `audible==0.13.1`
- DeACSM (vendored in `bookvault/vendor/deacsm`), from acsm-calibre-plugin commit `b4441b5` (after 0.1.1, which moved to ByteBooks' servers)

## Known limits

- **Kindle** works only with files you can still obtain; see the keys table above.
- **Audible titles delivered only with Widevine DRM** (some Dolby Atmos/spatial editions) aren't supported; those jobs fail with a clear message.
- **ACSM files** depend on ByteBooks' activation server and each store's fulfilment server accepting DeACSM. If they ever stop, upload the EPUB/PDF from Digital Editions with your `adobekey.der` instead. ACSM fulfilment is tested only against faked servers so far.
- **Kindle KFX** has only been tested with synthetic data. Real-world keys haven't been exercised yet.
- **Kobo** sign-in, sync and decryption are tested against a simulated Kobo store that follows kobodl's protocol; a real account hasn't been exercised yet.

## License

BookVault is licensed under the **GNU Affero General Public License v3.0 or later**; see [LICENSE](LICENSE). It must be AGPL because it imports the AGPL-3.0 `audible` library.

- `bookvault/worker/audio.py` is ported from [audible-convert.sh](https://github.com/jvanbruegge/nix-config/blob/master/scripts/audible-convert.sh) (MIT, © 2021 Jan van Brügge).
- `bookvault/kobo_svc.py` and `bookvault/worker/kobo.py` follow the Kobo store protocol as implemented by [kobodl](https://github.com/subdavis/kobo-book-downloader) (Unlicense).

Calibre, DeDRM, KFX Input and FFmpeg run as separate GPL programs inside the image. If you publish a built image, you also take on the obligation to provide their source. Details and full notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
