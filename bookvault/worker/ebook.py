# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Ebook DRM removal + EPUB conversion.

Kindle / Adobe: import into a throw-away Calibre library with the DeDRM
and KFX Input plugins (DeDRM strips DRM on import), then ebook-convert to EPUB.
PDFs stay PDF. Adobe .acsm vouchers are fulfilled on the server (adobe.py)
before the job reaches a worker, so the worker gets the encrypted EPUB/PDF.
Kobo store books (run_kobo): fetched through the server and decrypted with
kobo.py using the per-book keys in the spec.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from .. import naming
from . import kobo
from .runner import Ctx

CALIBRE_BASE_CONFIG = Path(os.environ.get("BV_CALIBRE_CONFIG", "/opt/calibre-config"))
CALIBRE_BIN = Path(os.environ.get("BV_CALIBRE_BIN", "/opt/calibre"))

# Main-file preference when several files make up one book (e.g. Kindle for PC folders)
PRIORITY = [".kfx-zip", ".azw", ".azw3", ".azw8", ".kfx", ".mobi", ".prc", ".azw4", ".tpz", ".azw1",
            ".epub", ".kepub", ".pdf"]
FONT_OBFUSCATION = {"http://www.idpf.org/2008/embedding", "http://ns.adobe.com/pdf/enc#RC"}
SIDE_FILES = (".acsm", ".res", ".md", ".voucher", ".mbp", ".mbp1", ".apnx", ".phl", ".ea", ".sdr", ".yjf", ".yjr")


def _bin(name: str) -> str:
    p = CALIBRE_BIN / name
    return str(p) if p.exists() else name


def _calibre_env(work: Path) -> dict:
    cfg = work / "calibre-config"
    if CALIBRE_BASE_CONFIG.exists():
        shutil.copytree(CALIBRE_BASE_CONFIG, cfg, dirs_exist_ok=True)
    (cfg / "plugins").mkdir(parents=True, exist_ok=True)
    (work / "calibre-tmp").mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update(CALIBRE_CONFIG_DIRECTORY=str(cfg), CALIBRE_TEMP_DIR=str(work / "calibre-tmp"),
               QT_QPA_PLATFORM="offscreen", HOME=str(work), CALIBRE_USE_SYSTEM_THEME="0")
    return env


def _run(ctx: Ctx, cmd: list[str], env: dict, timeout: int = 1800) -> subprocess.CompletedProcess:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    ctx.procs.append(p)
    lines = []
    try:
        for line in p.stdout:
            line = line.rstrip()
            lines.append(line)
            if line and ("DeDRM" in line or "KFX" in line or "Error" in line or "error" in line
                         or "Added book" in line or "Output saved" in line):
                ctx.log(line[:500])
            ctx.progress()
        rc = p.wait(timeout=timeout)
    finally:
        ctx.procs.remove(p)
    return subprocess.CompletedProcess(cmd, rc, "\n".join(lines), "")


def _safe_extract(zf: zipfile.ZipFile, dest: Path) -> None:
    for m in zf.infolist():
        target = (dest / m.filename).resolve()
        if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
            raise ValueError(f"unsafe path in zip: {m.filename}")
    zf.extractall(dest)


def _gather(spec: dict, ctx: Ctx) -> list[Path]:
    """Put all input files side by side in one folder (KFX needs its siblings)."""
    book_dir = ctx.workdir / "book"
    book_dir.mkdir()
    files = []
    for entry in spec["inputs"]:
        src = ctx.input(entry)
        dest = book_dir / Path(entry["name"]).name
        if dest.exists():
            continue
        try:
            os.link(src, dest)
        except OSError:
            shutil.copyfile(src, dest)
        files.append(dest)
    # a single .zip upload = a zipped Kindle for PC book folder
    if len(files) == 1 and files[0].suffix.lower() == ".zip":
        z = files[0]
        with zipfile.ZipFile(z) as zf:
            _safe_extract(zf, book_dir / "unzipped")
        z.unlink()
        files = [p for p in (book_dir / "unzipped").rglob("*") if p.is_file()]
        # flatten so siblings share a directory
        flat = []
        for p in files:
            dest = book_dir / p.name
            if not dest.exists():
                shutil.move(p, dest)
                flat.append(dest)
        shutil.rmtree(book_dir / "unzipped", ignore_errors=True)
        files = flat
    return files


def _pick_main(files: list[Path]) -> Path:
    def rank(p: Path) -> int:
        name = p.name.lower()
        if kobo.is_kobo_candidate(p):
            return PRIORITY.index(".kepub")
        for i, ext in enumerate(PRIORITY):
            if name.endswith(ext):
                return i
        return 999 if name.endswith(SIDE_FILES) else 500
    files = sorted(files, key=rank)
    if not files or rank(files[0]) >= 500:
        raise ValueError("no ebook file recognised in this upload: " + ", ".join(p.name for p in files))
    return files[0]


def _epub_has_drm(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "META-INF/rights.xml" in names:
                return True
            if "META-INF/encryption.xml" in names:
                enc = z.read("META-INF/encryption.xml").decode("utf-8", "ignore")
                # font obfuscation is fine; any other encryption method means DRM
                algos = re.findall(r'EncryptionMethod[^>]*Algorithm="([^"]+)"', enc)
                return any(a not in FONT_OBFUSCATION for a in algos)
    except zipfile.BadZipFile:
        return True
    return False


def _pdf_has_drm(path: Path) -> bool:
    """Adobe ADEPT PDFs keep an EBX_HANDLER /Encrypt dictionary until DeDRM removes it."""
    with open(path, "rb") as f:
        data = f.read()
    return b"EBX_HANDLER" in data


def _is_lcp(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as z:
            return "META-INF/license.lcpl" in z.namelist()
    except zipfile.BadZipFile:
        return False


def _calibre_path(spec: dict, ctx: Ctx, main: Path) -> tuple[Path, Path | None, dict]:
    env = _calibre_env(ctx.workdir)
    (Path(env["CALIBRE_CONFIG_DIRECTORY"]) / "plugins" / "dedrm.json").write_text(json.dumps(spec["dedrm"]))
    lib = ctx.workdir / "library"
    lib.mkdir()
    ctx.progress(0.15, "removing DRM (calibre + DeDRM)", force=True)
    r = _run(ctx, [_bin("calibredb"), "add", "--with-library", str(lib), "--duplicates", str(main)], env)
    if r.returncode != 0 or "Added book ids" not in r.stdout:
        raise RuntimeError("calibre could not import the book:\n" + r.stdout[-1500:])
    r = _run(ctx, [_bin("calibredb"), "list", "--with-library", str(lib), "--for-machine",
                   "--fields", "title,authors,formats,series,series_index,pubdate,identifiers"], env)
    books = json.loads(r.stdout[r.stdout.index("["):]) if "[" in r.stdout else []
    if not books:
        raise RuntimeError("calibre library is empty after import")
    b = books[0]
    meta = {
        "title": b.get("title"),
        "authors": [a.strip() for a in re.split(r"\s*&\s*", b.get("authors") or "") if a.strip()],
        "series_title": b.get("series"),
        "series_seq": str(b.get("series_index")) if b.get("series") else None,
        "release_date": (b.get("pubdate") or "")[:10],
    }
    formats = [Path(f) for f in b.get("formats") or []]
    ctx.log("imported formats: " + ", ".join(f.suffix.lstrip(".").upper() for f in formats))
    original = formats[0] if formats else None
    epub = next((f for f in formats if f.suffix.lower() == ".epub"), None)
    pdf = next((f for f in formats if f.suffix.lower() == ".pdf"), None)
    if pdf and not epub:
        # keep PDFs as PDF: converting them to EPUB loses the page layout
        if _pdf_has_drm(pdf):
            raise RuntimeError("DRM is still present: DeDRM had no matching key for this Adobe PDF. "
                               "Add the right key (or an Adobe authorization) on the Keys page.")
        return pdf, None, meta
    if epub:
        if _epub_has_drm(epub):
            raise RuntimeError("DRM is still present: DeDRM had no matching key. Add the right key on the Keys page.")
        return epub, None, meta
    ctx.progress(0.45, "converting to EPUB", force=True)
    out = ctx.workdir / "out.epub"
    r = _run(ctx, [_bin("ebook-convert"), str(original), str(out)], env, timeout=3600)
    if r.returncode != 0 or not out.exists():
        tail = r.stdout[-2000:]
        if "DRM" in tail:
            raise RuntimeError("DRM is still present: DeDRM had no matching key (for Kindle: upload the "
                               "kindlekey .k4i from the PC that downloaded the book, or the e-ink serial).\n" + tail[-600:])
        raise RuntimeError("ebook-convert failed:\n" + tail)
    return out, original, meta


def run(spec: dict, ctx: Ctx) -> dict:
    files = _gather(spec, ctx)
    main = _pick_main(files)
    ctx.log(f"main file: {main.name} ({len(files)} file(s) uploaded)")
    if kobo.is_kobo_candidate(main) and not main.suffix:
        raise RuntimeError("This looks like a file from Kobo desktop. Kobo books now come straight from your "
                           "Kobo account: sign in on the Accounts page, then pick the books on Kobo library.")
    if main.suffix.lower() == ".epub" and _is_lcp(main):
        raise RuntimeError("This EPUB uses Readium LCP DRM, which can't be removed (no open-source tool "
                           "supports it). Read it in Thorium Reader, or ask the store for a DRM-free copy.")
    epub, original, meta = _calibre_path(spec, ctx, main)

    ctx.progress(0.9, "saving", force=True)
    rel = naming.render(spec["template"], meta)
    outputs = [ctx.output(rel + epub.suffix.lower(), epub)]
    if spec.get("keep_original") and original and original.suffix.lower() != ".epub":
        outputs.append(ctx.output(rel + original.suffix.lower(), original))
    shas = [e["sha256"] for e in spec["inputs"] if e.get("sha256")]
    ctx.progress(1.0, "done", force=True)
    return {"title": meta.get("title") or main.stem, "outputs": outputs, "backup_kind": "ebook",
            "backup_key": shas[0] if shas else rel, "input_sha256": shas}


def run_kobo(spec: dict, ctx: Ctx) -> dict:
    """A book from a signed-in Kobo library: download, decrypt, save."""
    meta = spec["meta"]
    ctx.progress(0.05, "downloading from Kobo", force=True)
    src = ctx.source.fetch_url(spec["book_url"], None, ctx.workdir / "book.kepub")
    ctx.log(f"downloaded {src.stat().st_size // 1024} KiB")
    epub = ctx.workdir / "out.epub"
    if spec.get("page_keys"):
        ctx.progress(0.6, "decrypting Kobo kepub", force=True)
        kobo.decrypt(src, epub, spec["page_keys"])
        ctx.log(f"Kobo decryption ok ({len(spec['page_keys'])} file(s))")
    else:
        shutil.copyfile(src, epub)
        ctx.log("book has no Kobo DRM")
    if _epub_has_drm(epub):
        raise RuntimeError("The Kobo file still has DRM after decryption (Adobe-protected?)")
    ctx.progress(0.9, "saving", force=True)
    rel = naming.render(spec["template"], meta)
    outputs = [ctx.output(rel + ".epub", epub)]
    ctx.progress(1.0, "done", force=True)
    return {"title": meta.get("title") or spec["product_id"], "outputs": outputs, "backup_kind": "kobo",
            "backup_key": spec["product_id"]}
