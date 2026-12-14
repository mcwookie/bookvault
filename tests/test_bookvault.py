# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import zipfile
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from bookvault import db, intake, jobs, naming, settings
from bookvault.config import CONFIG
from bookvault.worker import audio, kobo, runner

HAVE_FFMPEG = shutil.which("ffmpeg") is not None
ADMIN = {"id": 1, "is_admin": 1}


# ---------------------------------------------------------------- naming

def test_render_with_and_without_series():
    t = "audiobooks/{author}/{series}/{series_seq_prefix}{title}"
    m = {"authors": ["Brandon Sanderson"], "title": "The Way of Kings", "series_title": "Stormlight", "series_seq": "1"}
    assert naming.render(t, m) == "audiobooks/Brandon Sanderson/Stormlight/01 - The Way of Kings"
    m2 = {"authors": ["A/B: C"], "title": "What? Now"}
    assert naming.render(t, m2) == "audiobooks/A_B_ C/What_ Now"


def test_safe_rel():
    assert naming.safe_rel("/a/./b.mp4") == "a/b.mp4"
    for bad in ["../x", "a/../../x", ""]:
        with pytest.raises(ValueError):
            naming.safe_rel(bad)


# ---------------------------------------------------------------- chapters / metadata

def test_flatten_and_ffmetadata_escaping():
    tree = [{"title": "Part 1", "start_offset_ms": 0, "length_ms": 1000,
             "chapters": [{"title": "Ch 1", "start_offset_ms": 1000, "length_ms": 2000}]},
            {"title": "Part 2", "start_offset_ms": 3000, "length_ms": 500}]
    flat = audio.flatten_chapters(tree)
    assert [c["title"] for c in flat] == ["Part 1", "Ch 1", "Part 2"]
    txt = audio.ffmetadata({"title": "A=B; C#", "authors": ["X"], "description": "line1\nline2"}, flat, None)
    assert "title=A\\=B\\; C\\#" in txt
    assert "description=line1\\\nline2" in txt
    assert txt.count("[CHAPTER]") == 3 and "START=1000\nEND=3000" in txt


# ---------------------------------------------------------------- kobo

def _pad(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def _make_kobo(tmp: Path, mac: str):
    userid = "user-123"
    vol = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    uk = bytes.fromhex(hashlib.sha256((hashlib.sha256(("88b3a2e13" + mac).encode()).hexdigest() + userid)
                                      .encode()).hexdigest()[32:])
    page_key = os.urandom(16)
    xhtml = b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body>Hello</body></html>'
    enc = AES.new(page_key, AES.MODE_ECB).encrypt(_pad(xhtml))
    ekey = base64.b64encode(AES.new(uk, AES.MODE_ECB).encrypt(page_key)).decode()
    book = tmp / vol
    with zipfile.ZipFile(book, "w") as z:
        z.writestr("mimetype", "application/epub+zip")
        z.writestr("META-INF/container.xml", '<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>')
        z.writestr("OEBPS/content.opf", '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf"><manifest><item id="c" href="ch1.xhtml" media-type="application/xhtml+xml"/></manifest></package>')
        z.writestr("OEBPS/ch1.xhtml", enc)
    dbp = tmp / "Kobo.sqlite"
    c = sqlite3.connect(dbp)
    c.executescript("CREATE TABLE user(UserID TEXT); CREATE TABLE content_keys(volumeid TEXT, elementid TEXT, elementkey TEXT);"
                    "CREATE TABLE content(ContentID TEXT, Title TEXT, Attribution TEXT, Series TEXT, SeriesNumber TEXT);")
    c.execute("INSERT INTO user VALUES(?)", (userid,))
    c.execute("INSERT INTO content_keys VALUES(?,?,?)", (vol, "OEBPS/ch1.xhtml", ekey))
    c.execute("INSERT INTO content VALUES(?,?,?,?,?)", (vol, "Kobo Test", "Jane Doe", None, None))
    c.commit()
    c.close()
    return book, dbp, xhtml


def test_kobo_decrypt_roundtrip(tmp_path):
    mac = "AA:BB:CC:DD:EE:FF"
    book, dbp, xhtml = _make_kobo(tmp_path, mac)
    assert kobo.is_kobo_candidate(book)
    out = tmp_path / "out.epub"
    with pytest.raises(kobo.KoboError):
        kobo.decrypt(dbp, ["11:22:33:44:55:66"], book, out)
    info = kobo.decrypt(dbp, ["11:22:33:44:55:66", mac], book, out)
    assert info["title"] == "Kobo Test" and info["authors"] == ["Jane Doe"]
    with zipfile.ZipFile(out) as z:
        assert z.namelist()[0] == "mimetype"
        assert z.read("OEBPS/ch1.xhtml") == xhtml


# ---------------------------------------------------------------- queue routing

def _clear_jobs():
    db.ex("DELETE FROM files")
    db.ex("DELETE FROM jobs")
    db.ex("DELETE FROM workers")
    db.ex("DELETE FROM backups")


def test_claim_routing_and_fallback():
    _clear_jobs()
    settings.set("remote_grace_seconds", 30)
    j_remote = jobs.create("noop", {}, user_id=1, prefer="remote")
    jobs.create("noop", {}, user_id=1, prefer="local")

    # remote worker online -> built-in worker must leave the remote job alone (within grace)
    jobs.touch_worker("desk", "remote")
    with db.tx() as c:
        rows = c.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY id").fetchall()
    assert not jobs._eligible(rows[0], "local", True, 30)
    assert jobs._eligible(rows[1], "local", True, 30)
    assert jobs._eligible(rows[0], "remote", True, 30)
    assert not jobs._eligible(rows[1], "remote", True, 30)
    # no remote online -> built-in worker falls back immediately
    assert jobs._eligible(rows[0], "local", False, 30)
    # waited past grace -> built-in worker takes it even with remote online
    db.ex("UPDATE jobs SET created=created-60 WHERE id=?", (j_remote,))
    with db.tx() as c:
        row = c.execute("SELECT * FROM jobs WHERE id=?", (j_remote,)).fetchone()
    assert jobs._eligible(row, "local", True, 30)
    _clear_jobs()


def test_stale_job_requeued():
    _clear_jobs()
    jid = jobs.create("noop", {}, user_id=1)
    db.ex("UPDATE jobs SET status='running', attempts=1, heartbeat=? WHERE id=?", (db.now() - 1000, jid))
    assert jobs.requeue_stale() == 1
    assert jobs.get(jid)["status"] == "queued"
    _clear_jobs()


# ---------------------------------------------------------------- audio pipeline

def _make_audio(path: Path, seconds=20):
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", f"sine=frequency=440:duration={seconds}",
                    "-metadata", "title=Embedded Title", "-metadata", "artist=Embedded Author",
                    "-c:a", "aac", "-b:a", "64k", "-f", "mp4", str(path)], check=True)


@pytest.mark.skipif(not HAVE_FFMPEG, reason="ffmpeg not installed")
@pytest.mark.parametrize("reencode", [False, True])
def test_audio_run_local(tmp_path, reencode):
    src = tmp_path / "book.m4a"
    _make_audio(src)
    cover = tmp_path / "c.jpg"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "color=c=red:s=300x300", "-frames:v", "1",
                    str(cover)], check=True)
    spec = {
        "kind": "audio", "source": {"type": "input", "input_id": 1},
        "inputs": [{"id": 1, "name": "book.m4a", "path": str(src), "url": ""}],
        "meta": {"asin": "B000TEST01", "title": "My Book", "authors": ["Ann Author"], "narrators": ["Ned Narrator"],
                 "series_title": "Saga", "series_seq": "2", "release_date": "2020-05-01", "description": "Desc",
                 "language": "english"},
        "chapters": {"chapters": [{"title": "Opening", "start_offset_ms": 0, "length_ms": 10000,
                                   "chapters": [{"title": "Inner", "start_offset_ms": 10000, "length_ms": 10000}]}]},
        "cover_url": None, "ext": "m4b", "reencode": reencode, "bitrate": "64k", "sidecars": True,
        "keep_original": False, "template": settings.DEFAULTS["audio_template"],
    }
    src_local = runner.LocalSource("test-local")
    work = tmp_path / "work"
    work.mkdir()

    class Quiet(runner.Ctx):
        def progress(self, *a, **k):
            pass

        def log(self, line):
            pass
    ctx = Quiet(src_local, {"id": 0}, work)
    # put the cover where the cover-download step would
    (work / "cover.jpg").write_bytes(cover.read_bytes())
    res = audio.run(spec, ctx)
    main = CONFIG.output_dir / res["outputs"][0]
    assert res["outputs"][0] == "audiobooks/Ann Author/Saga/02 - My Book/My Book.m4b"
    probe = audio.ffprobe(main, [])
    tags = {k.lower(): v for k, v in probe["format"]["tags"].items()}
    assert tags["title"] == "My Book" and tags["artist"] == "Ann Author" and tags["composer"] == "Ned Narrator"
    assert [c["tags"]["title"] for c in probe["chapters"]] == ["Opening", "Inner"]
    assert any(s.get("disposition", {}).get("attached_pic") for s in probe["streams"])
    assert abs(float(probe["format"]["duration"]) - 20) < 1
    side = json.loads((main.parent / "metadata.json").read_text())
    assert side["series"] == ["Saga #2"] and side["narrators"] == ["Ned Narrator"]
    shutil.rmtree(CONFIG.output_dir / "audiobooks")


# ---------------------------------------------------------------- end to end via worker API

@pytest.mark.skipif(not HAVE_FFMPEG, reason="ffmpeg not installed")
def test_remote_worker_end_to_end_with_upload(tmp_path):
    """Upload an .aax-like file, run it through the HTTP worker API with output upload."""
    from fastapi.testclient import TestClient
    from bookvault.web import app
    _clear_jobs()
    settings.set("activation_bytes", "", 1)
    src = tmp_path / "Some Book-AAX_44_128.aaxc"
    _make_audio(src, 10)
    voucher = tmp_path / "Some Book-AAX_44_128.voucher"
    # empty key/iv: our test file isn't encrypted, so pass decrypt args that ffmpeg ignores? no:
    # use a voucher and then strip the key in the spec via monkeypatching the decrypt args
    voucher.write_text(json.dumps({"content_license": {"asin": "B0NOTINLIB", "license_response": {"key": "k", "iv": "i"}}}))
    with TestClient(app) as client:
        with open(src, "rb") as a, open(voucher, "rb") as v:
            r = client.post("/api/upload", files=[("files", (src.name, a)), ("files", (voucher.name, v))],
                            data={"reencode": "no"})
        assert r.status_code == 200, r.text
        res = r.json()
        assert len(res["created"]) == 1, res
        jid = res["created"][0]
        assert jobs.get(jid)["kind"] == "audio_file"

        client.headers.update({"Authorization": "Bearer test-token", "X-Worker": "desk"})
        source = runner.HttpSource("http://testserver", "test-token", "desk", None, str(tmp_path / "rw"))
        source.http = client
        claim = source.claim()
        assert claim and claim["job"]["id"] == jid
        assert claim["spec"]["source"]["key"] == "k"
        claim["spec"]["source"].pop("key")  # test file is not encrypted
        claim["spec"]["source"].pop("iv")
        runner.process(source, claim)
        job = jobs.get(jid)
        assert job["status"] == "done", jobs.logs(jid)
        out = job["result"]["outputs"][0]
        assert out.endswith(".mp4") and (CONFIG.output_dir / out).exists()
        # duplicate upload is skipped
        with open(src, "rb") as a, open(voucher, "rb") as v:
            r = client.post("/api/upload", files=[("files", (src.name, a)), ("files", (voucher.name, v))])
        assert r.json()["created"] == [] and r.json()["skipped"]
        # bad token rejected
        assert client.post("/api/worker/claim", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401
    _clear_jobs()


def test_upload_grouping(tmp_path):
    _clear_jobs()
    batch = intake.new_batch_dir()
    names = ["B0ABC_EBOK.azw", "B0ABC_EBOK.azw.res", "B0ABC_EBOK.md", "other.epub", "notes.txt", "lone.voucher"]
    paths = []
    for n in names:
        p = batch / n
        p.write_bytes(os.urandom(64))
        paths.append(p)
    res = intake.queue_files(paths, user=ADMIN)
    assert len(res["created"]) == 2
    files = [sorted(f["name"] for f in jobs.inputs(j)) for j in res["created"]]
    assert ["B0ABC_EBOK.azw", "B0ABC_EBOK.azw.res", "B0ABC_EBOK.md"] in files
    assert {i["file"] for i in res["ignored"]} == {"notes.txt", "lone.voucher"}
    _clear_jobs()


# ---------------------------------------------------------------- ebook pipeline (needs calibre, i.e. in the image)

HAVE_CALIBRE = shutil.which("ebook-convert") is not None and Path("/opt/calibre-config").exists()


@pytest.mark.skipif(not HAVE_CALIBRE, reason="calibre not installed (run inside the Docker image)")
def test_ebook_mobi_to_epub_via_queue(tmp_path):
    from bookvault.worker import ebook
    _clear_jobs()
    txt = tmp_path / "book.txt"
    txt.write_text("Chapter 1\n\nIt was a dark and stormy night.\n" * 50)
    mobi = tmp_path / "Stormy.azw3"
    subprocess.run(["ebook-convert", str(txt), str(mobi), "--title", "Stormy Night", "--authors", "Edgar Writer"],
                   check=True, capture_output=True)
    batch = intake.new_batch_dir()
    up = batch / mobi.name
    shutil.copy(mobi, up)
    res = intake.queue_files([up], user=ADMIN)
    jid = res["created"][0]
    claim = jobs.claim("test-local", "local")
    assert claim["job"]["id"] == jid and claim["spec"]["kind"] == "ebook"
    assert "kindlekeys" in claim["spec"]["dedrm"]
    runner.process(runner.LocalSource("test-local"), claim)
    job = jobs.get(jid)
    assert job["status"] == "done", jobs.logs(jid)
    out = CONFIG.output_dir / job["result"]["outputs"][0]
    assert job["result"]["outputs"][0] == "ebooks/Edgar Writer/Stormy Night.epub"
    with zipfile.ZipFile(out) as z:
        assert "mimetype" in z.namelist()
    assert not ebook._epub_has_drm(out)
    log = " ".join(l["line"] for l in jobs.logs(jid))
    assert "AZW3" in log
    _clear_jobs()


def test_epub_drm_detection(tmp_path):
    from bookvault.worker import ebook
    def mk(name, enc_xml=None, rights=False):
        p = tmp_path / name
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("mimetype", "application/epub+zip")
            if enc_xml:
                z.writestr("META-INF/encryption.xml", enc_xml)
            if rights:
                z.writestr("META-INF/rights.xml", "<rights/>")
        return p
    font = '<encryption><EncryptedData><EncryptionMethod Algorithm="http://www.idpf.org/2008/embedding"/></EncryptedData></encryption>'
    adept = '<encryption><EncryptedData><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/></EncryptedData></encryption>'
    assert not ebook._epub_has_drm(mk("a.epub"))
    assert not ebook._epub_has_drm(mk("b.epub", font))
    assert ebook._epub_has_drm(mk("c.epub", adept))
    assert ebook._epub_has_drm(mk("d.epub", rights=True))


def test_audible_html_cleanup():
    from bookvault import audible_svc
    m = audible_svc.meta_from_product({"publisher_summary": "<p>First &amp; best.</p> <p>Second <b>para</b>.</p>",
                                       "copyright": "&#169;2019 X"}, "B0X")
    assert m["description"] == "First & best.\n\nSecond para."
    assert m["copyright"] == "©2019 X"
    assert "copyright=©2019 X" in audio.ffmetadata({"title": "t"}, [], "&#169;2019 X")
