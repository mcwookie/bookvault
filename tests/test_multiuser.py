# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Users, isolation between them, downloads, quotas, invites, Cloudflare Access,
and upgrading a single-user database."""
import html
import io
import json
import shutil
import sqlite3
import time
import zipfile
from pathlib import Path
from urllib.parse import unquote

import pytest

from bookvault import db, downloads, jobs, keys, settings, users
from bookvault.config import CONFIG
from bookvault.worker import runner

HAVE_FFMPEG = shutil.which("ffmpeg") is not None
ADMIN_PW = "admin-password-123"
BOB_PW = "bob-password-123"


@pytest.fixture()
def world():
    """Admin with a password plus a member 'bob'; everything undone afterwards."""
    from fastapi.testclient import TestClient
    from bookvault.web import app
    for t in ("files", "jobs", "backups", "job_log"):
        db.ex(f"DELETE FROM {t}")
    users.set_password(1, ADMIN_PW)
    bob = users.create("bob", "Bob@Example.com", "Bob", password=BOB_PW)
    with TestClient(app) as a, TestClient(app) as b:
        assert a.post("/login", data={"login": "admin", "password": ADMIN_PW}, follow_redirects=False).status_code == 303
        assert b.post("/login", data={"login": "bob@example.com", "password": BOB_PW},
                      follow_redirects=False).status_code == 303
        yield {"admin": a, "bob": b, "bob_id": bob, "app": app}
    for u in db.q("SELECT id FROM users WHERE id<>1"):
        users.delete(u["id"])
    db.ex("UPDATE users SET pw_hash=NULL, email=NULL, disabled=0 WHERE id=1")
    db.ex("DELETE FROM accounts")
    for t in ("files", "jobs", "backups", "job_log"):
        db.ex(f"DELETE FROM {t}")
    settings.set("user_quota_gb", 25)


def _ebook_upload(client, name="Some Book.epub", dest=""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("mimetype", "application/epub+zip")
        z.writestr("x.txt", name)  # unique content per name, so the sha256 differs
    buf.seek(0)
    return client.post("/api/upload", files=[("files", (name, buf))], data={"dest": dest})


def test_password_hashing():
    h = users.hash_password("correct horse battery")
    assert users.check_password("correct horse battery", h)
    assert not users.check_password("wrong", h)
    assert not users.check_password("x", None)
    with pytest.raises(users.UserError):
        users.validate_password("short")


def test_isolation_between_users(world):
    a, b, bob = world["admin"], world["bob"], world["bob_id"]
    # an Audible account and a job belonging to the admin
    acc = db.ex("INSERT INTO accounts(user_id, name, locale, auth_file, created) VALUES(1,'zz-admin-acct','us','/x',?)",
                (db.now(),))
    r = _ebook_upload(a, "Admin Book.epub", dest="library")
    admin_job = r.json()["created"][0]
    assert jobs.get(admin_job)["dest"] == "library"

    # bob asks for the library but members always get downloads
    r = _ebook_upload(b, "Bob Book.epub", dest="library")
    bob_job = r.json()["created"][0]
    assert jobs.get(bob_job)["user_id"] == bob and jobs.get(bob_job)["dest"] == "download"

    # bob sees only his job; the admin sees both, with owners
    assert [j["id"] for j in b.get("/api/jobs").json()] == [bob_job]
    rows = {j["id"]: j for j in a.get("/api/jobs").json()}
    assert set(rows) == {admin_job, bob_job} and rows[bob_job]["owner"] == "Bob" and not rows[bob_job]["mine"]

    # bob can't reach the admin's job, account, users page or server settings
    assert b.get(f"/jobs/{admin_job}").status_code == 404
    assert b.get(f"/api/jobs/{admin_job}/log").status_code == 404
    assert b.post(f"/api/jobs/{admin_job}/cancel", json={}).status_code == 404
    assert b.post(f"/api/library/{acc}/sync", json={}).status_code == 404
    assert b.post(f"/api/library/{acc}/queue", json={"asins": ["B0X"]}).status_code == 404
    assert b.get("/users").status_code == 403
    assert b.post("/settings", data={"_server": "1", "user_quota_gb": "999"}).status_code == 403
    assert b.post(f"/api/jobs/{bob_job}/prefer", json={"prefer": "local"}).status_code == 403
    assert "zz-admin-acct" not in b.get("/accounts").text and "zz-admin-acct" in a.get("/accounts").text
    # cross-site form posts are refused; same-origin ones are fine
    assert a.post("/users/create", data={"username": "mallory"}, headers={"Origin": "https://evil.example"}
                  ).status_code == 403 and not users.by_login("mallory")
    assert b.post("/api/jobs-clear", json={}, headers={"Origin": "http://testserver"}).status_code == 200
    # the dashboard doesn't show bob the workers
    assert b.get("/api/status").json()["workers"] == []

    # preferences are per user
    admin_ext = settings.get("audio_ext", 1)
    b.post("/settings", data={"audio_ext": "m4b" if admin_ext != "m4b" else "mp4", "default_dest": "library"})
    assert settings.get("audio_ext", bob) != admin_ext and settings.get("audio_ext", 1) == admin_ext
    # members can't choose the shared library as their destination
    assert db.q1("SELECT 1 FROM user_settings WHERE user_id=? AND key='default_dest'", (bob,)) is None

    # ebook keys are per user
    keys.add_kindle_key(1, "adminpc", json.dumps({"k": "v"}).encode())
    assert keys.dedrm_prefs(bob)["kindlekeys"] == {} and "adminpc" in keys.dedrm_prefs(1)["kindlekeys"]
    # the job spec carries the owner's keys and destination
    claim = jobs.claim("t-local", "local")
    while claim and claim["job"]["id"] != bob_job:
        jobs.fail(claim["job"]["id"], "skip")
        claim = jobs.claim("t-local", "local")
    assert claim["spec"]["dedrm"]["kindlekeys"] == {} and claim["spec"]["download"] == f"u{bob}/j{bob_job}"


@pytest.mark.skipif(not HAVE_FFMPEG, reason="ffmpeg not installed")
def test_download_flow(world, tmp_path):
    from tests.test_bookvault import _make_audio
    a, b, bob = world["admin"], world["bob"], world["bob_id"]
    shutil.rmtree(CONFIG.output_dir / "audiobooks", ignore_errors=True)  # left by earlier tests
    src = tmp_path / "Bob Listen-AAX_44_128.aaxc"
    _make_audio(src, 5)
    v = tmp_path / "Bob Listen-AAX_44_128.voucher"
    v.write_text(json.dumps({"content_license": {"asin": "B0BOB", "license_response": {"key": "k", "iv": "i"}}}))
    with open(src, "rb") as f1, open(v, "rb") as f2:
        r = b.post("/api/upload", files=[("files", (src.name, f1)), ("files", (v.name, f2))], data={"reencode": "no"})
    jid = r.json()["created"][0]
    claim = jobs.claim("t-local", "local")
    claim["spec"]["source"].pop("key")
    claim["spec"]["source"].pop("iv")
    runner.process(runner.LocalSource("t-local"), claim)
    job = jobs.get(jid)
    assert job["status"] == "done", jobs.logs(jid)
    root = downloads.job_dir(bob, jid)
    outs = job["result"]["outputs"]
    assert all((root / o).is_file() for o in outs)
    assert not (CONFIG.output_dir / outs[0]).exists()  # nothing landed in the shared library

    page = b.get("/downloads").text
    main = outs[0]
    assert html.escape(job["title"]) in page and f"/downloads/{jid}/file?path=" in page
    r = b.get(f"/downloads/{jid}/file", params={"path": main})
    assert r.status_code == 200 and r.content == (root / main).read_bytes()
    assert b.get(f"/downloads/{jid}/file", params={"path": "../../../config/bookvault.db"}).status_code == 404
    # admins can see the job, but not download someone else's files
    assert a.get(f"/jobs/{jid}").status_code == 200
    assert a.get(f"/downloads/{jid}/file", params={"path": main}).status_code == 404
    assert a.get(f"/downloads/{jid}/zip").status_code == 404

    r = b.get(f"/downloads/{jid}/zip")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        assert sorted(z.namelist()) == sorted(outs)
        assert z.read(main) == (root / main).read_bytes()
        assert z.testzip() is None
    assert jobs.get(jid)["downloaded_at"]

    # "clear finished" keeps jobs whose downloads are still waiting
    b.post("/api/jobs-clear", json={})
    assert jobs.get(jid)
    # delete: files gone, and since it was downloaded it still counts as backed up
    assert b.post(f"/api/downloads/{jid}/delete", json={}).json()["ok"]
    assert not root.exists() and jobs.get(jid)["expired"]
    assert db.q1("SELECT 1 FROM backups WHERE job_id=?", (jid,))
    assert b.get(f"/downloads/{jid}/file", params={"path": main}).status_code == 404


def test_expiry_and_quota(world):
    b, bob = world["bob"], world["bob_id"]
    jid = jobs.create("ebook", {}, user_id=bob, dest="download", title="Old")
    d = downloads.job_dir(bob, jid)
    d.mkdir(parents=True)
    (d / "Old.epub").write_bytes(b"x" * 4096)
    old = db.now() - 30 * 86400
    db.ex("UPDATE jobs SET status='done', finished=?, result=? WHERE id=?",
          (old, db.dumps({"outputs": ["Old.epub"]}), jid))
    db.ex("INSERT INTO backups(user_id, dest, kind, key, job_id, created) VALUES(?,?,?,?,?,?)",
          (bob, "download", "sha256", "abc", jid, old))
    assert downloads.usage(bob) == 4096

    # over quota: new work is refused, with a clear message
    db.ex("UPDATE users SET quota_gb=? WHERE id=?", (1e-6, bob))
    r = _ebook_upload(b, "Another.epub")
    assert r.status_code == 409 and "full" in r.json()["detail"]
    db.ex("UPDATE users SET quota_gb=NULL WHERE id=?", (bob,))
    # admins are never limited
    assert downloads.quota_bytes(users.get(1)) is None

    # expiry deletes the files; never downloaded -> no longer counts as backed up
    assert downloads.expire() == 1
    assert not d.exists() and jobs.get(jid)["expired"]
    assert db.q1("SELECT 1 FROM backups WHERE job_id=?", (jid,)) is None


def test_login_throttle_invite_and_disable(world):
    from fastapi.testclient import TestClient
    app, bob = world["app"], world["bob_id"]
    with TestClient(app) as c:
        for _ in range(users.FAIL_LIMIT):
            assert c.post("/login", data={"login": "bob", "password": "nope"}).status_code == 401
        # locked even with the right password
        assert c.post("/login", data={"login": "bob", "password": BOB_PW}).status_code == 429
        users.clear_failures("bob")

        token = users.new_invite(bob)
        assert c.get(f"/invite/{token}").status_code == 200
        assert c.post(f"/invite/{token}", data={"password": "short", "password2": "short"}).status_code == 400
        r = c.post(f"/invite/{token}", data={"password": "new-bob-pass-1", "password2": "new-bob-pass-1"},
                   follow_redirects=False)
        assert r.status_code == 303 and c.get("/api/jobs").status_code == 200
        assert c.get(f"/invite/{token}").status_code == 404  # one use only
        assert c.get("/invite/not-a-token").status_code == 404

    # resetting the password signed bob out of his old session
    assert world["bob"].get("/api/jobs").status_code == 401
    # disabling a user ends their sessions and blocks password login
    with TestClient(app) as c:
        c.post("/login", data={"login": "bob", "password": "new-bob-pass-1"})
        assert c.get("/api/jobs").status_code == 200
        users.update(bob, disabled=1)
        assert c.get("/api/jobs").status_code == 401
        assert c.post("/login", data={"login": "bob", "password": "new-bob-pass-1"}).status_code == 401
    # the last admin can't be removed or demoted
    with pytest.raises(users.UserError):
        users.update(1, is_admin=0)
    with pytest.raises(users.UserError):
        users.delete(1)


def test_admin_user_management(world):
    a = world["admin"]
    r = a.post("/users/create", data={"username": "Carol", "email": "carol@example.com"}, follow_redirects=False)
    assert r.status_code == 303 and "/invite/" in unquote(r.headers["location"])
    carol = users.by_login("carol")
    assert carol and not carol["is_admin"] and carol["pw_hash"] is None
    assert "already exists" in a.post("/users/create", data={"username": "carol"}).text
    a.post(f"/users/{carol['id']}/update", data={"email": "c2@example.com", "quota_gb": "5", "display_name": "C"})
    carol = users.get(carol["id"])
    assert carol["email"] == "c2@example.com" and carol["quota_gb"] == 5
    a.post(f"/users/{carol['id']}/delete")
    assert users.get(carol["id"]) is None


def _cf_token(priv, email, aud="test-aud", iss="https://myteam.cloudflareaccess.com", exp=300):
    import jwt
    now = int(time.time())
    return jwt.encode({"email": email, "aud": [aud], "iss": iss, "iat": now, "exp": now + exp}, priv,
                      algorithm="RS256", headers={"kid": "k1"})


def test_cloudflare_access(world, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from fastapi.testclient import TestClient
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(CONFIG, "cf_access_team", "myteam")
    monkeypatch.setattr(CONFIG, "cf_access_aud", "test-aud")
    monkeypatch.setattr(users.CloudflareAccess, "signing_key", lambda self, token: priv.public_key())
    users._cf.cache_clear()
    try:
        with TestClient(world["app"]) as c:
            h = {"Cf-Access-Jwt-Assertion": _cf_token(priv, "BOB@example.com")}
            r = c.get("/api/jobs", headers=h)
            assert r.status_code == 200
            # the session now carries bob, without a password
            assert c.get("/me").status_code == 200 and "Cloudflare Access" in c.get("/me", headers=h).text
            # an email nobody invited
            r = c.get("/", headers={"Cf-Access-Jwt-Assertion": _cf_token(priv, "stranger@example.com")},
                      follow_redirects=False)
            assert r.status_code == 403 and "hasn't been invited" in r.text
        with TestClient(world["app"]) as c:
            # wrong audience / issuer / expired tokens are ignored (fall back to password login)
            for tok in (_cf_token(priv, "bob@example.com", aud="other"),
                        _cf_token(priv, "bob@example.com", iss="https://evil.cloudflareaccess.com"),
                        _cf_token(priv, "bob@example.com", exp=-600)):
                assert c.get("/api/jobs", headers={"Cf-Access-Jwt-Assertion": tok}).status_code == 401
    finally:
        users._cf.cache_clear()


def test_migrate_single_user_db(tmp_path):
    """A database from before multi-user: columns added, account names unique per user, data kept."""
    c = sqlite3.connect(tmp_path / "old.db", isolation_level=None)
    c.row_factory = sqlite3.Row
    c.executescript("""
        CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, locale TEXT NOT NULL,
            auth_file TEXT NOT NULL, activation_bytes TEXT, created REAL NOT NULL, last_sync REAL, sync_error TEXT);
        CREATE TABLE jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued', title TEXT, account_id INTEGER, asin TEXT,
            prefer TEXT NOT NULL DEFAULT 'any', payload TEXT NOT NULL, worker TEXT,
            attempts INTEGER NOT NULL DEFAULT 0, progress REAL NOT NULL DEFAULT 0, message TEXT,
            cancel INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, started REAL, heartbeat REAL,
            finished REAL, result TEXT);
        CREATE TABLE backups (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT,
            outputs TEXT, job_id INTEGER, created REAL NOT NULL);
        INSERT INTO accounts(name, locale, auth_file, created) VALUES('brian', 'us', '/config/audible/brian.json', 1);
        INSERT INTO jobs(kind, status, payload, created) VALUES('audible', 'done', '{}', 1);
        INSERT INTO backups(kind, key, created) VALUES('audible', 'B0X', 1);
    """)
    c.executescript(db.SCHEMA)
    db._migrate(c)
    db._migrate(c)  # idempotent
    assert dict(c.execute("SELECT user_id, name, auth_file FROM accounts").fetchone()) == \
        {"user_id": 1, "name": "brian", "auth_file": "/config/audible/brian.json"}
    j = dict(c.execute("SELECT user_id, dest, expired FROM jobs").fetchone())
    assert j == {"user_id": 1, "dest": "library", "expired": 0}
    assert dict(c.execute("SELECT user_id, dest FROM backups").fetchone()) == {"user_id": 1, "dest": "library"}
    # another user may now use the same account name
    c.execute("INSERT INTO accounts(user_id, name, locale, auth_file, created) VALUES(2, 'brian', 'us', '/y', 1)")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO accounts(user_id, name, locale, auth_file, created) VALUES(2, 'brian', 'us', '/z', 1)")


def test_legacy_keys_and_settings_move_to_admin():
    legacy = CONFIG.keys_dir / "kindle"
    legacy.mkdir(parents=True, exist_ok=True)
    (legacy / "old.k4i").write_text("{}")
    db.ex("INSERT OR REPLACE INTO settings(key, value) VALUES('audio_ext', '\"m4b\"')")
    users.bootstrap()
    assert not legacy.exists() and (CONFIG.keys_dir / "u1" / "kindle" / "old.k4i").exists()
    assert settings.get("audio_ext", 1) == "m4b"
    assert db.q1("SELECT 1 FROM settings WHERE key='audio_ext'") is None
    db.ex("DELETE FROM user_settings WHERE user_id=1 AND key='audio_ext'")
    keys.delete(1, "kindle", "old")


# ---------------------------------------------------------------- encryption at rest

@pytest.fixture()
def enc(tmp_path, monkeypatch):
    """A key set and a throw-away /config (the DB connection stays the test DB)."""
    from bookvault import secretbox
    monkeypatch.setattr(CONFIG, "config_dir", tmp_path / "config")
    (tmp_path / "config").mkdir()
    monkeypatch.setattr(CONFIG, "encryption_key", "test-encryption-key-123")
    yield secretbox
    db.ex("DELETE FROM accounts")
    db.ex("DELETE FROM user_settings WHERE key='activation_bytes'")


def test_secretbox_roundtrip_and_wrong_key(enc, monkeypatch):
    p = CONFIG.config_dir / "x.bin"
    enc.write(p, b"secret stuff")
    raw = p.read_bytes()
    assert raw.startswith(enc.MAGIC) and b"secret stuff" not in raw
    assert (p.stat().st_mode & 0o777) == 0o600
    assert enc.read(p) == b"secret stuff"
    s = enc.enc_str("1a2b3c4d")
    assert s.startswith("enc1:") and enc.dec_str(s) == "1a2b3c4d" and enc.dec_str("plain") == "plain"
    enc.check_key()  # creates the check file
    monkeypatch.setattr(CONFIG, "encryption_key", "some-other-key-456")
    with pytest.raises(enc.SecretError):
        enc.read(p)
    with pytest.raises(enc.SecretError):
        enc.check_key()
    monkeypatch.setattr(CONFIG, "encryption_key", "")
    with pytest.raises(enc.SecretError):
        enc.check_key()


def test_credentials_encrypted_on_disk_and_migrated(enc):
    from bookvault import audible_svc
    # legacy plaintext credentials from before the key was set
    legacy_auth = CONFIG.audible_dir / "u1" / "brian.json"
    legacy_auth.parent.mkdir(parents=True)
    legacy_auth.write_text(json.dumps({"refresh_token": "Atnr|plain"}))
    lists = CONFIG.keys_dir / "u1" / "lists.json"
    lists.parent.mkdir(parents=True)
    lists.write_text(json.dumps({"kindle_serials": ["B0SERIAL123"]}))
    acc = db.ex("INSERT INTO accounts(user_id, name, locale, auth_file, activation_bytes, created) "
                "VALUES(1,'enc-test','us',?,'deadbeef',?)", (str(legacy_auth), db.now()))
    assert enc.migrate() == 3
    assert enc.migrate() == 0  # idempotent
    assert b"Atnr" not in legacy_auth.read_bytes() and b"B0SERIAL" not in lists.read_bytes()
    assert db.q1("SELECT activation_bytes FROM accounts WHERE id=?", (acc,))["activation_bytes"].startswith("enc1:")
    assert audible_svc.activation_bytes(acc) == "deadbeef"
    assert keys.lists(1)["kindle_serials"] == ["B0SERIAL123"]

    # new writes go straight to disk encrypted
    class FakeAuth:
        def to_dict(self):
            return {"refresh_token": "Atnr|new", "device_info": {"device_name": "Brian's 2nd iPhone"}}
    audible_svc.save_auth(acc, FakeAuth())
    assert b"Atnr" not in legacy_auth.read_bytes()
    assert json.loads(enc.read(legacy_auth))["refresh_token"] == "Atnr|new"
    keys.add_kindle_key(1, "pc", json.dumps({"DSN": "topsecret"}).encode())
    k4i = CONFIG.keys_dir / "u1" / "kindle" / "pc.k4i"
    assert b"topsecret" not in k4i.read_bytes() and keys.dedrm_prefs(1)["kindlekeys"]["pc"]["DSN"] == "topsecret"
    from bookvault import kobo_svc
    kid = kobo_svc._register(1, "enc-kobo", {"DeviceId": "d" * 64, "UserId": "u1", "AccessToken": "kobo-secret-token"})
    kfile = Path(kobo_svc.account(kid)["auth_file"])
    assert kfile.parent == CONFIG.kobo_dir / "u1"
    assert b"kobo-secret-token" not in kfile.read_bytes()
    assert kobo_svc.load_creds(kid)["AccessToken"] == "kobo-secret-token"
    kobo_svc.remove_account(kid)
    assert not kfile.exists()
    settings.set("activation_bytes", "cafebabe", 1)
    assert "cafebabe" not in db.q1("SELECT value FROM user_settings WHERE user_id=1 AND key='activation_bytes'")["value"]
    assert settings.get("activation_bytes", 1) == "cafebabe"


def test_delete_user_can_deregister(world, monkeypatch):
    from bookvault import audible_svc
    seen = []
    monkeypatch.setattr(audible_svc, "remove_account", lambda aid, deregister: seen.append((aid, deregister)))
    bob = world["bob_id"]
    acc = db.ex("INSERT INTO accounts(user_id, name, locale, auth_file, created) VALUES(?,'b','us','/x',?)",
                (bob, db.now()))
    world["admin"].post(f"/users/{bob}/delete", data={"deregister": "1"})
    assert seen == [(acc, True)] and users.get(bob) is None
