# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Kobo sign-in by activation code, library sync, and book backups, against a
simulated Kobo store (httpx.MockTransport)."""
import base64
import json
import os
import time
import zipfile
from io import BytesIO
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from Crypto.Cipher import AES

from bookvault import db, intake, jobs, kobo_svc, users
from bookvault.config import CONFIG
from bookvault.worker import kobo, runner

ADMIN = {"id": 1, "is_admin": 1}
XHTML = b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body>Hello Kobo</body></html>'
IMG = "https://cdn.kobo.com/book-images/{ImageId}/{Width}/{Height}/{Quality}/{IsGreyscale}/image.jpg"


def _pad(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


class FakeKobo:
    """Just enough of storeapi.kobo.com / auth.kobobooks.com / storedownloads."""

    def __init__(self):
        self.polls_until_done = 2
        self.expire_next = False
        self.calls: list[str] = []
        self.device_id = None
        self.page_key = os.urandom(16)
        self.token_n = 0

    def _tokens(self, **extra):
        self.token_n += 1
        return {"TokenType": "Bearer", "AccessToken": f"access-{self.token_n}",
                "RefreshToken": f"refresh-{self.token_n}", **extra}

    def kepub(self) -> bytes:
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("mimetype", "application/epub+zip")
            z.writestr("META-INF/container.xml", "<container/>")
            z.writestr("OEBPS/ch1.xhtml", AES.new(self.page_key, AES.MODE_ECB).encrypt(_pad(XHTML)))
        return buf.getvalue()

    def entitlements(self):
        def book(pid, title, **e):
            return {"NewEntitlement": {
                "BookEntitlement": {"Accessibility": "Full", "Created": f"2026-0{len(pid) % 9 + 1}-01", **e},
                "BookMetadata": {"RevisionId": pid, "Title": title, "CoverImageId": f"img-{pid}",
                                 "ContributorRoles": [{"Name": "Jane Doe", "Role": "Author"},
                                                      {"Name": "Ed Itor", "Role": "Editor"}],
                                 "Series": {"Name": "Test Saga", "Number": "2"},
                                 "Description": "<p>A <b>fine</b> book.</p>", "PublicationDate": "2020-05-06T00:00:00Z"}}}
        page1 = [book("book-1", "Kobo Test"), book("preview-1", "Just A Sample", Accessibility="Preview"),
                 book("refund-1", "Refunded", IsLocked=True), {"ChangedReadingState": {"x": 1}}]
        page2 = [book("archived-1", "Old One", IsRemoved=True),
                 {"NewEntitlement": {"AudiobookEntitlement": {"Accessibility": "Full"},
                                     "AudiobookMetadata": {"RevisionId": "audio-1", "Title": "Listen Up",
                                                           "ContributorRoles": [{"Name": "Nar Rator"}]}}}]
        return page1, page2

    def _authed(self, req):
        return req.headers.get("authorization", "").startswith("Bearer access-")

    def __call__(self, req: httpx.Request) -> httpx.Response:
        url = req.url
        path = url.path
        self.calls.append(f"{req.method} {url.host}{path}")
        if url.host == "storeapi.kobo.com" and path == "/v1/auth/device":
            body = json.loads(req.content)
            assert body["PlatformId"] == kobo_svc.PLATFORM_ID and len(body["DeviceId"]) == 64
            self.device_id = body["DeviceId"]
            return httpx.Response(200, json=self._tokens(**({"UserKey": "userkey-1"} if body.get("UserKey") else {})))
        if url.host == "storeapi.kobo.com" and path == "/v1/auth/refresh":
            assert json.loads(req.content)["RefreshToken"].startswith("refresh-")
            return httpx.Response(200, json=self._tokens())
        if url.host == "auth.kobobooks.com" and path == "/ActivateOnWeb":
            assert url.params["pwsdid"] == self.device_id
            return httpx.Response(200, text=(
                '<div data-poll-endpoint="/ActivateOnWeb/Check?id=abc&amp;t=1"></div>'
                '<img src="https://x/qrcodegenerator/generate?url=https%3A%2F%2Fkobo.com%2Factivate%3Fx%3D1%26code%3D246810">'))
        if url.host == "auth.kobobooks.com" and path == "/ActivateOnWeb/Check":
            assert req.method == "POST" and url.params["id"] == "abc" and url.params["t"] == "1"
            self.polls_until_done -= 1
            if self.polls_until_done > 0:
                return httpx.Response(200, json={"Status": "Pending"})
            return httpx.Response(200, json={"Status": "Complete",
                                             "RedirectUrl": "kobo://UserAuthenticated?userId=user-42&userKey=uk&email=reader%40example.com"})
        if url.host == "storeapi.kobo.com" and path == "/v1/initialization":
            if not self._authed(req):
                return httpx.Response(401)
            return httpx.Response(200, json={"Resources": {
                "library_sync": "https://storeapi.kobo.com/v1/library/sync",
                "content_access_book": "https://storeapi.kobo.com/v1/products/books/{ProductId}/access",
                "image_url_template": IMG}})
        if url.host == "storeapi.kobo.com" and path == "/v1/library/sync":
            if self.expire_next:
                self.expire_next = False
                return httpx.Response(401)
            p1, p2 = self.entitlements()
            if req.headers.get("x-kobo-synctoken") == "page2":
                return httpx.Response(200, json=p2, headers={"x-kobo-sync": "done"})
            return httpx.Response(200, json=p1, headers={"x-kobo-sync": "continue", "x-kobo-synctoken": "page2"})
        if url.host == "storeapi.kobo.com" and path.startswith("/v1/products/books/"):
            assert self._authed(req) and url.params["DisplayProfile"] == "Android"
            wrap = kobo.device_key(self.device_id, "user-42")
            ek = base64.b64encode(AES.new(wrap, AES.MODE_ECB).encrypt(self.page_key)).decode()
            return httpx.Response(200, json={
                "ContentUrls": [{"DrmType": "AdobeDrm", "UrlFormat": "EPUB", "DownloadUrl": "https://adobe.example/x"},
                                {"DrmType": "KDRM", "UrlFormat": "KEPUB",
                                 "DownloadUrl": "https://storedownloads.kobo.com/download?downloadToken=dt&b=junk"}],
                "ContentKeys": [{"Name": "OEBPS/ch1.xhtml", "Value": ek}]})
        if url.host == "storedownloads.kobo.com":
            assert self._authed(req) and req.headers["x-amz-request-payer"] == "requester"
            assert parse_qs(urlparse(str(url)).query) == {"downloadToken": ["dt"]}
            return httpx.Response(200, content=self.kepub())
        return httpx.Response(404, text=f"unexpected {req.method} {url}")


@pytest.fixture()
def fake(monkeypatch):
    f = FakeKobo()
    monkeypatch.setattr(kobo_svc, "TRANSPORT", httpx.MockTransport(f))
    monkeypatch.setattr(kobo_svc, "POLL_EVERY", 0.01)
    yield f
    for a in db.q("SELECT id FROM kobo_accounts"):
        kobo_svc.remove_account(a["id"])
    for t in ("files", "jobs", "backups", "job_log", "workers"):
        db.ex(f"DELETE FROM {t}")


def _login(fake, uid=1, name="brians-kobo") -> int:
    s = kobo_svc.start_login(uid, name)
    assert s.code == "246810", s.public()
    for _ in range(200):
        if s.status in ("done", "error"):
            break
        time.sleep(0.02)
    assert s.status == "done", s.error
    return s.account_id


def test_activation_login_stores_encrypted_credentials(fake, monkeypatch):
    monkeypatch.setattr(CONFIG, "encryption_key", "a-test-key-that-is-long-enough")
    aid = _login(fake)
    acc = kobo_svc.account(aid)
    assert acc["user_id"] == 1 and acc["email"] == "reader@example.com"
    blob = open(acc["auth_file"], "rb").read()
    assert blob.startswith(b"BVENC1") and b"access-" not in blob and b"user-42" not in blob
    creds = kobo_svc.load_creds(aid)
    assert creds["UserId"] == "user-42" and creds["UserKey"] == "userkey-1"
    assert creds["DeviceId"] == fake.device_id and creds["AccessToken"].startswith("access-")
    kobo_svc.remove_account(aid)


def test_login_can_be_canceled(fake):
    fake.polls_until_done = 10 ** 6
    s = kobo_svc.start_login(1, "never")
    s.cancel()
    for _ in range(100):
        if s.status == "canceled":
            break
        time.sleep(0.02)
    assert s.status == "canceled" and not db.q1("SELECT 1 FROM kobo_accounts")


def test_sync_parses_library_and_refreshes_expired_token(fake):
    aid = _login(fake)
    fake.expire_next = True  # first library request gets a 401: refresh and retry
    res = kobo_svc.sync_library(aid)
    assert res["total"] == 3 and res["first_sync"]
    assert "POST storeapi.kobo.com/v1/auth/refresh" in fake.calls
    rows = {r["product_id"]: dict(r) for r in db.q("SELECT * FROM kobo_library WHERE account_id=?", (aid,))}
    assert set(rows) == {"book-1", "archived-1", "audio-1"}  # preview and refunded book skipped
    b = rows["book-1"]
    assert json.loads(b["authors"]) == ["Jane Doe"] and b["series_title"] == "Test Saga" and b["series_seq"] == "2"
    assert b["cover_url"] == "https://cdn.kobo.com/book-images/img-book-1/300/450/85/false/image.jpg"
    assert rows["archived-1"]["archived"] == 1 and rows["audio-1"]["is_audiobook"] == 1
    assert json.loads(rows["audio-1"]["authors"]) == ["Nar Rator"]
    # the refreshed tokens were saved
    assert kobo_svc.load_creds(aid)["RefreshToken"] != "refresh-2"
    assert kobo_svc.not_backed_up(aid) == ["book-1"]
    assert kobo_svc.sync_library(aid)["new"] == []


def test_queue_skips_what_cannot_be_backed_up(fake):
    aid = _login(fake)
    kobo_svc.sync_library(aid)
    res = intake.queue_kobo(ADMIN, aid, ["book-1", "archived-1", "audio-1", "nope", "book-1"])
    assert len(res["created"]) == 1
    reasons = {s["id"]: s["reason"] for s in res["skipped"]}
    assert "archived" in reasons["archived-1"] and "audiobooks" in reasons["audio-1"]
    assert "sync first" in reasons["nope"] and reasons["book-1"] == "already queued"
    bob = users.create("kobobob", None, "Bob")
    try:
        with pytest.raises(PermissionError):
            intake.queue_kobo({"id": bob, "is_admin": 0}, aid, ["book-1"])
    finally:
        users.delete(bob)


def test_backup_end_to_end_with_builtin_worker(fake):
    aid = _login(fake)
    kobo_svc.sync_library(aid)
    jid = intake.queue_kobo(ADMIN, aid, ["book-1"], dest="library")["created"][0]
    claim = jobs.claim("test-local", "local")
    spec = claim["spec"]
    assert claim["job"]["id"] == jid and spec["kind"] == "kobo"
    creds = kobo_svc.load_creds(aid)
    dumped = json.dumps(spec)
    for secret in (creds["AccessToken"], creds["RefreshToken"], creds["DeviceId"], creds["UserKey"]):
        assert secret not in dumped  # workers only get this book's file keys
    assert spec["page_keys"] == {"OEBPS/ch1.xhtml": fake.page_key.hex()}
    runner.process(runner.LocalSource("test-local"), claim)
    job = jobs.get(jid)
    assert job["status"] == "done", jobs.logs(jid)
    assert job["result"]["outputs"] == ["ebooks/Jane Doe/Kobo Test.epub"]
    with zipfile.ZipFile(CONFIG.output_dir / "ebooks/Jane Doe/Kobo Test.epub") as z:
        assert z.namelist()[0] == "mimetype" and z.getinfo("mimetype").compress_type == zipfile.ZIP_STORED
        assert z.read("OEBPS/ch1.xhtml") == XHTML
    assert db.q1("SELECT backed_up_at FROM kobo_library WHERE account_id=? AND product_id='book-1'",
                 (aid,))["backed_up_at"]
    res = intake.queue_kobo(ADMIN, aid, ["book-1"])
    assert res["skipped"][0]["reason"] == "already backed up"
    assert db.q1("SELECT 1 FROM jobs WHERE kind='audible' AND account_id=? AND asin='book-1'", (aid,)) is None


def test_remote_worker_gets_book_through_server(fake):
    from fastapi.testclient import TestClient
    from bookvault.web import app
    aid = _login(fake)
    kobo_svc.sync_library(aid)
    jid = intake.queue_kobo(ADMIN, aid, ["book-1"], dest="library")["created"][0]
    jobs.set_prefer(jid, "remote")  # ebooks default to the built-in worker
    h = {"Authorization": "Bearer test-token", "X-Worker": "rw1"}
    with TestClient(app) as c:
        claim = c.post("/api/worker/claim", headers=h, json={}).json()["claim"]
        assert claim["job"]["id"] == jid
        assert c.get(claim["spec"]["book_url"], headers={"Authorization": "Bearer test-token",
                                                         "X-Worker": "other"}).status_code == 409
        r = c.get(claim["spec"]["book_url"], headers=h)
        assert r.status_code == 200
        src = CONFIG.work_dir / "remote.kepub"
        src.write_bytes(r.content)
        out = CONFIG.work_dir / "remote.epub"
        kobo.decrypt(src, out, claim["spec"]["page_keys"])
        with zipfile.ZipFile(out) as z:
            assert z.read("OEBPS/ch1.xhtml") == XHTML


def test_wrong_key_fails_cleanly(fake, tmp_path):
    src = tmp_path / "b.kepub"
    src.write_bytes(fake.kepub())
    with pytest.raises(kobo.KoboError):
        kobo.decrypt(src, tmp_path / "o.epub", {"OEBPS/ch1.xhtml": os.urandom(16).hex()})
    assert not (tmp_path / "o.epub").exists() and not (tmp_path / "o.epub.tmp").exists()


def test_other_users_cannot_touch_my_kobo_account(fake):
    from fastapi.testclient import TestClient
    from bookvault.web import app
    aid = _login(fake)
    users.set_password(1, "admin-password-123")
    bob = users.create("kobobob2", None, "Bob", password="bob-password-123")
    try:
        with TestClient(app) as b, TestClient(app) as a:
            b.post("/login", data={"login": "kobobob2", "password": "bob-password-123"})
            a.post("/login", data={"login": "admin", "password": "admin-password-123"})
            for path in (f"/api/kobo/{aid}/sync", f"/api/kobo/{aid}/queue", f"/api/kobo/{aid}/delete"):
                assert b.post(path, json={"ids": ["book-1"]}).status_code == 404
            assert "No Kobo account signed in" in b.get("/kobo").text
            assert f"const ACCOUNT = {aid};" in a.get("/kobo").text and "brians-kobo" in a.get("/accounts").text
            assert "brians-kobo" not in b.get("/accounts").text
            assert a.post(f"/api/kobo/{aid}/sync", json={}).json()["total"] == 3
            assert "Kobo Test" in a.get("/kobo").text
            assert "246810" not in a.get("/accounts").text
    finally:
        users.delete(bob)
        db.ex("UPDATE users SET pw_hash=NULL WHERE id=1")
