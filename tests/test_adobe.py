# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Adobe authorizations and .acsm fulfillment, with DeACSM's network calls faked."""
import io
import zipfile
from pathlib import Path

import pytest

from bookvault import adobe, db, intake, jobs, keys, secretbox
from bookvault.vendor.deacsm import libadobe, libadobeAccount, libadobeFulfill

ADMIN = {"id": 1, "is_admin": 1}
ADEPT = "http://ns.adobe.com/adept"

ACSM = f"""<?xml version="1.0"?>
<fulfillmentToken fulfillmentType="buy" xmlns="{ADEPT}">
  <distributor>urn:uuid:00000000-0000-0000-0000-000000000001</distributor>
  <operatorURL>https://acs.example.com/fulfillment</operatorURL>
  <transaction>tx-1</transaction>
  <resourceItemInfo>
    <resource>urn:uuid:11111111-2222-3333-4444-555555555555</resource>
    <resourceItem>0</resourceItem>
    <metadata>
      <dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">A Test Book</dc:title>
      <dc:format xmlns:dc="http://purl.org/dc/elements/1.1/">application/epub+zip</dc:format>
    </metadata>
  </resourceItemInfo>
</fulfillmentToken>
"""

REPLY = f"""<envelope xmlns="{ADEPT}"><fulfillmentResult><resourceItemInfo>
  <resource>urn:uuid:11111111-2222-3333-4444-555555555555</resource>
  <src>https://cdn.example.com/book.epub</src>
  <metadata><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">A Test Book</dc:title></metadata>
  <licenseToken><resource>urn:uuid:11111111-2222-3333-4444-555555555555</resource>
    <licenseURL>https://lic.example.com</licenseURL></licenseToken>
</resourceItemInfo></fulfillmentResult></envelope>"""

FAKE_DER = b"\x30\x82\x01\x00" + b"\x01" * 200


def _clear():
    for t in ("files", "jobs", "backups", "job_log", "workers"):
        db.ex(f"DELETE FROM {t}")


def _fake_account(uid=1, username=None):
    d = adobe._dir(uid)
    d.mkdir(parents=True, exist_ok=True)
    cred = (f'<credentials><username method="AdobeID">{username}</username></credentials>' if username
            else "<credentials/>")
    secretbox.write(d / "activation.xml", f'<activationInfo xmlns="{ADEPT}">{cred}</activationInfo>'.encode())
    secretbox.write(d / "device.xml", f'<deviceInfo xmlns="{ADEPT}"><deviceName>BookVault</deviceName></deviceInfo>'.encode())
    secretbox.write(d / "devicesalt", b"\x00" * 16)


@pytest.fixture()
def no_account():
    adobe.delete(1)
    yield
    adobe.delete(1)
    _clear()


@pytest.fixture()
def fake_store(monkeypatch):
    calls = {"fulfill": 0}

    def fulfill(path, notify):
        calls["fulfill"] += 1
        # DeACSM works inside the folder BookVault decrypted the account into
        assert Path(libadobe.get_activation_xml_path()).exists()
        assert Path(path).read_text().startswith("<?xml")
        return True, REPLY

    def download(url, out, validate):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("mimetype", "application/epub+zip")
            z.writestr("OEBPS/ch1.xhtml", "<html/>")
        Path(out).write_bytes(buf.getvalue())
        return 200

    monkeypatch.setattr(libadobeFulfill, "fulfill", fulfill)
    monkeypatch.setattr(libadobeFulfill, "buildRights", lambda node: f'<adept:rights xmlns:adept="{ADEPT}"/>')
    monkeypatch.setattr(libadobe, "sendHTTPRequest_DL2FILE", download)
    return calls


def _upload_acsm(name="URLLink.acsm", body=ACSM):
    batch = intake.new_batch_dir()
    p = batch / name
    p.write_text(body)
    return intake.queue_files([p], user=ADMIN)


def test_acsm_upload_uses_book_title(no_account):
    _clear()
    res = _upload_acsm()
    assert len(res["created"]) == 1
    assert jobs.get(res["created"][0])["title"] == "A Test Book"
    bad = _upload_acsm("broken.acsm", "not xml <")
    assert not bad["created"] and "not a valid .acsm" in bad["ignored"][0]["reason"]


def test_claim_without_authorization_fails_clearly(no_account):
    _clear()
    jid = _upload_acsm()["created"][0]
    assert jobs.claim("test-local", "local") is None
    job = jobs.get(jid)
    assert job["status"] == "failed"
    assert "create an Adobe authorization on the Keys page" in job["message"]


def test_fulfill_at_claim_then_reuse_on_retry(no_account, fake_store):
    _clear()
    _fake_account()
    jid = _upload_acsm()["created"][0]
    claim = jobs.claim("test-local", "local")
    names = [i["name"] for i in claim["spec"]["inputs"]]
    assert names == ["URLLink.acsm", "A Test Book.epub"]  # .acsm stays first: its hash is the backup key
    book = Path(claim["spec"]["inputs"][1]["path"])
    with zipfile.ZipFile(book) as z:
        assert "META-INF/rights.xml" in z.namelist()  # still Adobe-protected; DeDRM's job
    assert jobs.get(jid)["payload"]["fulfilled_file_id"]
    assert fake_store["fulfill"] == 1

    # a retry must not fulfill again (the store may refuse a second download)
    jobs.fail(jid, "worker died", retry=True)
    claim = jobs.claim("test-local", "local")
    assert [i["name"] for i in claim["spec"]["inputs"]] == names
    assert fake_store["fulfill"] == 1

    # worker side: the .acsm is a side file, the fulfilled book is the main file
    from bookvault.worker import ebook
    assert ebook._pick_main([Path("URLLink.acsm"), book]) == book


def test_fulfill_friendly_error(no_account, monkeypatch):
    _clear()
    _fake_account()
    monkeypatch.setattr(libadobeFulfill, "fulfill", lambda p, n: (
        False, "Looks like there's been an error during Fulfillment: <error data=\"E_LIC_ALREADY_FULFILLED_BY_ANOTHER_USER\"/>"))
    jid = _upload_acsm()["created"][0]
    jobs.claim("test-local", "local")
    msg = jobs.get(jid)["message"]
    assert "already downloaded by another Adobe authorization" in msg


def test_create_authorization(no_account, monkeypatch):
    seen = {}

    def create_user(idx, bb, ad):
        Path(libadobe.get_activation_xml_path()).write_text(f'<activationInfo xmlns="{ADEPT}"/>')
        return True, "Done"

    def sign_in(kind, user, pw):
        seen["sign_in"] = (kind, user, pw)
        Path(libadobe.get_activation_xml_path()).write_text(
            f'<activationInfo xmlns="{ADEPT}"><credentials><username method="AdobeID">{user}</username>'
            f'</credentials></activationInfo>')
        return True, "Done"

    monkeypatch.setattr(libadobeAccount, "getAuthMethodsAndCert", lambda: ([[], []], "bb", None))
    monkeypatch.setattr(libadobeAccount, "createUser", create_user)
    monkeypatch.setattr(libadobeAccount, "signIn", sign_in)
    monkeypatch.setattr(libadobeAccount, "activateDevice", lambda idx, proxy: (True, "Done"))
    monkeypatch.setattr(libadobeFulfill, "getDecryptedCert", lambda *a: b"cert")
    monkeypatch.setattr(libadobeFulfill, "is_bytebooks_account", lambda: True)
    monkeypatch.setattr(libadobeAccount, "exportAccountEncryptionKeyBytes", lambda: FAKE_DER)

    with pytest.raises(adobe.AdobeError, match="password"):
        adobe.create(1, "me@example.com", "")
    acc = adobe.create(1, "me@example.com", "s3cret")
    assert seen["sign_in"] == ("AdobeID", "me@example.com", "s3cret")
    assert acc["username"] == "me@example.com" and acc["device_name"] == "BookVault"
    assert adobe.has_authorization(1)
    assert adobe.info(1)["username"] == "me@example.com"
    assert adobe.KEY_NAME in keys.files(1)["adobe"]
    assert keys.dedrm_prefs(1)["adeptkeys"][adobe.KEY_NAME] == FAKE_DER.hex()
    # the password is not kept anywhere
    stored = b"".join(secretbox.read(p) for p in adobe._dir(1).iterdir())
    assert b"s3cret" not in stored

    adobe.create(1)
    assert seen["sign_in"] == ("anonymous", "", "")

    adobe.delete(1)
    assert not adobe.has_authorization(1) and adobe.KEY_NAME not in keys.files(1)["adobe"]


def test_keys_page_shows_authorization(no_account):
    from fastapi.testclient import TestClient
    from bookvault.web import app
    with TestClient(app) as c:
        page = c.get("/keys").text
        assert "Create authorization" in page
        _fake_account(username="reader@example.com")
        page = c.get("/keys").text
        assert "reader@example.com" in page and "Create authorization" not in page
        r = c.post("/keys/adobe-auth", data={"email": "x@example.com", "password": ""}, follow_redirects=False)
        assert r.status_code == 303 and "err=" in r.headers["location"]
        assert c.post("/keys/adobe-auth/delete", follow_redirects=False).status_code == 303
        assert not adobe.has_authorization(1)


def test_pdf_drm_detection(tmp_path):
    from bookvault.worker import ebook
    locked = tmp_path / "a.pdf"
    locked.write_bytes(b"%PDF-1.4\n1 0 obj<</Filter/EBX_HANDLER/ADEPT_LICENSE(x)>>endobj\n%%EOF")
    free = tmp_path / "b.pdf"
    free.write_bytes(b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF")
    assert ebook._pdf_has_drm(locked)
    assert not ebook._pdf_has_drm(free)
