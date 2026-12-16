# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Vogle
"""Adobe ADEPT authorizations and .acsm fulfillment, without Adobe Digital Editions.

Stores sell many EPUB/PDF books as a small .acsm voucher instead of the book.
Digital Editions (ADE, now run by ByteBooks) "fulfills" it: it signs a request
with the reader's authorization, and the store returns the encrypted book.
This module does the same with DeACSM (Leseratte10's acsm-calibre-plugin,
vendored in bookvault/vendor/deacsm), so users don't need ADE.

Each user has at most one authorization, under /config/keys/u<id>/adept/
(devicesalt, device.xml, activation.xml), encrypted at rest with secretbox
like every other key. Its private key is also saved as adobe/<KEY_NAME>.der,
so DeDRM can decrypt the fulfilled books with the existing Adobe-key path.

DeACSM keeps its account folder in module globals, so every call that uses
it holds _LOCK and works in a private temp folder that is removed afterwards.
Fulfillment always runs on the server (at claim time, like Audible licence
requests), so remote workers never see an authorization.
"""
from __future__ import annotations

import contextlib
import logging
import os
import re
import shutil
import tempfile
import threading
import zipfile
from pathlib import Path

from . import keys, secretbox
from .config import CONFIG

log = logging.getLogger(__name__)

ACCOUNT_FILES = ("devicesalt", "device.xml", "activation.xml")
KEY_NAME = "bookvault-authorization"
DEVICE_NAME = "BookVault"
ADEPT_NS = "http://ns.adobe.com/adept"
DC_NS = "http://purl.org/dc/elements/1.1/"

_LOCK = threading.Lock()


class AdobeError(RuntimeError):
    """A problem the user can act on; the message is shown as is."""


def _lib():
    """Import DeACSM lazily (it needs lxml) and point its device name at BookVault."""
    from .vendor.deacsm import libadobe, libadobeAccount, libadobeFulfill, libpdf
    libadobeAccount.get_device_name = lambda: DEVICE_NAME
    return libadobe, libadobeAccount, libadobeFulfill, libpdf


def _dir(uid: int) -> Path:
    return keys._root(uid) / "adept"


def has_authorization(uid: int) -> bool:
    d = _dir(uid)
    return all((d / n).exists() for n in ACCOUNT_FILES)


@contextlib.contextmanager
def _session(uid: int | None):
    """Decrypt the user's account files into a private folder and point DeACSM at it.

    Yields the folder. With uid=None the folder starts empty (new authorization).
    """
    libadobe = _lib()[0]
    with _LOCK:
        CONFIG.work_dir.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="adept-", dir=CONFIG.work_dir))
        try:
            os.chmod(tmp, 0o700)
            if uid is not None:
                for n in ACCOUNT_FILES:
                    (tmp / n).write_bytes(secretbox.read(_dir(uid) / n))
            libadobe.update_account_path(str(tmp))
            yield tmp
        finally:
            libadobe.update_account_path(str(tmp / "unused"))
            shutil.rmtree(tmp, ignore_errors=True)


def _save(uid: int, folder: Path) -> None:
    d = _dir(uid)
    d.mkdir(parents=True, exist_ok=True)
    for n in ACCOUNT_FILES:
        secretbox.write(d / n, (folder / n).read_bytes())


def _account_info(folder: Path) -> dict:
    from lxml import etree
    from .vendor.deacsm.libadobe import safe_xml_parser
    act = etree.parse(str(folder / "activation.xml"), parser=safe_xml_parser())
    dev = etree.parse(str(folder / "device.xml"), parser=safe_xml_parser())
    ns = lambda t: "{%s}%s" % (ADEPT_NS, t)  # noqa: E731
    cred = act.find("./" + ns("credentials"))
    username = cred.find("./" + ns("username")) if cred is not None else None
    return {
        "method": username.get("method") if username is not None else "anonymous",
        "username": username.text if username is not None else "",
        "device_name": dev.findtext("./" + ns("deviceName")) or DEVICE_NAME,
    }


def info(uid: int) -> dict | None:
    """What the Keys page shows: account type and name. None if there's no authorization."""
    if not has_authorization(uid):
        return None
    try:
        with _session(uid) as folder:
            return _account_info(folder)
    except Exception as e:  # noqa: BLE001 - a broken file shouldn't break the Keys page
        log.warning("can't read Adobe authorization of user %s: %s", uid, e)
        return {"method": "unknown", "username": "", "device_name": DEVICE_NAME, "broken": True}


def create(uid: int, email: str = "", password: str = "") -> dict:
    """Create a new authorization: anonymous, or tied to a ByteBooks / Adobe ID.

    The password is only sent to the activation server and never stored.
    Replaces an existing authorization only once the new one works.
    """
    email = (email or "").strip()
    if email and not password:
        raise AdobeError("Enter the password for that ID, or leave both empty for an anonymous authorization.")
    _, acct, ful, _ = _lib()
    from .vendor.deacsm.libadobe import RequestError, createDeviceKeyFile
    with _session(None) as folder:
        try:
            createDeviceKeyFile()
            # random serial: every BookVault user is a separate device
            if not acct.createDeviceFile(True, 0):
                raise AdobeError("Couldn't create the device file.")
            _, cert_bb, cert_adobe = acct.getAuthMethodsAndCert()
            ok, resp = acct.createUser(0, cert_bb, cert_adobe)
            if not ok:
                raise AdobeError(f"The activation server refused to create a user: {resp}")
            ok, resp = acct.signIn("AdobeID" if email else "anonymous", email, password if email else "")
            if not ok:
                raise AdobeError(f"Sign-in failed: {resp}")
            ok, resp = acct.activateDevice(0, None)
            if not ok:
                raise AdobeError(f"Activation failed: {resp}")
            if ful.getDecryptedCert(None, ful.is_bytebooks_account()) is None:
                raise AdobeError("The new authorization can't be used (its certificate didn't decrypt).")
            der = acct.exportAccountEncryptionKeyBytes()
        except RequestError as e:
            raise AdobeError(f"The activation server didn't answer: {e}") from e
        if not der:
            raise AdobeError("The new authorization has no encryption key.")
        _save(uid, folder)
        keys.add_adobe_key(uid, KEY_NAME, der)
        result = _account_info(folder)
    log.info("user %s created an Adobe authorization (%s)", uid, result["method"])
    return result


def delete(uid: int) -> None:
    """Forget the authorization. ADEPT has no deregister call, so this is local only."""
    shutil.rmtree(_dir(uid), ignore_errors=True)
    keys.delete(uid, "adobe", KEY_NAME)


# ---------------------------------------------------------------- fulfillment

FRIENDLY_ERRORS = {
    "E_LIC_ALREADY_FULFILLED_BY_ANOTHER_USER":
        "This .acsm was already downloaded by another Adobe authorization (probably your Digital Editions). "
        "Either link BookVault to the same ByteBooks/Adobe ID on the Keys page, or upload the book file "
        "together with that computer's adobekey.der.",
    "E_ADEPT_REQUEST_EXPIRED":
        "This .acsm has expired. Download a fresh one from the store.",
    "E_ACT_NOT_READY": "The Adobe authorization isn't ready. Create it again on the Keys page.",
    "E_GOOGLE_DEVICE_LIMIT_REACHED":
        "Google Play's limit on Adobe devices is reached for this book.",
}


def _friendly(msg: str) -> str:
    for code, text in FRIENDLY_ERRORS.items():
        if code in msg:
            return f"{text} ({code})"
    return msg


def acsm_info(path: Path) -> dict:
    """Title, format and resource id from an .acsm file (used for job titles)."""
    from lxml import etree
    from .vendor.deacsm.libadobe import safe_xml_parser
    try:
        x = etree.parse(str(path), parser=safe_xml_parser())
    except Exception as e:  # noqa: BLE001
        raise AdobeError(f"{path.name} is not a valid .acsm file") from e
    ns = lambda t: "{%s}%s" % (ADEPT_NS, t)  # noqa: E731
    meta = x.find(f"./{ns('resourceItemInfo')}/{ns('metadata')}")
    return {
        "title": (meta.findtext("{%s}title" % DC_NS) if meta is not None else None) or path.stem,
        "format": (meta.findtext("{%s}format" % DC_NS) if meta is not None else None) or "",
        "resource": x.findtext(f"./{ns('resourceItemInfo')}/{ns('resource')}") or "",
    }


def _safe_stem(title: str) -> str:
    return re.sub(r"[^\w .,'()-]", "_", title or "").strip(" .")[:120] or "book"


def fulfill(uid: int, acsm: Path, out_dir: Path) -> Path:
    """Fulfill an .acsm with the user's authorization; return the encrypted EPUB/PDF.

    The result still has Adobe DRM; DeDRM removes it later with the user's key.
    """
    if not has_authorization(uid):
        raise AdobeError("To use .acsm files, create an Adobe authorization on the Keys page first.")
    libadobe, _, ful, libpdf = _lib()
    from lxml import etree
    out_dir.mkdir(parents=True, exist_ok=True)
    with _session(uid) as folder:
        try:
            ok, reply = ful.fulfill(str(acsm), True)
        except libadobe.RequestError as e:
            raise AdobeError(f"The store's server didn't answer: {e}") from e
        if not ok:
            raise AdobeError("Fulfillment failed: " + _friendly(str(reply)))
        # fulfill() may have stored a licence-service certificate in activation.xml
        _save(uid, folder)

        resp = etree.fromstring(reply.encode() if isinstance(reply, str) else reply,
                                parser=libadobe.safe_xml_parser())
        ns = lambda t: "{%s}%s" % (ADEPT_NS, t)  # noqa: E731
        item = resp.find(f"./{ns('fulfillmentResult')}/{ns('resourceItemInfo')}")
        if item is None:
            raise AdobeError("The store's reply had no book in it.")
        url = item.findtext(ns("src"))
        rights = ful.buildRights(item.find(ns("licenseToken")))
        if not url or rights is None:
            raise AdobeError("The store's reply was incomplete (no download link or licence).")
        title = item.findtext(f"{ns('metadata')}/{{{DC_NS}}}title") or acsm.stem

        tmp = folder / "download.tmp"
        code = libadobe.sendHTTPRequest_DL2FILE(url, str(tmp), False)
        if code != 200:
            raise AdobeError(f"Downloading the book from the store failed (HTTP {code}).")
        head = tmp.read_bytes()[:8]
        stem = out_dir / _safe_stem(title)
        if head.startswith(b"PK"):
            out = stem.with_suffix(".epub")
            shutil.move(tmp, out)
            with zipfile.ZipFile(out, "a") as z:
                z.writestr("META-INF/rights.xml", rights)
        elif head.startswith(b"%PDF"):
            out = stem.with_suffix(".pdf")
            resource = etree.fromstring(rights.encode() if isinstance(rights, str) else rights,
                                        parser=libadobe.safe_xml_parser()).findtext(
                f"./{ns('licenseToken')}/{ns('resource')}")
            if not libpdf.patch_drm_into_pdf(str(tmp), rights, str(out), resource):
                raise AdobeError("Couldn't add the licence to the downloaded PDF.")
        else:
            raise AdobeError("The store sent a file that is neither EPUB nor PDF.")
    return out
