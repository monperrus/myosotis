"""The browser recovery page: the vendored age bundle, the generated site, and the page itself in Chrome.

The end-to-end test serves a dummy kit on http://localhost, unlocks it with a passphrase, tests two
slots (one right, one wrong), enrols a WebAuthn virtual authenticator with PRF, adds the browser route
natively with age, then unlocks with the "YubiKey" and reveals an entry. It is skipped without
Playwright or Google Chrome.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import http.server
import json
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from myosotis import _recovery_kit as kit
from myosotis import _web

WEB = Path(_web.__file__).parent / "_web"
# typage 0.3.1 (npm age-encryption) and its dependencies as locked in webbuild/package-lock.json
BUNDLE_SHA256 = "8b527c2bc31eb467fe74ef73c3e66348cd4f6c50e7085317aefeed026b421482"

MODEL = {"nodes": {
    "card-pin": {"kind": "memorized", "uses": ["card reader"]},
    "token-pin": {"kind": "memorized", "uses": ["token"], "kit": "token"},
    "door-code": {"kind": "memorized", "slot": "card-pin", "uses": ["front door"]},
}}
SECRETS = {"card-pin": "4 8 15 16", "token": "s3cr3t-tok"}
HINTS = {"card-pin": "Lighthouse numbers", "token-pin": "the blue box"}
PASS = "correct horse battery staple"


def test_the_vendored_bundle_is_the_locked_build() -> None:
    assert hashlib.sha256((WEB / "age.bundle.js").read_bytes()).hexdigest() == BUNDLE_SHA256


def test_no_script_can_close_its_inline_tag() -> None:
    for name in ("age.bundle.js", "app.js"):
        assert "</script" not in (WEB / name).read_text().lower()


@pytest.fixture
def kitdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "kit"
    d.mkdir()
    monkeypatch.setattr(kit, "KIT", d)
    monkeypatch.setattr(kit, "BROWSER_KEYS", tmp_path / "browser-keys.txt")
    monkeypatch.setattr(kit, "BROWSER_RECIPIENTS", tmp_path / "browser-recipients.txt")
    monkeypatch.setattr(_web, "RP_ID", "localhost")
    return d


def fake_scrypt(path: Path) -> None:
    path.write_text("age-encryption.org/v1\n-> scrypt c2FsdHNhbHRzYWx0c2FsdA 10\nAAAA\n--- AAAA\n")


def test_site_holds_no_cue_and_no_secret_and_is_stable(kitdir: Path, tmp_path: Path) -> None:
    for name in ("card-pin", "token", "hints"):
        fake_scrypt(kitdir / f"{name}.ledger.age")
        (kitdir / f"{name}.yubikey.age").write_text("not for the browser")
    fake_scrypt(kitdir / "old.ledger.age")
    site = tmp_path / "site"
    assert _web.write_site(site, MODEL) > 0
    html = (site / "index.html").read_text()
    for value in [*SECRETS.values(), *HINTS.values()]:
        assert value not in html
    assert "default-src 'none'" in html and "connect-src 'self'" in html
    assert sorted(p.name for p in (site / "kit").iterdir()) == [
        "card-pin.ledger.age", "hints.ledger.age", "old.ledger.age", "token.ledger.age"]
    config = json.loads(html.split('id="config">', 1)[1].split("</script>", 1)[0])
    assert {s["name"]: s["aliases"] for s in config["slots"]} == {"card-pin": ["door-code"], "token-pin": []}
    assert _web.write_site(site, MODEL) == 0
    (kitdir / "old.ledger.age").unlink()
    assert _web.write_site(site, MODEL) == 2  # the file removed, and the page (its entry list)
    assert not (site / "kit" / "old.ledger.age").exists()


def test_csp_hashes_match_the_inline_scripts(kitdir: Path, tmp_path: Path) -> None:
    fake_scrypt(kitdir / "card-pin.ledger.age")
    _web.write_site(tmp_path / "site", MODEL)
    html = (tmp_path / "site" / "index.html").read_text()
    csp = html.split('http-equiv="Content-Security-Policy" content="', 1)[1].split('"', 1)[0]
    for script in html.split("<script>")[1:]:
        body = script.split("</script>", 1)[0]
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp


# --- end to end, in Chrome -------------------------------------------------------------------------

playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def chrome() -> Any:
    with playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception as e:  # noqa: BLE001 (any launch failure means: no Chrome here)
            pytest.skip(f"no Google Chrome: {e}")
        yield browser
        browser.close()


def encrypt_in_page(page: Any, plaintext: bytes, passphrase: str | None = None, recipient: str | None = None) -> bytes:
    data = page.evaluate(
        """async ([b64, pass, rcpt]) => {
            const e = new age.Encrypter();
            if (pass) { e.setPassphrase(pass); e.setScryptWorkFactor(10); } else e.addRecipient(rcpt);
            const pt = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
            const ct = await e.encrypt(pt);
            return btoa(String.fromCharCode(...ct));
        }""", [base64.b64encode(plaintext).decode(), passphrase, recipient])
    return base64.b64decode(data)


@pytest.fixture
def server(tmp_path: Path) -> Any:
    site = tmp_path / "site"
    site.mkdir()
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(site))
    handler.log_message = lambda *a: None  # type: ignore[method-assign]
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield site, f"http://localhost:{httpd.server_address[1]}/"
    httpd.shutdown()


def test_ledger_and_yubikey_routes_end_to_end(chrome: Any, kitdir: Path, server: Any, tmp_path: Path) -> None:
    site, url = server
    context = chrome.new_context(accept_downloads=True)
    page = context.new_page()
    requests: list[str] = []
    page.on("request", lambda r: requests.append(r.url))
    page.set_content("<html></html>")
    page.add_script_tag(content=(WEB / "age.bundle.js").read_text())
    for name, value in [*SECRETS.items(), ("hints", json.dumps(HINTS))]:
        (kitdir / f"{name}.ledger.age").write_bytes(encrypt_in_page(page, kit.pad(value, 256), PASS))
    _web.write_site(site, MODEL)

    # Ledger route: unlock, test both slots (one right, one wrong), read the result line
    page.goto(url)
    page.fill("#passphrase", PASS)
    page.click("#unlock-ledger")
    page.wait_for_selector("#work:not([hidden])")
    page.click("#test-start")
    page.wait_for_selector("input[data-slot=card-pin]")
    assert "Lighthouse numbers" in page.inner_text("#slots") and "front door" in page.inner_text("#slots")
    page.fill("input[data-slot=card-pin]", SECRETS["card-pin"])
    page.press("input[data-slot=card-pin]", "Enter")
    page.fill("input[data-slot=token-pin]", "wrong")
    page.press("input[data-slot=token-pin]", "Enter")
    line = page.input_value("#result-line")
    assert line.split()[:2] == ["myosotis-slots-result", "1"]
    assert line.split()[3:] == ["ledger", "card-pin=match", "token-pin=mismatch"]
    assert SECRETS["card-pin"] not in page.content()

    # enrol a virtual YubiKey (CTAP2, PRF), as the first key: a new browser key is made
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True, "hasPrf": True}})
    page.click("#lock")
    page.click("#enrol summary")
    page.fill("#enrol-label", "test")
    with page.expect_download() as dl:
        page.click("#enrol-start")
    dl.value.save_as(kitdir / dl.value.suggested_filename)
    page.wait_for_function("document.getElementById('enrol-out').textContent.startsWith('Done')")
    out = page.inner_text("#enrol-out").splitlines()
    identity_line = next(x for x in out if x.startswith("test localhost AGE-PLUGIN-FIDO2PRF-1"))
    recipient = next(x for x in out if x.startswith("age1"))
    # a key enrolled on another domain is listed too: its button stays disabled here
    kit.BROWSER_KEYS.write_text(identity_line + "\nelsewhere other.example AGE-PLUGIN-FIDO2PRF-1QQQQ\n")
    (kitdir / "browser-key.passkey-elsewhere.age").write_bytes(b"wrapped elsewhere")
    kit.BROWSER_RECIPIENTS.write_text(recipient + "\n")

    # the native side adds the browser route with plain age, no YubiKey needed
    for name, value in SECRETS.items():
        enc = subprocess.run(["age", "-e", "-r", recipient], input=kit.pad(value, 256), capture_output=True, check=True)
        (kitdir / f"{name}.browser.age").write_bytes(enc.stdout)
    _web.write_site(site, MODEL)

    # YubiKey route: one unlock, then an entry is revealed (a new URL: the server's 1 s mtime may say 304)
    page.goto(url + "?after-enrol")
    page.click("button[data-label=test]")
    page.wait_for_selector("#work:not([hidden])")
    page.select_option("#entry", "token")
    page.click("#reveal")
    page.wait_for_selector("#revealed:not([hidden])")
    assert page.inner_text("#secret") == SECRETS["token"]
    assert page.is_disabled("button[data-label=elsewhere]")

    # a second key on the same domain wraps the same browser key: no new recipient
    page.click("#enrol summary")
    page.fill("#enrol-label", "Second ")  # normalised to "second"
    with page.expect_download() as dl2:
        page.click("#enrol-start")
    page.wait_for_function("document.getElementById('enrol-out').textContent.startsWith('Done')")
    out2 = page.inner_text("#enrol-out")
    assert "second localhost AGE-PLUGIN-FIDO2PRF-1" in out2 and "age1" not in out2
    assert dl2.value.suggested_filename == "browser-key.passkey-second.age"
    assert all(r.startswith((url, "data:", "blob:")) for r in requests if r != "about:blank")
    context.close()
