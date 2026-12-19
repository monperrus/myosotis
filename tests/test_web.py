"""The browser recovery page: the vendored age bundle, the generated site, and the page itself in Chrome.

The end-to-end tests serve a dummy kit on http://localhost. One unlocks it with a passphrase, tests two
slots (one right, one wrong) and reveals an entry. The other does the same with a simulated Ledger
injected as navigator.hid: it speaks the Ledger HID framing and the OpenPGP card APDUs the real app
answers (checked on a Nano S+ on 2026-12-19), holds an age X25519 key and does the ECDH with WebCrypto,
and counts the confirmations a real Ledger would ask. They are skipped without Playwright or Google Chrome.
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
BUNDLE_SHA256 = "0a7bddd3e6a5a820c5b48bfe7e79807fa08174012201b85071ddcee0f76959fe"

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
    monkeypatch.setattr(kit, "CARD_RECIPIENTS", tmp_path / "card-recipients.txt")
    return d


def fake_scrypt(path: Path) -> None:
    path.write_text("age-encryption.org/v1\n-> scrypt c2FsdHNhbHRzYWx0c2FsdA 10\nAAAA\n--- AAAA\n")


def test_site_holds_no_cue_and_no_secret_and_is_stable(kitdir: Path, tmp_path: Path) -> None:
    for name in ("card-pin", "token", "hints"):
        fake_scrypt(kitdir / f"{name}.ledger.age")
        (kitdir / f"{name}.yubikey.age").write_text("not for the browser")
        (kitdir / f"{name}.card.age").write_text("encrypted to the Ledger's key")
    kit.CARD_RECIPIENTS.write_text("# the Ledger OpenPGP key\nage1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj\n")
    fake_scrypt(kitdir / "old.ledger.age")
    (kitdir / "old.browser.age").write_text("a file of the removed WebAuthn route")
    (kitdir / "browser-key.passkey-with-me.age").write_text("a wrapped key of the removed WebAuthn route")
    site = tmp_path / "site"
    assert _web.write_site(site, MODEL) > 0
    html = (site / "index.html").read_text()
    for value in [*SECRETS.values(), *HINTS.values()]:
        assert value not in html
    assert "default-src 'none'" in html and "connect-src 'self'" in html
    assert sorted(p.name for p in (site / "kit").iterdir()) == [
        "card-pin.card.age", "card-pin.ledger.age", "hints.card.age", "hints.ledger.age", "old.ledger.age",
        "token.card.age", "token.ledger.age"]
    config = json.loads(html.split('id="config">', 1)[1].split("</script>", 1)[0])
    assert config["cardRecipients"] == ["age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"]
    assert config["entries"]["token"] == ["card", "ledger"]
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


def test_ledger_route_end_to_end(chrome: Any, kitdir: Path, server: Any, tmp_path: Path) -> None:
    site, url = server
    context = chrome.new_context()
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

    # an entry is revealed on demand
    page.select_option("#entry", "token")
    page.click("#reveal")
    page.wait_for_selector("#revealed:not([hidden])")
    assert page.inner_text("#secret") == SECRETS["token"]
    assert not page.query_selector("#enrol") and "webauthn" not in (WEB / "app.js").read_text().lower()
    assert all(r.startswith((url, "data:", "blob:")) for r in requests if r != "about:blank")
    context.close()


# A Ledger OpenPGP app as navigator.hid: Ledger HID frames in and out, the APDUs the page sends, the ECDH
# with WebCrypto X25519. Like the real app it leaves the user PIN unverified after each decryption and
# answers 6F00 to a decryption without it; window.__ledger.prompts lists what the device would show.
FAKE_LEDGER = r"""
(() => {
  const P = __PARAMS__;
  const state = window.__ledger = { prompts: [], tries: P.tries, verified: false };
  const cat = (...parts) => { const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0;
    for (const p of parts) { o.set(p, i); i += p.length; } return o; };
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  let listeners = [], inbox = null, need = 0;
  async function keys() {
    const sk = age.bech32.decodeToBytes(P.secret).bytes;
    const pkcs8 = cat(Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
      0x04, 0x22, 0x04, 0x20]), sk);
    const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, true, ["deriveBits"]);
    const jwk = await crypto.subtle.exportKey("jwk", priv);
    const pub = Uint8Array.from(atob(jwk.x.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    return { priv, pub };
  }
  async function handle(apdu) {
    const h = hex(apdu);
    const none = new Uint8Array();
    if (h === "00a4040006d27600012401") return [none, 0x9000];
    if (h === "00478100" + "02b800" + "00") return [cat(Uint8Array.from([0x7f, 0x49, 0x22, 0x86, 0x20]), (await keys()).pub), 0x9000];
    if (h === "0020008200") return [none, state.verified ? 0x9000 : 0x63c0 | state.tries];
    if (h.startsWith("0020008206")) {
      state.prompts.push("Confirm PIN");
      if (new TextDecoder().decode(apdu.subarray(5)) === "123456") { state.verified = true; return [none, 0x9000]; }
      state.tries--;
      return [none, 0x63c0 | state.tries];
    }
    if (h.startsWith("002a8086")) {
      if (!state.verified) return [none, 0x6f00];
      state.verified = false;
      state.prompts.push("Decrypt?");
      const { priv } = await keys();
      const point = await crypto.subtle.importKey("raw", apdu.subarray(12, 44), { name: "X25519" }, false, []);
      return [new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: point }, priv, 256)), 0x9000];
    }
    return [none, 0x6d00];
  }
  function reply(data, sw) {
    const body = cat(Uint8Array.from([(data.length + 2) >> 8, (data.length + 2) & 0xff]), data, Uint8Array.from([sw >> 8, sw & 0xff]));
    for (let off = 0, seq = 0; off < body.length; seq++) {
      const f = new Uint8Array(64);
      f.set([0x01, 0x01, 0x05, seq >> 8, seq & 0xff]);
      const chunk = body.subarray(off, off + 59);
      f.set(chunk, 5);
      off += chunk.length;
      setTimeout(() => listeners.forEach((l) => l({ data: new DataView(f.buffer) })), 0);
    }
  }
  const dev = {
    opened: false, productName: "Nano S+ (simulated)", collections: [{ usagePage: 0xffa0 }],
    async open() { this.opened = true; }, async close() { this.opened = false; },
    addEventListener(t, f) { if (t === "inputreport") listeners.push(f); },
    removeEventListener(t, f) { listeners = listeners.filter((x) => x !== f); },
    async sendReport(id, frame) {
      let body = frame.subarray(5);
      if (inbox === null) { need = (body[0] << 8) | body[1]; body = body.subarray(2); inbox = new Uint8Array(); }
      inbox = cat(inbox, body);
      if (inbox.length >= need) {
        const apdu = inbox.subarray(0, need);
        inbox = null;
        const [data, sw] = await handle(apdu);
        reply(data, sw);
      }
    },
  };
  Object.defineProperty(navigator, "hid", { value: { requestDevice: async () => [dev] } });
})();
"""


def age_key(path: Path) -> tuple[str, str]:
    subprocess.run(["age-keygen", "-o", str(path)], check=True, capture_output=True)
    secret = next(x for x in path.read_text().splitlines() if x.startswith("AGE-SECRET-KEY-1"))
    recipient = subprocess.run(["age-keygen", "-y", str(path)], check=True, capture_output=True, text=True).stdout.strip()
    return secret, recipient


def ledger_page(chrome: Any, url: str, secret: str, tries: int = 3) -> tuple[Any, Any]:
    context = chrome.new_context()
    context.add_init_script(FAKE_LEDGER.replace("__PARAMS__", json.dumps({"secret": secret, "tries": tries})))
    page = context.new_page()
    page.goto(url)
    page.click("#unlock-card")
    return context, page


def test_card_route_end_to_end_with_a_simulated_ledger(chrome: Any, kitdir: Path, server: Any, tmp_path: Path) -> None:
    site, url = server
    secret, recipient = age_key(tmp_path / "ledger-key.txt")
    kit.CARD_RECIPIENTS.write_text(recipient + "\n")
    for name, value in [*SECRETS.items(), ("hints", json.dumps(HINTS))]:  # encrypted natively, as add-card-route does
        enc = subprocess.run(["age", "-e", "-r", recipient], input=kit.pad(value, 256), capture_output=True, check=True)
        (kitdir / f"{name}.card.age").write_bytes(enc.stdout)
    _web.write_site(site, MODEL)

    context, page = ledger_page(chrome, url, secret)
    requests: list[str] = []
    page.on("request", lambda r: requests.append(r.url))
    page.wait_for_selector("#work:not([hidden])")
    assert page.evaluate("window.__ledger.prompts") == []  # unlocking asks the device nothing
    page.click("#test-start")
    page.wait_for_selector("input[data-slot=card-pin]")
    assert "Lighthouse numbers" in page.inner_text("#slots")
    page.fill("input[data-slot=card-pin]", SECRETS["card-pin"])
    page.press("input[data-slot=card-pin]", "Enter")
    page.fill("input[data-slot=token-pin]", "wrong")
    page.press("input[data-slot=token-pin]", "Enter")
    assert page.input_value("#result-line").split()[3:] == ["card", "card-pin=match", "token-pin=mismatch"]
    # the hints and two slots: one confirmation of the PIN and one decryption each
    assert page.evaluate("window.__ledger.prompts") == ["Confirm PIN", "Decrypt?"] * 3
    page.select_option("#entry", "token")
    page.click("#reveal")
    page.wait_for_selector("#revealed:not([hidden])")
    assert page.inner_text("#secret") == SECRETS["token"]
    assert page.evaluate("window.__ledger.prompts.length") == 8
    assert all(r.startswith(url) for r in requests)
    context.close()

    # a Ledger whose key is not the kit's: refused before any confirmation
    other, _ = age_key(tmp_path / "other-key.txt")
    context, page = ledger_page(chrome, url, other)
    page.wait_for_function("document.getElementById('unlock-status').textContent.startsWith('Not unlocked')")
    assert "not a recipient" in page.inner_text("#unlock-status")
    assert page.is_hidden("#work")
    context.close()

    # one PIN try left: the page does not send the default PIN, the counter stays
    context, page = ledger_page(chrome, url, secret, tries=1)
    page.wait_for_selector("#work:not([hidden])")
    page.select_option("#entry", "token")
    page.click("#reveal")
    page.wait_for_selector("#revealed:not([hidden])")
    assert "tries left" in page.inner_text("#secret")
    assert page.evaluate("[window.__ledger.prompts, window.__ledger.tries]") == [[], 1]
    context.close()
