"""The browser recovery page: `myosotis-kit web DIR` writes DIR/index.html and DIR/kit/.

The page needs nothing installed: it decrypts kit files in memory with the Ledger-typed passphrase (the
kit's scrypt `<name>.ledger.age` files) or with a YubiKey through WebAuthn PRF (one touch unwraps the
browser key, browser-key.passkey-<label>.age, which opens every `<name>.browser.age`). It tests the brain
slots (uses and cue shown, the answer compared, never shown) and prints a result line for
`myosotis-slots record`; it shows any entry on demand.

DIR can be served from the domain the YubiKeys were enrolled for (setting rp_id) or opened from a disk
(the Ledger route only: WebAuthn needs an origin). The page is one file: the age implementation
(typage, vendored in myosotis/_web/age.bundle.js, rebuilt by webbuild/build.sh) and the app are inline,
allowed by their hashes in a Content-Security-Policy that permits no request but to the page's own
origin. The page holds slot names, where they are typed and kit entry names; no cue and no secret (the
cues are in the kit's encrypted hints entry). Writing the same kit twice gives the same files.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
from importlib import resources
from pathlib import Path
from typing import Any

from myosotis import _config
from myosotis import _recovery_kit as kit

RP_ID = _config.value("kit", "rp_id", "RECOVERY_KIT_RP_ID", None)
PASSPHRASE_ENTRY = _config.value("kit", "passphrase_entry", "RECOVERY_KIT_PASSPHRASE_ENTRY", None)
ROUTES = ("ledger", "browser")


def asset(name: str) -> str:
    return resources.files("myosotis").joinpath("_web", name).read_text(encoding="utf-8")


def csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def browser_keys(path: Path | None = None) -> list[dict[str, str]]:
    """`label identity` lines of the browser keys file, in file order."""
    path = path or kit.BROWSER_KEYS
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and not line.startswith("#"):
            out.append({"label": kit.check_name(parts[0]), "identity": parts[1]})
    return out


def first_recipient(path: Path) -> str | None:
    if not path.exists():
        return None
    return next((x.strip() for x in path.read_text().splitlines() if x.startswith("age1")), None)


def kit_files(base: Path | None = None) -> dict[str, Path]:
    """The files the page reads: scrypt Ledger files, browser files, wrapped browser keys."""
    base = base or kit.KIT
    out: dict[str, Path] = {}
    if not base.is_dir():
        return out
    for f in sorted(base.glob("*.age")):
        name, route = f.name.removesuffix(".age").rsplit(".", 1)
        if (route == "ledger" and kit.is_scrypt(f)) or route == "browser" or (
                name == "browser-key" and route.startswith("passkey-")):
            out[f.name] = f
    return out


def site_config(files: dict[str, Path], model: dict[str, Any] | None) -> dict[str, Any]:
    entries: dict[str, list[str]] = {}
    for fname in files:
        name, route = fname.removesuffix(".age").rsplit(".", 1)
        if route in ROUTES:
            entries.setdefault(name, []).append(route)
    slots = []
    if model is not None:
        from myosotis import _slots

        for name, s in _slots.slots(model).items():
            slots.append({"name": name, "uses": s["uses"], "kit": s["kit"], "aliases": s["aliases"]})
    keys = [k for k in browser_keys() if f"browser-key.passkey-{k['label']}.age" in files]
    return {
        "rpId": RP_ID,
        "ledgerEntry": PASSPHRASE_ENTRY,
        "browserRecipient": first_recipient(kit.BROWSER_RECIPIENTS),
        "passkeys": [{**k, "rpId": RP_ID} for k in keys],
        "entries": {k: sorted(v) for k, v in sorted(entries.items())},
        "slots": slots,
        "hints": kit.HINTS,
    }


def page(config: dict[str, Any]) -> str:
    style, bundle, app = asset("style.css"), asset("age.bundle.js"), asset("app.js")
    if "</script" in bundle.lower() or "</script" in app.lower():
        raise SystemExit("error: a script contains </script: it cannot be inlined")
    csp = ("default-src 'none'; "
           f"script-src {csp_hash(bundle)} {csp_hash(app)}; "
           f"style-src {csp_hash(style)}; "
           "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    data = json.dumps(config, ensure_ascii=False, indent=1).replace("</", "<\\/")
    html = asset("page.html")
    for key, value in (("{{CSP}}", csp), ("{{STYLE}}", style), ("{{CONFIG}}", data),
                       ("{{AGE}}", bundle), ("{{APP}}", app)):
        html = html.replace(key, value)
    return html


def write_site(dest: Path, model: dict[str, Any] | None) -> int:
    """Write dest/index.html and dest/kit/; files in dest/kit/ the kit no longer has are removed.
    Returns the number of files written or removed (0: the site was already up to date)."""
    files = kit_files()
    changed = 0
    (dest / "kit").mkdir(parents=True, exist_ok=True)
    for fname, src in files.items():
        target = dest / "kit" / fname
        if not target.exists() or target.read_bytes() != src.read_bytes():
            shutil.copyfile(src, target)
            changed += 1
    for old in sorted((dest / "kit").glob("*.age")):
        if old.name not in files:
            old.unlink()
            changed += 1
    html = page(site_config(files, model))
    index = dest / "index.html"
    if not index.exists() or index.read_text(encoding="utf-8") != html:
        tmp = index.with_suffix(".part")
        tmp.write_text(html, encoding="utf-8")
        os.replace(tmp, index)
        changed += 1
    return changed


def cmd_web(dest: Path) -> int:
    model = json.loads(kit.MODEL.read_text()) if kit.MODEL is not None and kit.MODEL.exists() else None
    if not kit_files():
        raise SystemExit(f"error: no scrypt Ledger file and no browser file in {kit.KIT}: nothing for a browser")
    write_site(dest, model)
    return 0
