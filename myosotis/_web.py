"""The browser recovery page: `myosotis-kit web DIR` writes DIR/index.html and DIR/kit/.

The page needs nothing installed and offers two routes. With the Ledger's OpenPGP app over WebHID
(Chrome, Chromium), it opens the `<name>.card.age` files: the X25519 key exchange happens on the device,
one "Decrypt?" approval per file, and the page never holds a key that opens another file. With the
passphrase the Ledger types (any browser), it opens the scrypt `<name>.ledger.age` files. It tests the brain
slots (uses and cue shown, the answer compared, never shown) and prints a result line for
`myosotis-slots record`; it shows any entry on demand.

DIR can be served from a web server or opened from a disk. The page is one file: the age implementation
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

PASSPHRASE_ENTRY = _config.value("kit", "passphrase_entry", "RECOVERY_KIT_PASSPHRASE_ENTRY", None)
ROUTES = ("card", "ledger")


def asset(name: str) -> str:
    return resources.files("myosotis").joinpath("_web", name).read_text(encoding="utf-8")


def csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def card_recipients() -> list[str]:
    """The age X25519 recipients of the card files (public): the page checks the Ledger's key against them."""
    if not kit.CARD_RECIPIENTS.exists():
        return []
    return [line.strip() for line in kit.CARD_RECIPIENTS.read_text().splitlines() if line.startswith("age1")]


def kit_files(base: Path | None = None) -> dict[str, Path]:
    """The files the page reads: the card files and the scrypt Ledger files."""
    base = base or kit.KIT
    out: dict[str, Path] = {}
    if not base.is_dir():
        return out
    for f in sorted(base.glob("*.age")):
        if f.name.endswith(".card.age") or (f.name.endswith(".ledger.age") and kit.is_scrypt(f)):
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
    return {
        "ledgerEntry": PASSPHRASE_ENTRY,
        "cardRecipients": card_recipients(),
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
        raise SystemExit(f"error: no card file and no scrypt Ledger file in {kit.KIT}: nothing for a browser")
    write_site(dest, model)
    return 0
