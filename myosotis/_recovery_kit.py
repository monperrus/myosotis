"""Recovery kit: a second route to every memorized secret, rooted in hardware.

Each secret is stored two to four times, age-encrypted:
  <name>.ledger.age    a passphrase typed by a hardware password manager such as the Ledger password app
                       (rebuildable from the seed; needs
                       only plain age, for a fresh machine), or to a key inside the Ledger app "age"
  <name>.yubikey.age   to the YubiKey (age-plugin-yubikey), PIN + touch to decrypt
  <name>.card.age      when the card recipients file has a recipient: to the curve25519 key the Ledger OpenPGP app
                       derives from the seed (age-plugin-openpgp-card), decrypted on the device after a confirm
  <name>.browser.age   when the browser recipients file has a recipient: to the browser key, an X25519 key that
                       exists only wrapped, as browser-key.passkey-<label>.age, by a YubiKey's WebAuthn PRF (one
                       browser key per domain the page is served from, every one a recipient); the
                       page `myosotis-kit web` writes decrypts it with one touch (myosotis/_web.py)
Plaintext is padded to 256 bytes (8192 with --stdin) so the ciphertexts do not reveal the secret's length.
Secrets are read from the terminal without echo, or from a pipe with --stdin; they never go through argv,
environment or disk.

  myosotis-kit add NAME               type the secret twice, then the kit passphrase (Ledger) twice
  CMD | myosotis-kit add NAME --stdin a multi-line secret from a pipe (e.g. TOTP seeds), up to 8192 bytes
  myosotis-kit list [--json]          names and where each copy is (local, drive, each remote)
  myosotis-kit verify NAME --route R  decrypt (R = ledger | yubikey | card), type the secret, prints match/MISMATCH
  myosotis-kit show NAME --route R    decrypt and print the secret (actual recovery)
  myosotis-kit sync                   copy the kit to the backup drive (if mounted) and to every remote, with
                                         an encrypted bundle of a git repository (docs and tools), if configured
  myosotis-kit migrate-ledger         re-encrypt the passphrase-based Ledger files to the device-held key
  myosotis-kit add-card-route         add the card file of every entry that lacks one (read via the YubiKey)
  myosotis-kit add-browser-route      add the browser file of every entry that lacks one (read via the YubiKey);
                                         --all: every entry, after a browser recipient was added
  myosotis-kit web DIR                write the browser recovery page and the kit files it reads into DIR
  myosotis-kit hints --route R        show the hints (a word per secret), only with the Ledger or a YubiKey
  myosotis-kit hint NAME --route R    set (or, empty, remove) the hint of NAME; rewrites the hints entry

Settings: an environment variable, else the [kit] table of the config file ($MYOSOTIS_CONFIG, default
~/.config/myosotis/config.toml), else the default:
  dir                $RECOVERY_KIT_DIR                 ~/.local/share/myosotis/kit (0700)
  recipients         $RECOVERY_KIT_RECIPIENTS          ~/.config/myosotis/age-recipients (YubiKey recipients)
  identity           $RECOVERY_KIT_IDENTITY            ~/.config/myosotis/age-identity (YubiKey identity stubs)
  ledger_recipients  $RECOVERY_KIT_LEDGER_RECIPIENTS   ~/.config/myosotis/ledger-recipients.txt
  ledger_identity    $RECOVERY_KIT_LEDGER_IDENTITY     ~/.config/myosotis/ledger-identity
  card_recipients    $RECOVERY_KIT_CARD_RECIPIENTS     ~/.config/myosotis/card-recipients.txt
  browser_recipients $RECOVERY_KIT_BROWSER_RECIPIENTS  ~/.config/myosotis/browser-recipients.txt
  browser_keys       $RECOVERY_KIT_BROWSER_KEYS        ~/.config/myosotis/browser-keys.txt (`label rp_id identity`
                                                       per enrolled YubiKey, identity AGE-PLUGIN-FIDO2PRF-1...)
  rp_id              $RECOVERY_KIT_RP_ID               none: the domain the browser page is served from
  passphrase_entry   $RECOVERY_KIT_PASSPHRASE_ENTRY    none: the password manager entry that types the kit
                                                       passphrase, named in every passphrase prompt
  drive_mount        -                                 none: a removable drive's mount point
  drive_dir          $RECOVERY_KIT_DRIVE_DIR           none: where on the drive the kit is copied
  remotes            $RECOVERY_KIT_REMOTES             none: {name = "rsync destination"} (env: "name=dest ...")
  stamps             $RECOVERY_KIT_STAMPS              ~/.local/state/myosotis/stamps
  model              $RECOVERY_KIT_MODEL               none: a stores.json, to name the YubiKeys
  repo               $RECOVERY_KIT_REPO                none: a git repository bundled by sync
  repo_recipients    -                                 <repo>/backup-recipients.txt
  repo_bundle        -                                 repo.age (the bundle's file name in the kit)
An empty environment variable disables a setting.
"""
from __future__ import annotations

import argparse
import getpass
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from myosotis import _config

PAD = 256
PAD_STDIN = 8192
ROUTES = ("ledger", "yubikey", "card")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def setting(key: str, env: str | None, default: str | None = None) -> Path:
    p = _config.path("kit", key, env, default)
    return p if p is not None else Path("/nonexistent/myosotis-unset")


def optional(key: str, env: str | None) -> Path | None:
    return _config.path("kit", key, env)


def remotes() -> dict[str, str]:
    """name -> rsync destination: independent off-site copies of the kit."""
    raw = _config.value("kit", "remotes", "RECOVERY_KIT_REMOTES", {})
    if isinstance(raw, str):
        return dict(r.split("=", 1) for r in raw.split())
    return {str(k): str(v) for k, v in raw.items()}


KIT = setting("dir", "RECOVERY_KIT_DIR", "~/.local/share/myosotis/kit")
RECIPIENTS = setting("recipients", "RECOVERY_KIT_RECIPIENTS", "~/.config/myosotis/age-recipients")
IDENTITY = setting("identity", "RECOVERY_KIT_IDENTITY", "~/.config/myosotis/age-identity")
DRIVE_MOUNT = optional("drive_mount", None)
DRIVE_KIT = optional("drive_dir", "RECOVERY_KIT_DRIVE_DIR")
REMOTES = remotes()
STAMPS = setting("stamps", "RECOVERY_KIT_STAMPS", "~/.local/state/myosotis/stamps")


def pad(secret: str | bytes, size: int = PAD) -> bytes:
    raw = secret.encode() if isinstance(secret, str) else secret
    if not raw or b"\0" in raw or len(raw) > size:
        raise SystemExit(f"error: a secret is 1 to {size} bytes, without NUL")
    return raw + b"\0" * (size - len(raw))


def unpad(raw: bytes) -> str:
    return raw.rstrip(b"\0").decode()


def check_name(name: str) -> str:
    if not NAME_RE.match(name):
        raise SystemExit("error: NAME is lowercase letters, digits and dashes (e.g. unix-password)")
    return name


def kit_file(name: str, route: str, base: Path = KIT) -> Path:
    return base / f"{name}.{route}.age"


def age(args: list[str], data: bytes) -> bytes:
    """Run age; it reads a passphrase or the YubiKey PIN from /dev/tty itself."""
    out = subprocess.run(["age", *args], input=data, capture_output=True, check=False)
    if out.returncode:
        err = out.stderr.decode().strip()
        if "openpgp-card plugin: failed to read line: EOF" in err:
            # seen when the Ledger had a confirmation pending (or locked itself) during the decryption
            err += "\nhint: answer or reject any prompt left on the Ledger, unlock it, open its OpenPGP app, retry"
        raise SystemExit(f"error: age failed: {err}")
    return out.stdout


def ask_secret(prompt: str) -> str:
    a = getpass.getpass(prompt)
    if a != getpass.getpass("again: "):
        raise SystemExit("error: the two entries differ")
    return a


# The Ledger route has two forms. Preferred: a key derived from the seed that never leaves the
# Ledger (age-plugin-ledger + the Ledger app "age"): encryption needs only its public recipient
# (the ledger_recipients file), decryption asks the device, with a confirmation on
# its screen, so there is nothing for a keylogger to capture. Legacy: an age scrypt passphrase typed
# by a hardware password manager (e.g. the Ledger password app), which travels as USB keystrokes.
LEDGER_RECIPIENTS = setting("ledger_recipients", "RECOVERY_KIT_LEDGER_RECIPIENTS", "~/.config/myosotis/ledger-recipients.txt")
LEDGER_IDENTITY = setting("ledger_identity", "RECOVERY_KIT_LEDGER_IDENTITY", "~/.config/myosotis/ledger-identity")


def ledger_device_route() -> bool:
    return LEDGER_RECIPIENTS.exists() and any(
        line.startswith("age1") for line in LEDGER_RECIPIENTS.read_text().splitlines())


def passphrase_prompt(times: str = "") -> str:
    """The prompt before age asks for the kit passphrase, naming the password manager entry if set."""
    entry = str(_config.value("kit", "passphrase_entry", "RECOVERY_KIT_PASSPHRASE_ENTRY", "") or "")
    which = f"its entry '{entry}'" if entry else "it"
    return f"kit passphrase: let the hardware password manager type {which}{times}"


def encrypt_ledger(data: bytes) -> bytes:
    if ledger_device_route():
        return age(["-e", "-R", str(LEDGER_RECIPIENTS)], data)
    print(passphrase_prompt(", twice"), file=sys.stderr)
    return age(["-e", "-p"], data)


def is_scrypt(f: Path) -> bool:
    return b"\n-> scrypt " in f.read_bytes()[:400]


def ledger_identity() -> Path:
    """The plugin's identity stub (not a secret); asked from the plugged-in Ledger when missing."""
    if LEDGER_IDENTITY.exists():
        return LEDGER_IDENTITY
    out = subprocess.run(["age-plugin-ledger", "--identity"], capture_output=True, text=True, check=False, timeout=60)
    if out.returncode or "AGE-PLUGIN-LEDGER-" not in out.stdout:
        raise SystemExit("error: no Ledger identity: plug in and unlock a Ledger, open its 'age' app")
    LEDGER_IDENTITY.parent.mkdir(parents=True, exist_ok=True)
    LEDGER_IDENTITY.write_text(out.stdout)
    return LEDGER_IDENTITY


# The card route: the Ledger OpenPGP app, SEED mode, curve25519 decryption key in slot 1, so a reinstall
# regenerates the same key. Its recipient is public (the card_recipients file). The plugin's identity stub names the card ident, which changes with every app
# reinstall, so it is asked from the plugged-in card at each use, never cached.
CARD_RECIPIENTS = setting("card_recipients", "RECOVERY_KIT_CARD_RECIPIENTS", "~/.config/myosotis/card-recipients.txt")
CARD_IDENTITY = os.environ.get("RECOVERY_KIT_CARD_IDENTITY", "")  # tests: a plain age key instead of the card

# The browser route: entries encrypted to one X25519 key that no native tool holds. The recovery page
# creates it, wraps it under each enrolled YubiKey's WebAuthn PRF (browser-key.passkey-<label>.age, one
# touch to unwrap) and shows its recipient, which goes into the browser recipients file.
BROWSER_RECIPIENTS = setting("browser_recipients", "RECOVERY_KIT_BROWSER_RECIPIENTS",
                             "~/.config/myosotis/browser-recipients.txt")
BROWSER_KEYS = setting("browser_keys", "RECOVERY_KIT_BROWSER_KEYS", "~/.config/myosotis/browser-keys.txt")


def card_route() -> bool:
    return CARD_RECIPIENTS.exists() and any(
        line.startswith("age1") for line in CARD_RECIPIENTS.read_text().splitlines())


def browser_route() -> bool:
    return BROWSER_RECIPIENTS.exists() and any(
        line.startswith("age1") for line in BROWSER_RECIPIENTS.read_text().splitlines())


def card_stubs(plugin_output: str) -> str:
    return "".join(line + "\n" for line in plugin_output.splitlines() if line.startswith("AGE-PLUGIN-OPENPGP-CARD-"))


def card_identity() -> Path:
    """An identity file for the card route; a temporary one (to unlink) unless CARD_IDENTITY is set."""
    if CARD_IDENTITY:
        return Path(CARD_IDENTITY)
    try:
        out = subprocess.run(["age-plugin-openpgp-card"], capture_output=True, text=True, check=False, timeout=60)
    except FileNotFoundError:
        raise SystemExit("error: age-plugin-openpgp-card is not installed (plan-ledger-openpgp-route.md)") from None
    stubs = card_stubs(out.stdout)
    if not stubs:
        raise SystemExit("error: no OpenPGP card key: plug in and unlock the Ledger, open its OpenPGP app")
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp"))
    fd, path = tempfile.mkstemp(prefix="recovery-kit-card-", dir=runtime)
    with os.fdopen(fd, "w") as f:
        f.write(stubs)
    return Path(path)


def store(name: str, data: bytes) -> None:
    """Write every route of one entry (replacing them)."""
    KIT.mkdir(parents=True, exist_ok=True)
    KIT.chmod(0o700)
    blobs = [("yubikey", age(["-e", "-R", str(RECIPIENTS)], data))]
    if card_route():
        blobs.append(("card", age(["-e", "-R", str(CARD_RECIPIENTS)], data)))
    if browser_route():
        blobs.append(("browser", age(["-e", "-R", str(BROWSER_RECIPIENTS)], data)))
    blobs.append(("ledger", encrypt_ledger(data)))
    for route, blob in blobs:
        f = kit_file(name, route)
        f.write_bytes(blob)
        f.chmod(0o600)


def cmd_add(name: str, from_stdin: bool = False) -> int:
    check_name(name)
    if name == HINTS:
        raise SystemExit(f"error: {HINTS} is managed by the hint command")
    if any(kit_file(name, r).exists() for r in ROUTES):
        raise SystemExit(f"error: {name} is already in the kit; remove its files first to replace it")
    data = pad(sys.stdin.buffer.read(), PAD_STDIN) if from_stdin else pad(ask_secret(f"secret for {name}: "))
    store(name, data)
    return 0


# Hints live in the kit, not in any document: reading one takes a physical secret (the Ledger, or a
# YubiKey and its PIN), so a leaked document says nothing about how a secret was chosen or reused.
HINTS = "hints"


def read_hints(route: str) -> dict[str, str]:
    if not kit_file(HINTS, route).exists():
        return {}
    return json.loads(decrypt(HINTS, route) or "{}")


def cmd_migrate_ledger() -> int:
    """Re-encrypt every legacy (scrypt) Ledger file to the device-held Ledger key, reading each entry
    through the YubiKey route. The old file is kept as NAME.ledger.scrypt-retired (not synced) until
    the operator deletes it after a drill."""
    if not ledger_device_route():
        raise SystemExit(f"error: no age1 recipient in {LEDGER_RECIPIENTS}: run age-plugin-ledger --list first")
    done = 0
    legacy = [f for f in sorted(KIT.glob("*.ledger.age")) if is_scrypt(f)]
    if not legacy:
        return 0
    identity = yubikey_identity()
    try:
        for f in legacy:
            name = f.name.removesuffix(".ledger.age")
            raw = age(["-d", "-i", str(identity), str(kit_file(name, "yubikey"))], b"")
            new = age(["-e", "-R", str(LEDGER_RECIPIENTS)], raw)
            f.rename(f.with_name(f"{name}.ledger.scrypt-retired"))
            f.write_bytes(new)
            f.chmod(0o600)
            done += 1
    finally:
        if identity != IDENTITY:
            identity.unlink()
    if done:
        print(f"{done} entries moved to the device-held Ledger key; drill one, then delete *.scrypt-retired")
    return 0


def add_route(route: str, recipients: Path, every: bool = False) -> int:
    """Encrypt to `recipients` every entry that has no `route` file yet (with `every`, every entry: after
    a recipient was added), reading it through the YubiKey route; the other routes' files are left as
    they are. Silent when there is nothing to add."""
    todo = [f.name.removesuffix(".yubikey.age") for f in sorted(KIT.glob("*.yubikey.age"))]
    todo = [n for n in todo if every or not kit_file(n, route).exists()]
    if not todo:
        return 0
    identity = yubikey_identity()
    try:
        for name in todo:
            raw = age(["-d", "-i", str(identity), str(kit_file(name, "yubikey"))], b"")
            f = kit_file(name, route)
            f.write_bytes(age(["-e", "-R", str(recipients)], raw))
            f.chmod(0o600)
    finally:
        if identity != IDENTITY:
            identity.unlink()
    print(f"{len(todo)} entries got a {route} route")
    return 0


def cmd_add_card_route() -> int:
    if not card_route():
        raise SystemExit(f"error: no age1 recipient in {CARD_RECIPIENTS}: run age-plugin-openpgp-card first")
    return add_route("card", CARD_RECIPIENTS)


def cmd_add_browser_route(every: bool = False) -> int:
    if not browser_route():
        raise SystemExit(f"error: no age1 recipient in {BROWSER_RECIPIENTS}: enrol a YubiKey in the browser page "
                         "first (myosotis-kit web)")
    return add_route("browser", BROWSER_RECIPIENTS, every)


def cmd_hints(route: str) -> int:
    for name, hint in sorted(read_hints(route).items()):
        print(f"{name}: {hint}")
    return 0


def cmd_hint(name: str, route: str) -> int:
    hints = read_hints(route)
    text = input(f"hint for {check_name(name)} (a word that brings it back, never the secret; empty removes it): ")
    if text.strip():
        hints[name] = text.strip()
    else:
        hints.pop(name, None)
    store(HINTS, pad(json.dumps(hints, ensure_ascii=False), PAD_STDIN))
    return 0


MODEL = setting("model", "RECOVERY_KIT_MODEL")


def yubikeys(model: Path = MODEL) -> dict[str, str]:
    """serial -> how a person names the key: nickname, colour and location, never the serial."""
    try:
        nodes = json.loads(model.read_text())["nodes"]
    except (OSError, ValueError, KeyError):
        return {}
    out = {}
    for node in nodes.values():
        if node.get("serial"):
            parts = [node.get("nickname") or "YubiKey", node.get("color"), node.get("location")]
            out[str(node["serial"])] = f"{parts[0]} ({', '.join(p for p in parts[1:] if p)})"
    return out


def identity_blocks(text: str) -> list[tuple[str, str]]:
    """(serial, block) for each age-plugin-yubikey identity stub, with its comment lines."""
    blocks, current, serial = [], [], ""
    for line in text.splitlines(keepends=True):
        current.append(line)
        if m := re.search(r"Serial: (\d+)", line):
            serial = m.group(1)
        if line.startswith("AGE-PLUGIN-YUBIKEY-"):
            blocks.append((serial, "".join(current)))
            current, serial = [], ""
    return blocks


def connected_serials() -> list[str] | None:
    """Serials of the YubiKeys plugged in now, or None when ykman cannot tell."""
    if not shutil.which("ykman"):
        return None
    out = subprocess.run(["ykman", "list", "--serials"], capture_output=True, text=True, check=False, timeout=20)
    return out.stdout.split() if out.returncode == 0 else None


CUES = optional("cues", "RECOVERY_KIT_CUES")
PIN_CUE = str(_config.value("kit", "pin_cue", "RECOVERY_KIT_PIN_CUE", "") or "")


def pin_cue() -> str | None:
    """The cue of the YubiKey PIN: the `pin_cue` line of the cue file (`name: cue` lines, e.g. from
    `myosotis-slots cues`), shown before age asks the PIN. None when not configured or not found."""
    if not (CUES and PIN_CUE):
        return None
    try:
        fd = os.open(CUES, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd) as f:
        for line in f:
            name, sep, cue = line.partition(":")
            if sep and name.strip() == PIN_CUE:
                return cue.strip()
    return None


def yubikey_identity() -> Path:
    """An identity file holding only the stubs of the plugged-in YubiKeys, so age-plugin-yubikey never
    asks for a key that is not there; the operator is told which key is used, by its name."""
    names = yubikeys()
    blocks = identity_blocks(IDENTITY.read_text())
    if not blocks:  # not a YubiKey identity file (e.g. a plain age key)
        return IDENTITY
    plugged = connected_serials()
    if plugged is None:
        return IDENTITY
    usable = [(s, b) for s, b in blocks if s in plugged]
    if not usable:
        wanted = ", ".join(names.get(s, "an enrolled YubiKey") for s, _ in blocks)
        raise SystemExit(f"error: no enrolled YubiKey is plugged in; plug one of: {wanted}")
    for s, _ in usable:
        print(f"using {names.get(s, 'the plugged-in YubiKey')}: its PIN, then touch it", file=sys.stderr)
    if cue := pin_cue():
        print(f"   PIN cue: {cue}", file=sys.stderr)
        os.environ["PIN_CUE_SHOWN"] = "1"  # a wrapper around age need not show it again
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp"))
    fd, path = tempfile.mkstemp(prefix="recovery-kit-identity-", dir=runtime)
    with os.fdopen(fd, "w") as f:
        f.write("".join(b for _, b in usable))
    return Path(path)


def decrypt(name: str, route: str, base: Path = KIT) -> str:
    f = kit_file(check_name(name), route, base)
    if not f.exists():
        raise SystemExit(f"error: {f} does not exist")
    if route == "ledger" and is_scrypt(f):
        print(passphrase_prompt(), file=sys.stderr)
        return unpad(age(["-d", str(f)], b""))
    if route == "ledger":
        print("Ledger: unlock it, open the 'age' app, confirm on its screen", file=sys.stderr)
        return unpad(age(["-d", "-i", str(ledger_identity()), str(f)], b""))
    if route == "card":
        print("Ledger: unlock it, open the OpenPGP app, confirm on its screen", file=sys.stderr)
        identity = card_identity()
        try:
            return unpad(age(["-d", "-i", str(identity), str(f)], b""))
        finally:
            if not CARD_IDENTITY:
                identity.unlink()
    identity = yubikey_identity()
    try:
        return unpad(age(["-d", "-i", str(identity), str(f)], b""))
    finally:
        if identity != IDENTITY:
            identity.unlink()


def cmd_verify(name: str, route: str) -> int:
    secret = decrypt(name, route)
    typed = getpass.getpass(f"type {name} to compare: ")
    ok = hmac.compare_digest(secret.encode(), typed.encode())
    print("match" if ok else "MISMATCH")
    return 0 if ok else 1


def cmd_show(name: str, route: str) -> int:
    print(decrypt(name, route))
    return 0


def inventory() -> dict[str, dict[str, list[str]]]:
    names: dict[str, dict[str, list[str]]] = {}
    places = {"local": KIT, "drive": DRIVE_KIT, **{name: STAMPS / name for name in REMOTES}}
    for place, base in places.items():
        if base is None or not base.is_dir():
            continue
        for f in sorted(base.glob("*.age")):
            name, route = f.name.removesuffix(".age").rsplit(".", 1)
            names.setdefault(name, {}).setdefault(place, []).append(route)
    return names


def cmd_list(as_json: bool) -> int:
    inv = inventory()
    if as_json:
        json.dump(inv, sys.stdout, indent=1, sort_keys=True)
        print()
        return 0
    for name, where in sorted(inv.items()):
        print(name + "  " + "  ".join(f"{p}:{'+'.join(sorted(r))}" for p, r in sorted(where.items())))
    return 0


# A git repository (docs and tools) can travel with the kit, encrypted to its own recipients: after
# losing the computer and the drive, the recovery instructions must not be only inside the encrypted
# $HOME copy they explain how to open. Unset or RECOVERY_KIT_REPO="" disables it.
REPO = optional("repo", "RECOVERY_KIT_REPO")
REPO_RECIPIENTS = optional("repo_recipients", None)
REPO_BUNDLE = str(_config.value("kit", "repo_bundle", None, "repo.age"))


def bundle_repo() -> None:
    if REPO is None or not (REPO / ".git").exists() or not KIT.is_dir():
        return
    bundle = subprocess.run(["git", "-C", REPO, "bundle", "create", "-", "--all"], capture_output=True, check=False)
    if bundle.returncode:
        print(f"myosotis-kit: git bundle failed: {bundle.stderr.decode().strip()}", file=sys.stderr)
        return
    recipients = REPO_RECIPIENTS or REPO / "backup-recipients.txt"
    out = KIT / REPO_BUNDLE
    out.write_bytes(age(["-e", "-R", str(recipients)], bundle.stdout))
    out.chmod(0o600)


def cmd_sync() -> int:
    if any(KIT.glob("*.age")) if KIT.is_dir() else False:
        bundle_repo()
    files = sorted(KIT.glob("*.age")) if KIT.is_dir() else []
    if not files:
        return 0
    # the drive: when its mount point is mounted, or always when the directory is given by the environment
    if DRIVE_KIT is not None and ((DRIVE_MOUNT is not None and os.path.ismount(DRIVE_MOUNT))
                                  or os.environ.get("RECOVERY_KIT_DRIVE_DIR")):
        DRIVE_KIT.mkdir(parents=True, exist_ok=True)
        DRIVE_KIT.chmod(0o700)
        for f in files:
            shutil.copy2(f, DRIVE_KIT / f.name)
    rc = 0
    for name, dest in REMOTES.items():
        out = subprocess.run(["rsync", "-a", "--chmod=D700,F600", *map(str, files), dest],
                             capture_output=True, text=True, check=False)
        if out.returncode:
            print(f"myosotis-kit: rsync to {dest} failed: {out.stderr.strip()}", file=sys.stderr)
            rc = 1
            continue
        # a remote cannot be globbed from here: an empty stamp per file records the copy for myosotis-audit
        (STAMPS / name).mkdir(parents=True, exist_ok=True)
        for f in files:
            (STAMPS / name / f.name).touch()
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add")
    add.add_argument("name")
    add.add_argument("--stdin", action="store_true", help=f"read the secret from a pipe (up to {PAD_STDIN} bytes)")
    ls = sub.add_parser("list")
    ls.add_argument("--json", action="store_true")
    for c in ("verify", "show"):
        p = sub.add_parser(c)
        p.add_argument("name")
        p.add_argument("--route", choices=ROUTES, required=True)
    sub.add_parser("sync")
    sub.add_parser("migrate-ledger", help="move legacy passphrase files to the device-held Ledger key")
    sub.add_parser("add-card-route", help="add the card file of every entry that lacks one")
    ab = sub.add_parser("add-browser-route", help="add the browser file of every entry that lacks one")
    ab.add_argument("--all", action="store_true", help="re-encrypt every entry (after adding a browser recipient)")
    w = sub.add_parser("web", help="write the browser recovery page and the kit files it reads")
    w.add_argument("dest", type=Path)
    hs = sub.add_parser("hints", help="show every hint (needs the Ledger or a YubiKey)")
    hs.add_argument("--route", choices=ROUTES, required=True)
    h = sub.add_parser("hint", help="set or remove the hint of one secret")
    h.add_argument("name")
    h.add_argument("--route", choices=ROUTES, required=True, help="route to read the current hints")
    a = ap.parse_args(argv)
    if a.cmd == "migrate-ledger":
        return cmd_migrate_ledger()
    if a.cmd == "add-card-route":
        return cmd_add_card_route()
    if a.cmd == "add-browser-route":
        return cmd_add_browser_route(a.all)
    if a.cmd == "web":
        from myosotis import _web

        return _web.cmd_web(a.dest)
    if a.cmd == "hints":
        return cmd_hints(a.route)
    if a.cmd == "hint":
        return cmd_hint(a.name, a.route)
    if a.cmd == "add":
        return cmd_add(a.name, a.stdin)
    if a.cmd == "list":
        return cmd_list(a.json)
    if a.cmd == "verify":
        return cmd_verify(a.name, a.route)
    if a.cmd == "show":
        return cmd_show(a.name, a.route)
    return cmd_sync()


if __name__ == "__main__":
    sys.exit(main())
