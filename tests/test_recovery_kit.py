"""Tests for myosotis-kit, driven through a pseudo-terminal like a real operator."""
from __future__ import annotations

import json
import os
import pty
import select
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT = ["-m", "myosotis._recovery_kit"]
PASS = "kitpassphrase0123456789abcd"

pytestmark = pytest.mark.skipif(not shutil.which("age") or not shutil.which("age-keygen"), reason="age not installed")


def converse(args: list[str], env: dict[str, str], answers: list[tuple[str, str]], pipe: str = "") -> tuple[int, str]:
    """Run the tool on a pty (stdin from `pipe` when given); each (prompt substring, reply) is answered in order."""
    pid, fd = pty.fork()
    if pid == 0:
        if pipe:
            r, w = os.pipe()
            os.write(w, pipe.encode())
            os.close(w)
            os.dup2(r, 0)
        os.execve(sys.executable, [sys.executable, *KIT, *args], env)
    out, pending = "", list(answers)
    while True:
        r, _, _ = select.select([fd], [], [], 20)
        if not r:
            break
        try:
            chunk = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        while pending and pending[0][0] in out:
            prompt, reply = pending.pop(0)
            out = out.split(prompt, 1)[1]
            os.write(fd, (reply + "\n").encode())
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), out


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    key = tmp_path / "key.txt"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    rcp = tmp_path / "recipients"
    rcp.write_text(subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True,
                                  text=True).stdout)
    return {**os.environ, "RECOVERY_KIT_DIR": str(tmp_path / "kit"), "RECOVERY_KIT_RECIPIENTS": str(rcp),
            "RECOVERY_KIT_IDENTITY": str(key), "RECOVERY_KIT_DRIVE_DIR": str(tmp_path / "drive"),
            "RECOVERY_KIT_STAMPS": str(tmp_path / "stamps"),
            "RECOVERY_KIT_REMOTES": f"alpha={tmp_path}/remote1/ beta={tmp_path}/remote2/",
            "RECOVERY_KIT_REPO": "", "MYOSOTIS_CONFIG": str(tmp_path / "no-config.toml"), "RECOVERY_KIT_LEDGER_RECIPIENTS": str(tmp_path / "no-ledger-recipients"),
            "RECOVERY_KIT_CARD_RECIPIENTS": str(tmp_path / "no-card-recipients"),
            "RECOVERY_KIT_BROWSER_RECIPIENTS": str(tmp_path / "no-browser-recipients"),
            "RECOVERY_KIT_BROWSER_KEYS": str(tmp_path / "no-browser-keys")}


def add(env: dict[str, str], name: str, secret: str) -> int:
    rc, _ = converse(["add", name], env, [("secret for", secret), ("again", secret),
                                          ("Enter passphrase", PASS), ("Confirm passphrase", PASS)])
    return rc


def test_add_then_both_routes_decrypt(env: dict[str, str]) -> None:
    assert add(env, "unix-password", "hunter2 with spaces") == 0
    rc, out = converse(["verify", "unix-password", "--route", "yubikey"], env, [("type unix-password", "hunter2 with spaces")])
    assert rc == 0 and "match" in out
    rc, out = converse(["verify", "unix-password", "--route", "ledger"], env,
                       [("Enter passphrase", PASS), ("type unix-password", "hunter2 with spaces")])
    assert rc == 0 and "match" in out


def test_wrong_secret_is_a_mismatch(env: dict[str, str]) -> None:
    assert add(env, "pin", "123456") == 0
    rc, out = converse(["verify", "pin", "--route", "yubikey"], env, [("type pin", "654321")])
    assert rc == 1 and "MISMATCH" in out


def test_ciphertext_hides_length(env: dict[str, str]) -> None:
    assert add(env, "short", "a") == 0
    assert add(env, "long", "b" * 200) == 0
    kit = Path(env["RECOVERY_KIT_DIR"])
    assert (kit / "short.yubikey.age").stat().st_size == (kit / "long.yubikey.age").stat().st_size
    assert (kit / "short.ledger.age").stat().st_size == (kit / "long.ledger.age").stat().st_size
    assert oct(kit.stat().st_mode & 0o777) == "0o700"


def test_add_refuses_overwrite(env: dict[str, str]) -> None:
    assert add(env, "x", "one") == 0
    assert add(env, "x", "two") != 0


def test_sync_copies_to_drive_and_remote_and_lists(env: dict[str, str]) -> None:
    assert add(env, "x", "one") == 0
    out = subprocess.run([sys.executable, *KIT, "sync"], env=env, capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stderr
    assert (Path(env["RECOVERY_KIT_DRIVE_DIR"]) / "x.ledger.age").exists()
    root = Path(env["RECOVERY_KIT_STAMPS"]).parent
    assert (root / "remote1/x.yubikey.age").exists() and (root / "remote2/x.ledger.age").exists()
    ls = subprocess.run([sys.executable, *KIT, "list"], env=env, capture_output=True, text=True, check=True)
    assert ls.stdout.strip() == ("x  alpha:ledger+yubikey  beta:ledger+yubikey  "
                                 "drive:ledger+yubikey  local:ledger+yubikey")


def test_sync_reports_a_failed_remote_and_still_copies_the_others(env: dict[str, str]) -> None:
    assert add(env, "x", "one") == 0
    root = Path(env["RECOVERY_KIT_STAMPS"]).parent
    env = {**env, "RECOVERY_KIT_REMOTES": f"bad=/nonexistent/dir/ beta={root}/remote2/"}
    out = subprocess.run([sys.executable, *KIT, "sync"], env=env, capture_output=True, text=True, check=False)
    assert out.returncode == 1 and "/nonexistent/dir/" in out.stderr
    assert (root / "remote2/x.ledger.age").exists()
    assert not (Path(env["RECOVERY_KIT_STAMPS"]) / "bad").exists()


def test_bad_name_rejected(env: dict[str, str]) -> None:
    out = subprocess.run([sys.executable, *KIT, "add", "../evil"], env=env, capture_output=True, text=True,
                         check=False)
    assert out.returncode != 0 and "NAME" in out.stderr


def test_stdin_secret_multiline(env: dict[str, str]) -> None:
    seeds = "otpauth://totp/a?secret=AAAA\notpauth://totp/b?secret=BBBB\n"
    rc, _ = converse(["add", "totp-seeds", "--stdin"], env,
                     [("Enter passphrase", PASS), ("Confirm passphrase", PASS)], pipe=seeds)
    assert rc == 0
    out = subprocess.run([sys.executable, *KIT, "show", "totp-seeds", "--route", "yubikey"], env=env,
                         capture_output=True, text=True, check=True)
    assert out.stdout == seeds + "\n"


STUBS = """#       Serial: 111, Slot: 2
#         Name: a
AGE-PLUGIN-YUBIKEY-AAA
#       Serial: 222, Slot: 1
AGE-PLUGIN-YUBIKEY-BBB
"""


def test_identity_blocks_and_names(tmp_path: Path) -> None:
    from myosotis import _recovery_kit as rk
    blocks = rk.identity_blocks(STUBS)
    assert [s for s, _ in blocks] == ["111", "222"]
    assert blocks[1][1].strip().endswith("AGE-PLUGIN-YUBIKEY-BBB") and "AAA" not in blocks[1][1]
    model = tmp_path / "stores.json"
    model.write_text(json.dumps({"nodes": {
        "k1": {"kind": "device", "serial": 111, "nickname": "Keychain", "color": "blue", "location": "with-me"},
        "k2": {"kind": "device", "serial": 222, "location": "home"}}}))
    names = rk.yubikeys(model)
    assert names == {"111": "Keychain (blue, with-me)", "222": "YubiKey (home)"}
    assert all("111" not in v and "222" not in v for v in names.values())


def test_only_plugged_in_yubikey_stubs_are_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from myosotis import _recovery_kit as rk
    ident = tmp_path / "identity"
    ident.write_text(STUBS)
    monkeypatch.setattr(rk, "IDENTITY", ident)
    monkeypatch.setattr(rk, "MODEL", tmp_path / "none.json")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(rk, "connected_serials", lambda: ["222"])
    used = rk.yubikey_identity()
    assert "BBB" in used.read_text() and "AAA" not in used.read_text()
    monkeypatch.setattr(rk, "connected_serials", list)
    with pytest.raises(SystemExit, match="plug one of"):
        rk.yubikey_identity()


def test_the_pin_cue_is_shown_before_a_yubikey_prompt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    from myosotis import _recovery_kit as rk
    ident = tmp_path / "identity"
    ident.write_text(STUBS)
    cues = tmp_path / "cues.txt"
    cues.write_text("other: no\ntoken-pin: Lighthouse\n")
    monkeypatch.setattr(rk, "IDENTITY", ident)
    monkeypatch.setattr(rk, "MODEL", tmp_path / "none.json")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("PIN_CUE_SHOWN", raising=False)
    monkeypatch.setattr(rk, "connected_serials", lambda: ["222"])
    monkeypatch.setattr(rk, "CUES", cues)
    monkeypatch.setattr(rk, "PIN_CUE", "token-pin")
    rk.yubikey_identity()
    assert "PIN cue: Lighthouse" in capsys.readouterr().err
    assert os.environ["PIN_CUE_SHOWN"] == "1"
    link = tmp_path / "link.txt"
    link.symlink_to(cues)
    monkeypatch.setattr(rk, "CUES", link)
    assert rk.pin_cue() is None
    monkeypatch.setattr(rk, "PIN_CUE", "")
    assert rk.pin_cue() is None


def test_hints_are_in_the_kit_and_need_a_route(env: dict[str, str]) -> None:
    rc, _ = converse(["hint", "pin-1", "--route", "yubikey"], env,
                     [("hint for pin-1", "Word"), ("Enter passphrase", PASS), ("Confirm passphrase", PASS)])
    assert rc == 0
    kit = Path(env["RECOVERY_KIT_DIR"])
    assert b"Word" not in (kit / "hints.yubikey.age").read_bytes()
    out = subprocess.run([sys.executable, *KIT, "hints", "--route", "yubikey"], env=env,
                         capture_output=True, text=True, check=True)
    assert out.stdout == "pin-1: Word\n"
    rc, out2 = converse(["hints", "--route", "ledger"], env, [("Enter passphrase", PASS)])
    assert rc == 0 and "pin-1: Word" in out2


def test_sync_pushes_an_encrypted_bundle_of_the_repo(env: dict[str, str], tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "README.md").write_text("how to recover\n")
    (repo / "backup-recipients.txt").write_text(Path(env["RECOVERY_KIT_RECIPIENTS"]).read_text())
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"], check=True)
    assert add(env, "x", "one") == 0
    env = {**env, "RECOVERY_KIT_REPO": str(repo)}
    out = subprocess.run([sys.executable, *KIT, "sync"], env=env, capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stderr
    enc = tmp_path / "remote2" / "repo.age"
    assert enc.exists() and b"how to recover" not in enc.read_bytes()
    dec = subprocess.run(["age", "-d", "-i", env["RECOVERY_KIT_IDENTITY"], str(enc)], capture_output=True, check=True)
    (tmp_path / "b.bundle").write_bytes(dec.stdout)
    subprocess.run(["git", "clone", "-q", str(tmp_path / "b.bundle"), str(tmp_path / "restored")], check=True)
    assert (tmp_path / "restored" / "README.md").read_text() == "how to recover\n"


def test_device_held_ledger_route_and_migration(env: dict[str, str], tmp_path: Path) -> None:
    # a plain age key stands in for the Ledger's seed-derived key
    lkey = tmp_path / "ledger-key.txt"
    subprocess.run(["age-keygen", "-o", str(lkey)], check=True, capture_output=True)
    lrcp = tmp_path / "ledger-recipients.txt"
    lrcp.write_text(subprocess.run(["age-keygen", "-y", str(lkey)], check=True, capture_output=True, text=True).stdout)
    assert add(env, "legacy", "old secret") == 0          # scrypt: no ledger recipients yet
    kit = Path(env["RECOVERY_KIT_DIR"])
    assert b"-> scrypt" in (kit / "legacy.ledger.age").read_bytes()
    env = {**env, "RECOVERY_KIT_LEDGER_RECIPIENTS": str(lrcp), "RECOVERY_KIT_LEDGER_IDENTITY": str(lkey)}
    rc, _ = converse(["add", "fresh"], env, [("secret for", "new secret"), ("again", "new secret")])
    assert rc == 0                                        # no passphrase asked any more
    assert b"-> scrypt" not in (kit / "fresh.ledger.age").read_bytes()
    out = subprocess.run([sys.executable, *KIT, "migrate-ledger"], env=env, capture_output=True, text=True,
                         check=False)
    assert out.returncode == 0 and out.stdout.startswith("1 entries"), out.stderr
    assert (kit / "legacy.ledger.scrypt-retired").exists()
    for name, secret in (("legacy", "old secret"), ("fresh", "new secret")):
        shown = subprocess.run([sys.executable, *KIT, "show", name, "--route", "ledger"], env=env,
                               capture_output=True, text=True, check=True)
        assert shown.stdout == secret + "\n"


def test_card_route_is_a_third_route_and_add_card_route_fills_it(env: dict[str, str], tmp_path: Path) -> None:
    # a plain age key stands in for the Ledger OpenPGP app's seed-derived curve25519 key
    ckey = tmp_path / "card-key.txt"
    subprocess.run(["age-keygen", "-o", str(ckey)], check=True, capture_output=True)
    crcp = tmp_path / "card-recipients.txt"
    crcp.write_text("# Ledger OpenPGP app\n" + subprocess.run(["age-keygen", "-y", str(ckey)], check=True,
                                                              capture_output=True, text=True).stdout)
    assert add(env, "legacy", "old secret") == 0
    kit = Path(env["RECOVERY_KIT_DIR"])
    assert not (kit / "legacy.card.age").exists()        # no card recipient yet
    env = {**env, "RECOVERY_KIT_CARD_RECIPIENTS": str(crcp), "RECOVERY_KIT_CARD_IDENTITY": str(ckey)}
    assert add(env, "fresh", "new secret") == 0           # the passphrase route is still asked for
    assert (kit / "fresh.card.age").exists() and b"-> scrypt" in (kit / "fresh.ledger.age").read_bytes()
    out = subprocess.run([sys.executable, *KIT, "add-card-route"], env=env, capture_output=True, text=True,
                         check=False)
    assert out.returncode == 0 and out.stdout == "1 entries got a card route\n", out.stderr
    assert b"-> scrypt" in (kit / "legacy.ledger.age").read_bytes()   # passphrase route kept
    for name, secret in (("legacy", "old secret"), ("fresh", "new secret")):
        shown = subprocess.run([sys.executable, *KIT, "show", name, "--route", "card"], env=env,
                               capture_output=True, text=True, check=True)
        assert shown.stdout == secret + "\n"
    again = subprocess.run([sys.executable, *KIT, "add-card-route"], env=env, capture_output=True, text=True,
                           check=True)
    assert again.stdout == ""                             # silent when nothing to do
    listed = subprocess.run([sys.executable, *KIT, "list", "--json"], env=env, capture_output=True, text=True,
                            check=True)
    assert json.loads(listed.stdout)["legacy"]["local"] == ["card", "ledger", "yubikey"]


def test_browser_route_is_added_by_add_and_by_add_browser_route(env: dict[str, str], tmp_path: Path) -> None:
    # a plain age key stands in for the browser key (in real use it exists only wrapped by a passkey)
    bkey = tmp_path / "browser-key.txt"
    subprocess.run(["age-keygen", "-o", str(bkey)], check=True, capture_output=True)
    brcp = tmp_path / "browser-recipients.txt"
    brcp.write_text(subprocess.run(["age-keygen", "-y", str(bkey)], check=True, capture_output=True, text=True).stdout)
    assert add(env, "legacy", "old secret") == 0
    kit = Path(env["RECOVERY_KIT_DIR"])
    assert not (kit / "legacy.browser.age").exists()
    env = {**env, "RECOVERY_KIT_BROWSER_RECIPIENTS": str(brcp)}
    assert add(env, "fresh", "new secret") == 0
    out = subprocess.run([sys.executable, *KIT, "add-browser-route"], env=env, capture_output=True, text=True,
                         check=False)
    assert out.returncode == 0 and out.stdout == "1 entries got a browser route\n", out.stderr
    for name, secret in (("legacy", "old secret"), ("fresh", "new secret")):
        raw = subprocess.run(["age", "-d", "-i", str(bkey), str(kit / f"{name}.browser.age")], check=True,
                             capture_output=True).stdout
        assert raw.rstrip(b"\0").decode() == secret and len(raw) == 256
    again = subprocess.run([sys.executable, *KIT, "add-browser-route"], env=env, capture_output=True, text=True,
                           check=True)
    assert again.stdout == ""
    # a second browser key (another domain): --all re-encrypts every entry to both
    bkey2 = tmp_path / "browser-key-2.txt"
    subprocess.run(["age-keygen", "-o", str(bkey2)], check=True, capture_output=True)
    brcp.write_text(brcp.read_text() + subprocess.run(["age-keygen", "-y", str(bkey2)], check=True,
                                                      capture_output=True, text=True).stdout)
    out = subprocess.run([sys.executable, *KIT, "add-browser-route", "--all"], env=env, capture_output=True,
                         text=True, check=False)
    assert out.returncode == 0 and out.stdout == "2 entries got a browser route\n", out.stderr
    for key in (bkey, bkey2):
        raw = subprocess.run(["age", "-d", "-i", str(key), str(kit / "legacy.browser.age")], check=True,
                             capture_output=True).stdout
        assert raw.rstrip(b"\0").decode() == "old secret"


def test_add_browser_route_needs_a_recipient(env: dict[str, str]) -> None:
    out = subprocess.run([sys.executable, *KIT, "add-browser-route"], env=env, capture_output=True, text=True,
                         check=False)
    assert out.returncode == 1 and "enrol a YubiKey in the browser page" in out.stderr


def test_card_stub_comes_from_the_plugged_card() -> None:
    from myosotis import _recovery_kit as recovery_kit
    out = ("# Card ident 2C97:00000001\n# age1example\n"
           "AGE-PLUGIN-OPENPGP-CARD-1EXAMPLESTUB\n\n")
    assert recovery_kit.card_stubs(out) == "AGE-PLUGIN-OPENPGP-CARD-1EXAMPLESTUB\n"
    assert recovery_kit.card_stubs("# Card ident x\n") == ""


def test_passphrase_prompt_names_the_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    from myosotis import _recovery_kit as k
    monkeypatch.setenv("RECOVERY_KIT_PASSPHRASE_ENTRY", "")
    assert k.passphrase_prompt(", twice") == "kit passphrase: let the hardware password manager type it, twice"
    monkeypatch.setenv("RECOVERY_KIT_PASSPHRASE_ENTRY", "dummy-entry")
    assert k.passphrase_prompt() == "kit passphrase: let the hardware password manager type its entry 'dummy-entry'"
