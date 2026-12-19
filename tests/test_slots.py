"""Tests for myosotis-slots: a real kit (age scrypt Ledger files), driven through a pseudo-terminal."""
from __future__ import annotations

import datetime as dt
import json
import os
import pty
import select
import subprocess
import sys
from pathlib import Path

import pytest
from test_recovery_kit import PASS, add, converse, env  # noqa: F401  (env is a fixture)

from myosotis import _slots

SLOTS = ["-m", "myosotis._slots"]

MODEL = {"nodes": {
    "card-pin": {"kind": "memorized", "practice": "weekly", "uses": ["bank card"]},
    "token-pin": {"kind": "memorized", "practice": "weekly", "slot": "card-pin", "uses": ["hardware token"]},
    "boot-password": {"kind": "memorized", "practice": "weekly", "uses": ["boot loader", "firmware setup"],
                  "rehearsal": "echo 2026-12-18 23:36:41"},
    "ledger-pin": {"kind": "memorized", "practice": "rare"},
    "backup-key": {"kind": "secret"},
}}


def slots_run(run_env: dict[str, str], args: list[str], answers: list[tuple[str, str]]) -> tuple[int, str]:
    """Run myosotis-slots on a pty, answering each (prompt, reply) in order; returns the whole output."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(sys.executable, [sys.executable, *SLOTS, *args], run_env)
    log, seen, pending = "", "", list(answers)
    while True:
        if not select.select([fd], [], [], 30)[0]:
            break
        try:
            chunk = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not chunk:
            break
        log += chunk
        seen += chunk
        while pending and pending[0][0] in seen:
            prompt, reply = pending.pop(0)
            seen = seen.split(prompt, 1)[1]
            os.write(fd, (reply + "\n").encode())
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), log


@pytest.fixture
def model_env(env: dict[str, str], tmp_path: Path) -> dict[str, str]:  # noqa: F811
    model = tmp_path / "stores.json"
    model.write_text(json.dumps(MODEL))
    return {**env, "RECOVERY_KIT_MODEL": str(model), "MYOSOTIS_SLOTS_STATE": str(tmp_path / "slots.json")}


def test_slots_merge_shared_values_and_skip_non_memorized() -> None:
    s = _slots.slots(MODEL)
    assert sorted(s) == ["boot-password", "card-pin", "ledger-pin"]
    assert s["card-pin"]["aliases"] == ["token-pin"]
    assert s["card-pin"]["uses"] == ["bank card", "hardware token"]


def test_a_slot_naming_an_unknown_slot_is_an_error() -> None:
    with pytest.raises(SystemExit):
        _slots.slots({"nodes": {"a": {"kind": "memorized", "slot": "nope"}}})


def test_test_asks_the_passphrase_once_shows_cues_and_compares(model_env: dict[str, str], tmp_path: Path) -> None:
    assert add(model_env, "card-pin", "135790") == 0
    assert add(model_env, "boot-password", "correct horse") == 0
    rc, _ = converse(["hint", "token-pin", "--route", "yubikey"], model_env,
                     [("hint for token-pin", "Lighthouse"), ("Enter passphrase", PASS), ("Confirm passphrase", PASS)])
    assert rc == 0
    rc, out = slots_run(model_env, ["test"], [("passphrase for the kit:", PASS), ("card-pin:", "000000"),
                                               ("boot-password:", "correct horse")])
    assert rc == 1, out
    assert "cue: Lighthouse" in out and "typed in: boot loader, firmware setup" in out
    assert "boot-password: match" in out and "card-pin: MISMATCH" in out
    assert out.count("passphrase for the kit:") == 1
    assert "ledger-pin: no kit entry" in out
    state = json.loads((tmp_path / "slots.json").read_text())
    assert state["boot-password"]["result"] == "match" and state["card-pin"]["result"] == "mismatch"
    assert "135790" not in (tmp_path / "slots.json").read_text()
    assert oct((tmp_path / "slots.json").stat().st_mode & 0o777) == "0o600"


def test_a_wrong_kit_passphrase_fails_before_any_question(model_env: dict[str, str]) -> None:
    assert add(model_env, "boot-password", "correct horse") == 0
    rc, out = slots_run(model_env, ["test", "boot-password"], [("passphrase for the kit:", "wrong passphrase")])
    assert rc != 0 and "boot-password:" not in out.split("passphrase for the kit:")[-1].replace("boot-password.ledger.age", "")


def test_status_counts_natural_use_and_tests(model_env: dict[str, str], monkeypatch: pytest.MonkeyPatch,
                                             tmp_path: Path) -> None:
    monkeypatch.setattr(_slots, "STATE", tmp_path / "slots.json")
    monkeypatch.setattr(_slots.kit, "kit_file", lambda n, r, base=None: tmp_path / f"{n}.{r}.age")
    now = dt.datetime(2026, 12, 20)
    st = _slots.status(MODEL, now)
    assert st["boot-password"]["fading"] is False and st["boot-password"]["rehearsed"] == "2026-12-18T23:36"
    assert st["card-pin"]["fading"] is True
    assert st["ledger-pin"]["fading"] is False  # 'rare' has no window
    _slots.record({"card-pin": "match"}, "2026-12-19")
    assert _slots.status(MODEL, now)["card-pin"]["fading"] is False
    _slots.record({"card-pin": "mismatch"}, "2026-12-19")
    assert _slots.status(MODEL, now)["card-pin"]["fading"] is True


def test_cli_status_runs(model_env: dict[str, str]) -> None:
    out = subprocess.run([sys.executable, *SLOTS, "status", "--json"], env=model_env, capture_output=True,
                         text=True, check=False)
    assert out.returncode == 1 and json.loads(out.stdout)["card-pin"]["uses"] == ["bank card", "hardware token", "token-pin"]


def test_record_takes_a_result_line_of_the_browser_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_slots, "STATE", tmp_path / "slots.json")
    model = {"nodes": {"card-pin": {"kind": "memorized"}, "token-pin": {"kind": "memorized"}}}
    line = "myosotis-slots-result 1 2026-12-18 ledger card-pin=match token-pin=mismatch\n"
    assert _slots.cmd_record(model, line, "2026-12-19") == 1
    assert json.loads((tmp_path / "slots.json").read_text()) == {
        "card-pin": {"date": "2026-12-18", "result": "match"},
        "token-pin": {"date": "2026-12-18", "result": "mismatch"}}
    for bad, why in [("hello", "not a result line"),
                     ("myosotis-slots-result 1 2027-01-01 ledger card-pin=match", "in the future"),
                     ("myosotis-slots-result 1 2026-12-18 ledger door=match", "not a slot"),
                     ("myosotis-slots-result 1 2026-12-18 ledger card-pin=maybe", "match or mismatch"),
                     ("myosotis-slots-result 1 2026-12-18 ledger", "no slot result")]:
        with pytest.raises(SystemExit, match=why):
            _slots.cmd_record(model, bad, "2026-12-19")
