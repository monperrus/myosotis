"""myosotis-slots: the brain slots of your model: test them all at once, see which ones fade.

    myosotis-slots status [--json]            per slot: where it is typed, last test, last natural use
    myosotis-slots test [NAME ...]            ask every slot (its cue shown), compare with the kit
    myosotis-slots cues                       print `name: cue` per slot, to fill a local cue file
    myosotis-slots record                     read a result line of the browser page (myosotis-kit web) on stdin

A brain slot is a `memorized` node of the model. A node whose value is another node's says
`"slot": "<that node>"`: one slot, several uses. Per slot the model may give
    "uses": ["where it is typed", ...]    shown when it is asked
    "kit": "<entry>"                      the kit entry holding it (default: the node's name)
    "rehearsal": "<shell command>"        prints the time of its last natural use (ISO 8601), e.g. the
                                          last boot for a boot-loader password: natural use is practice
    "practice": "daily" | "weekly" | ...  the window status checks (daily 3 days, weekly 10, monthly 35)

`test` reads the cues (the kit's hints) and every slot's kit entry through one route. On the Ledger
route with passphrase files, the passphrase is typed once (by the hardware password manager) and
held in memory while age decrypts each file under a pseudo-terminal; other routes ask per entry.
Then for each slot it shows the uses and the cue, asks the secret without echo and compares it in
constant time. Results (name, match or mismatch, date; never a value) go to
~/.local/state/myosotis/slots.json. Exit codes: 0 all match, 1 a mismatch or an error.

`record` takes the line the browser page prints after a test (`myosotis-slots-result 1 DAY ROUTE
name=match ...`, no value in it) and records it like `test` does; it refuses a slot the model does
not have and a day in the future.

`status` exits 1 when a slot was neither tested nor naturally used within its practice window.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hmac
import json
import os
import pty
import select
import subprocess
import sys
from pathlib import Path
from typing import Any

from myosotis import _recovery_kit as kit

STATE = Path(os.environ.get("MYOSOTIS_SLOTS_STATE", Path.home() / ".local/state/myosotis/slots.json"))
WINDOW_DAYS = {"daily": 3, "weekly": 10, "monthly": 35}


def slots(model: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Slot name -> {uses, kit, practice, rehearsal, aliases}, from the model's memorized nodes."""
    nodes = model.get("nodes", {})
    out: dict[str, dict[str, Any]] = {}
    for name, n in nodes.items():
        if n.get("kind") == "memorized" and not n.get("slot"):
            out[name] = {"uses": list(n.get("uses", [])), "kit": n.get("kit", name), "practice": n.get("practice"),
                         "rehearsal": n.get("rehearsal"), "aliases": []}
    for name, n in nodes.items():
        if n.get("kind") == "memorized" and n.get("slot"):
            if n["slot"] not in out:
                raise SystemExit(f"error: {name} names slot {n['slot']}, which is not a memorized node")
            out[n["slot"]]["aliases"].append(name)
            out[n["slot"]]["uses"] += [u for u in n.get("uses", []) if u not in out[n["slot"]]["uses"]]
    return out


def load_model(path: Path | None = None) -> dict[str, Any]:
    return dict(json.loads((path or kit.MODEL).read_text()))


def load_state() -> dict[str, Any]:
    return dict(json.loads(STATE.read_text())) if STATE.exists() else {}


def record(results: dict[str, str], today: str) -> None:
    state = load_state()
    for name, result in results.items():
        state[name] = {"result": result, "date": today}
    STATE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = STATE.with_suffix(".part")
    tmp.touch(mode=0o600)
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    tmp.replace(STATE)


def age_with_passphrase(f: Path, passphrase: str, timeout: float = 60) -> bytes:
    """Decrypt an age scrypt file, answering age's /dev/tty prompt from a pseudo-terminal."""
    r, w = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:  # child: plaintext to the pipe, the prompt on the pty
        os.close(r)
        os.dup2(w, 1)
        os.close(w)
        os.execvp("age", ["age", "-d", str(f)])
    os.close(w)
    seen = b""
    try:
        while b"passphrase" not in seen.lower():
            if not select.select([fd], [], [], timeout)[0]:
                raise SystemExit(f"error: age asked no passphrase for {f}")
            try:
                chunk = os.read(fd, 1024)
            except OSError:
                chunk = b""
            if not chunk:
                break
            seen += chunk
        os.write(fd, passphrase.encode() + b"\n")
        out = b""
        while chunk := os.read(r, 65536):
            out += chunk
        _, status = os.waitpid(pid, 0)
        err = b""
        while select.select([fd], [], [], 0)[0]:
            try:
                chunk = os.read(fd, 1024)
            except OSError:
                break
            if not chunk:
                break
            err += chunk
    finally:
        os.close(r)
        os.close(fd)
    if os.waitstatus_to_exitcode(status):
        msg = err.decode(errors="replace").replace("\r", "").strip().splitlines()
        raise SystemExit(f"error: age failed on {f.name}: {msg[-1] if msg else 'no message'}")
    return out


def reader(route: str, names: list[str]) -> Any:
    """A function name -> plaintext for the kit entries, asking one passphrase when that is enough."""
    files = [kit.kit_file(n, route) for n in names]
    if route == "ledger" and files and all(kit.is_scrypt(f) for f in files):
        print(kit.passphrase_prompt(), file=sys.stderr)
        passphrase = getpass.getpass("passphrase for the kit: ")
        return lambda name: kit.unpad(age_with_passphrase(kit.kit_file(name, route), passphrase))
    return lambda name: kit.decrypt(name, route)


def cmd_test(model: dict[str, Any], route: str, only: list[str], today: str) -> int:
    all_slots = slots(model)
    chosen = {k: v for k, v in all_slots.items() if not only or k in only}
    if unknown := sorted(set(only) - set(all_slots)):
        raise SystemExit(f"error: not a slot: {', '.join(unknown)} (slots: {', '.join(all_slots)})")
    testable = {k: v for k, v in chosen.items() if kit.kit_file(v["kit"], route).exists()}
    for name in sorted(set(chosen) - set(testable)):
        print(f"{name}: no kit entry on the {route} route: not testable here", file=sys.stderr)
    with_hints = kit.kit_file(kit.HINTS, route).exists()
    read = reader(route, [v["kit"] for v in testable.values()] + ([kit.HINTS] if with_hints else []))
    hints = json.loads(read(kit.HINTS) or "{}") if with_hints else {}
    secrets = {name: read(v["kit"]) for name, v in testable.items()}
    results: dict[str, str] = {}
    for name, v in testable.items():
        uses = ", ".join(v["uses"] + [a for a in v["aliases"] if a not in v["uses"]]) or "uses not modelled"
        cue = next((hints[k] for k in [name, *v["aliases"]] if k in hints), None)
        print(f"\n{name}  (typed in: {uses})")
        print(f"   cue: {cue}" if cue else "   (no cue in the kit's hints)")
        typed = getpass.getpass(f"{name}: ")
        ok = hmac.compare_digest(secrets.pop(name).encode(), typed.encode())
        del typed
        results[name] = "match" if ok else "mismatch"
        print(f"{name}: {'match' if ok else 'MISMATCH'}")
    record(results, today)
    bad = [k for k, r in results.items() if r != "match"]
    print(f"\n{len(results) - len(bad)}/{len(results)} slots match" + (f"; mismatch: {', '.join(bad)}" if bad else ""))
    return 1 if bad else 0


def last_rehearsal(command: str | None) -> dt.datetime | None:
    if not command:
        return None
    out = subprocess.run(command, shell=True, capture_output=True, text=True, check=False, timeout=60).stdout.strip()
    try:
        t = dt.datetime.fromisoformat(out.splitlines()[-1].strip()) if out else None
    except ValueError:
        return None
    return t.replace(tzinfo=None) if t else None


def status(model: dict[str, Any], now: dt.datetime) -> dict[str, dict[str, Any]]:
    state = load_state()
    out: dict[str, dict[str, Any]] = {}
    for name, v in slots(model).items():
        tested = state.get(name, {})
        t_test = dt.datetime.fromisoformat(tested["date"]) if tested.get("result") == "match" else None
        t_use = last_rehearsal(v["rehearsal"])
        latest = max([t for t in (t_test, t_use) if t], default=None)
        window = WINDOW_DAYS.get(v["practice"] or "")
        fading = window is not None and (latest is None or (now - latest).days > window)
        out[name] = {"uses": v["uses"] + v["aliases"], "kit": kit.kit_file(v["kit"], "ledger").exists(),
                     "tested": tested.get("date"), "test_result": tested.get("result"),
                     "rehearsed": t_use.isoformat(timespec="minutes") if t_use else None,
                     "practice": v["practice"], "fading": fading}
    return out


def cmd_status(model: dict[str, Any], as_json: bool, now: dt.datetime) -> int:
    st = status(model, now)
    if as_json:
        print(json.dumps(st, indent=1))
    else:
        for name, s in st.items():
            mark = "⚠️ " if s["fading"] else "✅"
            print(f"{mark} {name}  practice {s['practice'] or '?'}; tested {s['tested'] or 'never'}"
                  f"{'' if s['test_result'] in (None, 'match') else ' (' + s['test_result'] + ')'}; "
                  f"used {s['rehearsed'] or 'not observed'}; kit {'yes' if s['kit'] else 'no'}")
            if s["uses"]:
                print(f"     typed in: {', '.join(s['uses'])}")
    return 1 if any(s["fading"] for s in st.values()) else 0


def cmd_cues(model: dict[str, Any], route: str) -> int:
    hints = kit.read_hints(route)
    for name, v in slots(model).items():
        cue = next((hints[k] for k in [name, *v["aliases"]] if k in hints), None)
        if cue:
            print(f"{name}: {cue}")
            for alias in v["aliases"]:
                print(f"{alias}: {cue}")
    return 0


RESULT_MAGIC = "myosotis-slots-result"


def parse_result(line: str, known: set[str], today: str) -> tuple[str, dict[str, str]]:
    """(day, {slot: match|mismatch}) from a browser page result line."""
    parts = line.split()
    if len(parts) < 4 or parts[0] != RESULT_MAGIC or parts[1] != "1":
        raise SystemExit(f"error: not a result line (it starts with '{RESULT_MAGIC} 1')")
    day = parts[2]
    try:
        dt.date.fromisoformat(day)
    except ValueError:
        raise SystemExit(f"error: bad day {day!r}") from None
    if day > today:
        raise SystemExit(f"error: {day} is in the future")
    results: dict[str, str] = {}
    for pair in parts[4:]:
        name, _, result = pair.partition("=")
        if name not in known:
            raise SystemExit(f"error: not a slot: {name}")
        if result not in ("match", "mismatch"):
            raise SystemExit(f"error: {name}: result is match or mismatch, not {result!r}")
        results[name] = result
    if not results:
        raise SystemExit("error: the line has no slot result")
    return day, results


def cmd_record(model: dict[str, Any], line: str, today: str) -> int:
    day, results = parse_result(line, set(slots(model)), today)
    record(results, day)
    bad = [k for k, r in results.items() if r != "match"]
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="myosotis-slots", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    t = sub.add_parser("test")
    t.add_argument("names", nargs="*")
    t.add_argument("--route", choices=kit.ROUTES, default="ledger")
    c = sub.add_parser("cues")
    c.add_argument("--route", choices=kit.ROUTES, default="ledger")
    sub.add_parser("record", help="record a browser page result line read from stdin")
    a = ap.parse_args(argv)
    model = load_model()
    if a.cmd == "status":
        return cmd_status(model, a.json, dt.datetime.now())
    if a.cmd == "test":
        return cmd_test(model, a.route, a.names, dt.date.today().isoformat())
    if a.cmd == "record":
        return cmd_record(model, sys.stdin.readline(), dt.date.today().isoformat())
    return cmd_cues(model, a.route)


if __name__ == "__main__":
    sys.exit(main())
