"""Audit a password architecture described as a graph in a model file (stores.json).

Checks, from metadata only (never reads a secret):
  freshness   every store has a backup file younger than max_backup_age_days
  memory      no more memorized secrets than memory_slots (brain and muscle memory are scarce), and each
              one practiced daily or weekly ("practice", or "rare_accepted" with the reason): a secret
              typed only in rare backup or recovery processes is forgotten; "slot": "<node>" marks one
              with the same value as that memorized node (one slot, two uses; myosotis-slots);
              "shares_slot": true is the older form that does not say which
  derivation  no password is a master other passwords are derived from ("derives")
  model       no node of kind "unknown" is left in the graph; every device and paper has a location
  loss        losing any one memorized secret, device or paper, or every device and paper kept at one
              site ("location"), leaves every store recoverable: every store has two independent routes
  compromise  no single secret (memorized, paper, store, or a node marked "secret"), together with the
              "exposed" servers, opens every store, or more than max_compromise_stores unless it is
              accepted as a "crown_jewel" (with the reason)
  drill       every recovery route in "drills" was exercised within its interval (a route never
              exercised is not trusted; hard ones, like a seed in a distant safe, get a longer interval)
  exposure    no vault export in clear left in /tmp, ~/Downloads or $XDG_RUNTIME_DIR
  cycle       no two stores open each other (A holds a secret of B and B one of A), by vault
              authentication ("access"), not by decrypting a backup or export of the other; names
              the stored copies whose removal breaks the cycle

Edges and evidence. An "access" path authenticates to the live node (vault, account, device); a
"backups" entry decrypts a backup or export file of it. Either carries optional evidence:
  "access": [["a", "b"], {"requires": ["c"], "evidence": {"source": "...", "status": "verified", "date": "YYYY-MM-DD"}}]
  "backups": [{"glob": "...", "requires": [...], "evidence": {...}}]
  a recovery_kit copy: "evidence": {"ledger": {...}, "yubikey": {...}} (a drill of that route on it);
  recovery_kit "routes": {route: [nodes that open it]}, default ledger and yubikey
status is "verified" (observed, with source and date) or "unverified"; an edge without evidence (every
legacy one) is unverified. Definite verdicts rest on verified edges only: a store is recoverable, a
secret opens a store, two stores form a cycle (and a copy is named for removal) only when verified
edges prove it. A loss is definite when even the unverified edges cannot recover the store. Whatever
holds only through unverified edges is reported separately, as "uncertain:" lines.

Silent and exit 0 when every check passes on verified evidence; one line per failure, then one per
uncertainty; exit 1 on any failure, 3 when there is no failure but the evidence is incomplete (no
all-clear). --json prints the full report: failures, uncertain, recovery (established, incomplete
or failed), newest backups, definite loss and loss_unverified per domain, definite compromise and
compromise_possible per node.

When the backup drive is not mounted, the newest backup dates last seen on it are read from the
cache. Settings: --model, else [audit] model in the config file ($MYOSOTIS_CONFIG, default
~/.config/myosotis/config.toml), else ./stores.json; --cache, else [audit] cache, else
~/.local/state/myosotis/newest.json.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import sys
from pathlib import Path

from myosotis import _config

ROOT_KINDS = {"memorized", "device", "paper", "unknown"}
COMPROMISE_KINDS = {"memorized", "paper", "store"}
PHYSICAL_KINDS = {"device", "paper"}
PRACTICED = {"daily", "weekly"}
DEFAULT_CACHE = "~/.local/state/myosotis/newest.json"
EVIDENCE_STATUSES = {"verified", "unverified"}
EXIT_UNCERTAIN = 3


def requires(edge: list[str] | dict) -> list[str]:
    """The factors of an edge: a legacy list, or an object with "requires" (access path or backup)."""
    return edge if isinstance(edge, list) else edge["requires"]


def is_verified(edge: list[str] | dict) -> bool:
    return isinstance(edge, dict) and edge.get("evidence", {}).get("status") == "verified"


def check_evidence(where: str, edge: list[str] | dict) -> None:
    """A malformed evidence block is rejected; a missing one is the legacy, unverified case."""
    if isinstance(edge, list):
        return
    if not isinstance(edge.get("requires"), list):
        raise SystemExit(f"stores.json: {where}: an edge object needs a 'requires' list")
    if "evidence" not in edge:
        return
    ev = edge["evidence"]
    if ev.get("status") not in EVIDENCE_STATUSES:
        raise SystemExit(f"stores.json: {where}: evidence status must be one of {sorted(EVIDENCE_STATUSES)}")
    if ev["status"] == "verified":
        if not ev.get("source") or not ev.get("date"):
            raise SystemExit(f"stores.json: {where}: verified evidence needs a source and a date")
        try:
            dt.date.fromisoformat(ev["date"])
        except ValueError:
            raise SystemExit(f"stores.json: {where}: evidence date {ev['date']!r} is not YYYY-MM-DD") from None


def expand_recovery_kit(model: dict) -> None:
    """Each kit secret gets one backup per (route, copy): its files exist or the route does not count."""
    kit = model.get("recovery_kit")
    if not kit:
        return
    # route (the <file>.<route>.age suffix) -> what opens it besides the copy itself
    routes = kit.get("routes", {"ledger": ["recovery-kit-passphrase"], "yubikey": ["yubikey", "yubikey-pin"]})
    for entry in kit["secrets"]:
        # "name" (node and kit file share it) or {"node": ..., "file": ...}
        node_name, file = (entry, entry) if isinstance(entry, str) else (entry["node"], entry["file"])
        node = model["nodes"][node_name]
        for route, needs in routes.items():
            for copy in kit["copies"]:
                backup = {"glob": f"{copy['dir']}/{file}.{route}.age", "requires": [*copy["requires"], *needs]}
                if ev := copy.get("evidence", {}).get(route):  # a drill of this route on this copy
                    backup["evidence"] = ev
                node.setdefault("backups", []).append(backup)


def load(path: Path) -> dict:
    model = json.loads(path.read_text())
    expand_recovery_kit(model)
    nodes = model["nodes"]
    for name, node in nodes.items():
        for edge in node.get("access", []) + node.get("backups", []):
            check_evidence(name, edge)
            for dep in requires(edge):
                if dep not in nodes:
                    raise SystemExit(f"stores.json: {name} depends on undefined node {dep!r}")
    return model


def expand(pattern: str, backup_root: str) -> str:
    return os.path.expanduser(pattern.replace("{backup_root}", backup_root))


def mount_root(pattern: str) -> str | None:
    """The /media/<user>/<label> mount point a pattern lives on, if any."""
    parts = Path(pattern).parts
    if len(parts) > 4 and parts[1] == "media":
        return str(Path(*parts[:4]))
    return None


def newest_backups(model: dict, cache: dict[str, str]) -> tuple[dict[str, dt.datetime | None], dict[str, list[dict]]]:
    """Per store: newest backup mtime; per node with backups: those that exist (usable as recovery paths)."""
    newest: dict[str, dt.datetime | None] = {}
    present: dict[str, list[dict]] = {}
    for name, node in model["nodes"].items():
        if node["kind"] != "store" and "backups" not in node:
            continue
        best: dt.datetime | None = None
        present[name] = []
        for backup in node.get("backups", []):
            pattern = expand(backup["glob"], model["backup_root"])
            mount = mount_root(pattern)
            files = glob.glob(pattern)
            if files:
                present[name].append(backup)
                t = max(dt.datetime.fromtimestamp(os.path.getmtime(f)) for f in files)
                best = max(best, t) if best else t
            elif mount and not os.path.ismount(mount) and pattern in cache:
                present[name].append(backup)
                t = dt.datetime.fromisoformat(cache[pattern])
                best = max(best, t) if best else t
            if files and mount:
                cache[pattern] = max(dt.datetime.fromtimestamp(os.path.getmtime(f)) for f in files).isoformat()
        if node["kind"] == "store":
            newest[name] = best
    return newest, present


def closure(model: dict, have: set[str], present: dict[str, list[dict]], use_backups: bool = True,
            verified_only: bool = False) -> set[str]:
    """Every node reachable from `have`: a node is reached when all factors of one of its paths are.
    use_backups=False keeps vault authentication only; verified_only=True keeps verified edges only."""
    reached = set(have)
    changed = True
    while changed:
        changed = False
        for name, node in model["nodes"].items():
            if name in reached:
                continue
            edges = list(node.get("access", []))
            if use_backups:
                edges += present.get(name, [])
            paths = [requires(e) for e in edges if is_verified(e) or not verified_only]
            if any(all(f in reached for f in p) for p in paths):
                reached.add(name)
                changed = True
    return reached


def sites_of(location: str, sites: dict) -> set[str]:
    """Every site an item kept at `location` is lost with, following also_at and within transitively."""
    found, todo = set(), [location]
    while todo:
        s = todo.pop()
        if s not in found:
            found.add(s)
            todo += sites.get(s, {}).get("also_at", []) + sites.get(s, {}).get("within", [])
    return found


def store_cycles(stores: list[str], compromise: dict[str, list[str]]) -> list[list[str]]:
    """Groups of stores that open each other (mutual reachability under compromise), largest first."""
    groups: list[list[str]] = []
    seen: set[str] = set()
    for s in stores:
        if s in seen:
            continue
        group = [t for t in stores if t in compromise.get(s, []) and s in compromise.get(t, [])]
        if s not in group:
            group.append(s)
        seen.update(group)
        if len(group) > 1:
            groups.append(sorted(group))
    return groups


def losses(model: dict, roots: set[str], domains: dict[str, set[str]], stores: list[str],
           present: dict[str, list[dict]], verified_only: bool) -> dict[str, set[str]]:
    return {d: {s for s in stores if s not in closure(model, roots - lost, present, verified_only=verified_only)}
            for d, lost in domains.items()}


def cycle_cuts(model: dict, cycle: list[str], present: dict[str, list[dict]], roots: set[str],
               domains: dict[str, set[str]], stores: list[str]) -> list[str]:
    """Verified copies of a secret kept in a store of the cycle whose removal breaks the (verified,
    authentication) cycle, without making any loss scenario worse, on verified evidence or on all of it."""
    base = {v: losses(model, roots, domains, stores, present, v) for v in (True, False)}
    cuts = []
    for name, node in model["nodes"].items():
        for i, edge in enumerate(node.get("access", [])):
            path = requires(edge)
            if len(path) != 1 or path[0] not in cycle or len(node["access"]) < 2 or not is_verified(edge):
                continue
            trial = json.loads(json.dumps(model))
            del trial["nodes"][name]["access"][i]
            still = all(c in closure(trial, {cycle[0]}, present, False, True) for c in cycle) and \
                all(cycle[0] in closure(trial, {c}, present, False, True) for c in cycle)
            worse = any(not losses(trial, roots, domains, stores, present, v)[d] <= base[v][d]
                        for v in base for d in base[v])
            if not still and not worse:
                cuts.append(f"{name} stored in {path[0]}")
    return cuts


CLEAR_EXPORT_GLOBS = ["/tmp/bitwarden_export_*", "~/Downloads/bitwarden_export_*",
                      "/run/user/*/bitwarden_export_*", "/tmp/*passwords*.csv", "~/Downloads/*passwords*.csv"]


def clear_exports(globs: list[str] = CLEAR_EXPORT_GLOBS) -> list[str]:
    """Vault exports in clear left on disk (Bitwarden .json with encrypted false, browser .csv)."""
    found = []
    for pattern in globs:
        for f in glob.glob(os.path.expanduser(pattern)):
            if f.endswith(".json"):
                try:
                    with open(f) as fh:
                        if json.load(fh).get("encrypted") is True:
                            continue
                except (OSError, ValueError, AttributeError):
                    pass
            found.append(f)
    return sorted(found)


def audit(model: dict, now: dt.datetime, cache: dict[str, str]) -> dict:
    nodes = model["nodes"]
    stores = sorted(n for n, v in nodes.items() if v["kind"] == "store")
    roots = sorted(n for n, v in nodes.items() if v["kind"] in ROOT_KINDS)
    known_roots = {r for r in roots if nodes[r]["kind"] != "unknown"}
    failures: list[str] = []

    for f in clear_exports(model.get("clear_export_globs", CLEAR_EXPORT_GLOBS)):
        failures.append(f"exposure: {f} is a vault export in clear; encrypt it (age -R backup-recipients.txt) "
                        f"and shred it")

    for name, d in sorted(model.get("drills", {}).items()):
        if not d.get("last"):
            failures.append(f"drill: {name} never done (every {d['every_days']} days): {d['how']}")
        elif (now - dt.datetime.fromisoformat(d["last"])).days > d["every_days"]:
            failures.append(f"drill: {name} last done {d['last']} (every {d['every_days']} days): {d['how']}")

    newest, present = newest_backups(model, cache)
    max_age = dt.timedelta(days=model["max_backup_age_days"])
    for s in stores:
        t = newest[s]
        if t is None:
            failures.append(f"freshness: {s} has no backup")
        elif now - t > max_age:
            failures.append(f"freshness: {s} newest backup {t:%Y-%m-%d} is {(now - t).days} days old (max {max_age.days})")

    brain = sorted(r for r in roots if nodes[r]["kind"] == "memorized")
    slots = [r for r in brain if not nodes[r].get("shares_slot") and not nodes[r].get("slot")]
    for r in brain:
        target = nodes[r].get("slot")
        if target and nodes.get(target, {}).get("kind") != "memorized":
            failures.append(f"memory: {r} shares the slot of {target}, which is not a memorized secret")
    if "memory_slots" in model and len(slots) > model["memory_slots"]:
        failures.append(f"memory: {len(slots)} memorized secrets for {model['memory_slots']} slots: {', '.join(slots)}")
    for r in brain:
        practice = nodes[r].get("practice")
        if practice not in PRACTICED and not nodes[r].get("rare_accepted"):
            failures.append(f"memory: {r} is practiced {practice or 'at an unknown rate'}; a brain secret must be "
                            f"used daily or weekly, or it is forgotten")

    for n, v in sorted(nodes.items()):
        if v.get("derives"):
            failures.append(f"derivation: {n} is a password other passwords are derived from; a leak or a "
                            f"rotation of it forces rotating all of them (derive from hardware instead)")

    for r in roots:
        if nodes[r]["kind"] == "unknown":
            failures.append(f"model: {r} is unknown: {nodes[r].get('note', '')}")
        elif nodes[r]["kind"] in PHYSICAL_KINDS and not nodes[r].get("location"):
            failures.append(f"model: {r} has no location")
        elif (loc := nodes[r].get("location")) and "sites" in model and loc not in model["sites"]:
            failures.append(f"model: {r} is at undeclared site {loc}")

    # Failure domains: each root alone, then each site: every device and paper kept there, plus the
    # ones that are also there part of the time (also_at: a carried laptop is at home at night), plus
    # those of the sites it contains (within: two rooms of one campus), lost at once.
    sites = model.get("sites", {})
    domains: dict[str, set[str]] = {r: {r} for r in known_roots}
    for r in known_roots:
        if loc := nodes[r].get("location"):
            for site in sites_of(loc, sites):
                domains.setdefault(f"site:{site}", set()).add(r)
    # A loss is definite when even the unverified edges cannot recover the store; recoverability is
    # established only on verified edges; in between, the evidence is incomplete.
    uncertain: list[str] = []
    baseline = closure(model, known_roots, present, verified_only=True)
    unproven = [s for s in stores if s not in baseline]
    if unproven:
        uncertain.append(f"uncertain: recovery: {', '.join(unproven)} reachable only through unverified edges; "
                         f"add evidence (source, status verified, date) to them in stores.json")
    loss: dict[str, list[str]] = {}
    loss_unverified: dict[str, list[str]] = {}
    for d in sorted(domains):
        possible = closure(model, known_roots - domains[d], present)
        proven = closure(model, known_roots - domains[d], present, verified_only=True)
        loss[d] = [s for s in stores if s not in possible]
        loss_unverified[d] = [s for s in stores if s in possible and s not in proven]
        if loss[d]:
            failures.append(f"loss: losing {d} makes unrecoverable: {', '.join(loss[d])}")
        if hinge := [s for s in loss_unverified[d] if s not in unproven]:
            uncertain.append(f"uncertain: loss: losing {d}, recovering {', '.join(hinge)} rests on unverified edges")

    # Exposed nodes (servers whose disks their admins, intruders or a court can read) are assumed in the
    # attacker's hands in every compromise scenario, on top of the one compromised secret.
    exposed = {n for n, v in nodes.items() if v.get("exposed")}
    limit = model.get("max_compromise_stores", len(stores) - 1)
    compromise: dict[str, list[str]] = {}
    compromise_possible: dict[str, list[str]] = {}
    auth: dict[str, list[str]] = {}
    auth_possible: dict[str, list[str]] = {}
    for n in sorted(nodes):
        if nodes[n]["kind"] in ("device", "unknown"):
            continue
        opened = [s for s in stores if s in closure(model, {n} | exposed, present, verified_only=True)]
        maybe = [s for s in stores if s in closure(model, {n} | exposed, present)]
        compromise[n], compromise_possible[n] = opened, maybe
        if nodes[n]["kind"] == "store":
            auth[n] = [s for s in stores if s in closure(model, {n}, present, False, True)]
            auth_possible[n] = [s for s in stores if s in closure(model, {n}, present, False)]
        if not (nodes[n]["kind"] in COMPROMISE_KINDS or nodes[n].get("secret")):
            continue
        accepted = nodes[n].get("crown_jewel")
        if opened == stores:
            failures.append(f"compromise: {n} alone opens every store")
        elif len(opened) > limit and not accepted:
            failures.append(f"compromise: {n} (with the exposed servers) opens {len(opened)} stores, more than "
                            f"{limit}: {', '.join(opened)}; protect it or accept it as a crown jewel with a reason")
        elif maybe == stores or (len(maybe) > limit and not accepted):
            uncertain.append(f"uncertain: compromise: {n} (with the exposed servers) may open {len(maybe)} stores "
                             f"through unverified edges: {', '.join(maybe)}")

    # Cycles by vault authentication only: decrypting a backup or an export of a store is not opening it.
    definite = store_cycles(stores, auth)
    for cycle in definite:
        cuts = cycle_cuts(model, cycle, present, known_roots, domains, stores)
        failures.append(f"cycle: {' <-> '.join(cycle)} open each other, so compromising one opens all; "
                        f"cut one of: {'; '.join(cuts) if cuts else 'no single copy (add a second factor)'}")
    for cycle in store_cycles(stores, auth_possible):
        if cycle not in definite:
            uncertain.append(f"uncertain: cycle: {' <-> '.join(cycle)} may open each other through unverified "
                             f"edges; verify or refute them before removing any copy")

    lost_any = any(loss.values())
    return {
        "failures": failures,
        "uncertain": uncertain,
        "recovery": "failed" if lost_any else "incomplete" if unproven or any(loss_unverified.values())
        else "established",
        "newest_backup": {s: (t.strftime("%Y-%m-%d") if (t := newest[s]) else None) for s in stores},
        "loss": loss,
        "loss_unverified": loss_unverified,
        "compromise": compromise,
        "compromise_possible": compromise_possible,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", type=Path, default=_config.path("audit", "model", None, "stores.json"))
    ap.add_argument("--cache", type=Path, default=_config.path("audit", "cache", None, DEFAULT_CACHE))
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = ap.parse_args(argv)

    model = load(args.model)
    cache = json.loads(args.cache.read_text()) if args.cache.exists() else {}
    report = audit(model, dt.datetime.now(), cache)
    args.cache.parent.mkdir(parents=True, exist_ok=True)
    args.cache.write_text(json.dumps(cache, indent=1, sort_keys=True) + "\n")

    if args.json:
        json.dump(report, sys.stdout, indent=1)
        print()
    else:
        for f in report["failures"] + report["uncertain"]:
            print(f)
    return 1 if report["failures"] else EXIT_UNCERTAIN if report["uncertain"] else 0


if __name__ == "__main__":
    sys.exit(main())
