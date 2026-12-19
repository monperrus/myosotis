"""Tests for myosotis-audit: freshness, unknown nodes, loss, compromise and cycle analysis, edge evidence."""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from myosotis import _audit as audit

NOW = dt.datetime(2026, 11, 8, 12, 0)


def touch(path: Path, days_ago: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    t = (NOW - dt.timedelta(days=days_ago)).timestamp()
    os.utime(path, (t, t))


def model(tmp: Path, **overrides: Any) -> dict:
    nodes = {
        "pw": {"kind": "memorized"},
        "dev": {"kind": "device"},
        "drive": {"kind": "device"},
        "a": {"kind": "store", "access": [["pw", "dev"]],
              "backups": [{"glob": f"{tmp}/a/*", "requires": ["drive", "pw"]}]},
    }
    nodes.update(overrides)
    return {"max_backup_age_days": 90, "backup_root": str(tmp), "nodes": nodes}


def run(m: dict) -> dict:
    return audit.audit(m, NOW, {})


EV = {"source": "test fixture", "status": "verified", "date": "2026-11-08"}


def v(*factors: str) -> dict:
    """A verified access path."""
    return {"requires": list(factors), "evidence": dict(EV)}


def verify_all(m: dict) -> dict:
    """Every edge of the model verified: for tests about definite verdicts."""
    for node in m["nodes"].values():
        node["access"] = [v(*audit.requires(e)) for e in node.get("access", [])]
        for b in node.get("backups", []):
            b["evidence"] = dict(EV)
    return m


def test_fresh_backup_passes(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=10)
    assert [f for f in run(model(tmp_path))["failures"] if f.startswith("freshness")] == []


def test_stale_backup_fails(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=91)
    assert any("a newest backup" in f for f in run(model(tmp_path))["failures"])


def test_boundary_90_days_passes(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=90)
    assert not any(f.startswith("freshness") for f in run(model(tmp_path))["failures"])


def test_missing_backup_fails(tmp_path: Path) -> None:
    assert "freshness: a has no backup" in run(model(tmp_path))["failures"]


def test_loss_of_shared_password_detected(tmp_path: Path) -> None:
    # live access and backup both need pw: forgetting pw loses the store
    touch(tmp_path / "a/1", days_ago=1)
    r = run(model(tmp_path))
    assert r["loss"]["pw"] == ["a"]
    assert r["loss"]["dev"] == []  # backup on drive covers device loss


def test_backup_without_files_is_no_recovery_path(tmp_path: Path) -> None:
    assert run(model(tmp_path))["loss"]["dev"] == ["a"]


def test_compromise_of_single_master_detected(tmp_path: Path) -> None:
    m = model(tmp_path,
              master={"kind": "memorized"},
              b={"kind": "store", "access": [["master"]]})
    m["nodes"]["a"]["access"].append(["master"])
    r = run(m)  # legacy edges: possible, not definite
    assert not any(f.startswith("compromise") for f in r["failures"])
    assert any(f.startswith("uncertain: compromise: master") for f in r["uncertain"])
    assert "compromise: master alone opens every store" in run(verify_all(m))["failures"]


def test_device_alone_is_not_a_compromise_failure(tmp_path: Path) -> None:
    m = model(tmp_path, b={"kind": "store", "access": [["dev"]]})
    m["nodes"]["a"]["access"].append(["dev"])
    assert not any(f.startswith("compromise") for f in run(m)["failures"])


def test_unknown_node_fails(tmp_path: Path) -> None:
    m = model(tmp_path, q={"kind": "unknown", "note": "?"})
    assert any(f.startswith("model: q") for f in run(m)["failures"])


def test_undefined_dependency_rejected(tmp_path: Path) -> None:
    p = tmp_path / "m.json"
    p.write_text(json.dumps(model(tmp_path, b={"kind": "store", "access": [["nope"]]})))
    with pytest.raises(SystemExit):
        audit.load(p)


def test_example_model_loads_and_cli_is_silent_or_reports(tmp_path: Path) -> None:
    real = json.loads((Path(__file__).resolve().parent.parent / "examples" / "stores.json").read_text())
    real["clear_export_globs"] = [f"{tmp_path}/none-*"]  # never open a live vault export from a test
    (tmp_path / "m.json").write_text(json.dumps(real))
    out = subprocess.run([sys.executable, "-m", "myosotis._audit", "--json", "--model", str(tmp_path / "m.json"),
                          "--cache", str(tmp_path / "c.json")],
                         check=False, capture_output=True, text=True)
    assert out.returncode in (0, 1, audit.EXIT_UNCERTAIN)
    report = json.loads(out.stdout)
    assert set(report) == {"failures", "uncertain", "recovery", "newest_backup", "loss", "loss_unverified",
                           "compromise", "compromise_possible"}


def test_site_loss_detected_when_both_routes_share_a_site(tmp_path: Path) -> None:
    # live copy and backup drive in the same place: one fire loses the store
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path)
    m["nodes"]["dev"]["location"] = "home"
    m["nodes"]["drive"]["location"] = "home"
    r = run(m)
    assert r["loss"]["site:home"] == ["a"]
    assert r["loss"]["dev"] == []


def test_offsite_backup_survives_site_loss(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path)
    m["nodes"]["dev"]["location"] = "home"
    m["nodes"]["drive"]["location"] = "office"
    assert run(m)["loss"]["site:home"] == []


def test_device_without_location_fails(tmp_path: Path) -> None:
    assert "model: dev has no location" in run(model(tmp_path))["failures"]


def test_recovery_kit_gives_memorized_secret_a_second_route(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path, ledger={"kind": "device", "location": "safe"},
              **{"recovery-kit-passphrase": {"kind": "derived", "access": [["ledger"]]},
                 "yubikey": {"kind": "device", "location": "pocket"},
                 "yubikey-pin": {"kind": "memorized"}})
    m["recovery_kit"] = {"copies": [{"dir": str(tmp_path / "kit"), "requires": ["drive"]}], "secrets": ["pw"]}
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m))
    assert run(audit.load(p))["loss"]["pw"] == ["a"]  # no kit file yet: no route
    touch(tmp_path / "kit/pw.ledger.age", days_ago=0)
    assert run(audit.load(p))["loss"]["pw"] == []
    assert run(audit.load(p))["loss_unverified"]["pw"] == ["a"]  # route not drilled
    m["recovery_kit"]["copies"][0]["evidence"] = {"ledger": dict(EV)}
    p.write_text(json.dumps(m))
    assert all(audit.is_verified(b) == b["glob"].endswith(".ledger.age")
               for b in audit.load(p)["nodes"]["pw"]["backups"])


def test_recovery_kit_routes_come_from_the_model(tmp_path: Path) -> None:
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path, ledger={"kind": "device", "location": "safe"},
              **{"card-key": {"kind": "derived", "access": [{"requires": ["ledger"], "evidence": dict(EV)}]}})
    m["recovery_kit"] = {"copies": [{"dir": str(tmp_path / "kit"), "requires": ["drive"],
                                     "evidence": {"card": dict(EV)}}],
                         "routes": {"card": ["card-key"]}, "secrets": ["pw"]}
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m))
    assert run(audit.load(p))["loss"]["pw"] == ["a"]  # no card file yet
    touch(tmp_path / "kit/pw.card.age", days_ago=0)
    backups = audit.load(p)["nodes"]["pw"]["backups"]
    assert [b["requires"] for b in backups] == [["drive", "card-key"]] and audit.is_verified(backups[0])
    assert run(audit.load(p))["loss"]["pw"] == []


def test_carried_device_counts_in_the_site_it_visits(tmp_path: Path) -> None:
    # laptop carried, drive at home: a fire at home at night takes both
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path)
    m["sites"] = {"with-me": {"also_at": ["home"]}, "home": {}}
    m["nodes"]["dev"]["location"] = "with-me"
    m["nodes"]["drive"]["location"] = "home"
    r = run(m)
    assert r["loss"]["site:home"] == ["a"]
    assert r["loss"]["site:with-me"] == []


def test_undeclared_site_fails(tmp_path: Path) -> None:
    m = model(tmp_path)
    m["sites"] = {"home": {}}
    m["nodes"]["dev"]["location"] = "moon"
    assert "model: dev is at undeclared site moon" in run(m)["failures"]


def test_site_within_a_larger_site_is_lost_with_it(tmp_path: Path) -> None:
    # two rooms of one campus: separate for a room fire, together for a campus-wide event
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path)
    m["sites"] = {"office": {"within": ["campus"]}, "server-room": {"within": ["campus"]}, "campus": {},
                  "with-me": {"also_at": ["office"]}}
    m["nodes"]["dev"]["location"] = "with-me"
    m["nodes"]["drive"]["location"] = "server-room"
    r = run(m)
    assert r["loss"]["site:office"] == []
    assert r["loss"]["site:server-room"] == []
    assert r["loss"]["site:campus"] == ["a"]  # with-me -> office -> campus, transitively


def test_memory_budget(tmp_path: Path) -> None:
    m = model(tmp_path, pw2={"kind": "memorized", "practice": "weekly", "hint": "h"})
    m["nodes"]["pw"].update(practice="daily", hint="h")
    m["memory_slots"] = 2
    assert not any(f.startswith("memory") for f in run(m)["failures"])
    m["memory_slots"] = 1
    assert "memory: 2 memorized secrets for 1 slots: pw, pw2" in run(m)["failures"]


def test_a_named_slot_is_one_slot_and_must_name_a_memorized_secret(tmp_path: Path) -> None:
    m = model(tmp_path, pw2={"kind": "memorized", "practice": "weekly", "slot": "pw"})
    m["nodes"]["pw"].update(practice="daily")
    m["memory_slots"] = 1
    assert not any(f.startswith("memory") for f in run(m)["failures"])
    m["nodes"]["pw2"]["slot"] = "nope"
    assert "memory: pw2 shares the slot of nope, which is not a memorized secret" in run(m)["failures"]


def test_rarely_practiced_brain_secret_fails(tmp_path: Path) -> None:
    m = model(tmp_path)
    m["nodes"]["pw"].update(practice="daily", hint="h")
    assert not any(f.startswith("memory: pw") for f in run(m)["failures"])
    m["nodes"]["pw"]["practice"] = "rare"
    assert any(f.startswith("memory: pw is practiced rare") for f in run(m)["failures"])
    del m["nodes"]["pw"]["practice"]
    assert any(f.startswith("memory: pw is practiced at an unknown rate") for f in run(m)["failures"])


def test_rare_brain_secret_can_be_accepted_with_a_reason(tmp_path: Path) -> None:
    m = model(tmp_path)
    m["nodes"]["pw"].update(practice="rare", rare_accepted="seed resets it")
    assert not any(f.startswith("memory: pw") for f in run(m)["failures"])


def test_two_stores_opening_each_other_is_a_cycle_with_a_cut(tmp_path: Path) -> None:
    # vault b holds the master of vault c, c holds b's master, which is also typed by a device
    m = model(tmp_path, b={"kind": "store", "access": [["bm"]]}, c={"kind": "store", "access": [["cm"]]},
              bm={"kind": "derived", "access": [["dev"], ["c"]]}, cm={"kind": "derived", "access": [["b"]]})
    verify_all(m)
    fails = [f for f in run(m)["failures"] if f.startswith("cycle")]
    assert fails == ["cycle: b <-> c open each other, so compromising one opens all; cut one of: bm stored in c"]
    m["nodes"]["bm"]["access"] = [v("dev")]
    assert not any(f.startswith("cycle") for f in run(m)["failures"])


def test_password_master_is_a_derivation_failure(tmp_path: Path) -> None:
    m = model(tmp_path, master={"kind": "derived", "access": [["pw"]], "derives": True})
    assert any(f.startswith("derivation: master") for f in run(m)["failures"])


def test_clear_export_is_reported_encrypted_one_is_not(tmp_path: Path) -> None:
    (tmp_path / "bitwarden_export_1.json").write_text('{"encrypted": false, "items": []}')
    (tmp_path / "bitwarden_export_2.json").write_text('{"encrypted": true, "passwordProtected": true}')
    (tmp_path / "firefox-passwords.csv").write_text("url,username,password")
    m = model(tmp_path)
    m["clear_export_globs"] = [f"{tmp_path}/bitwarden_export_*", f"{tmp_path}/*passwords*.csv"]
    exposed = [f for f in run(m)["failures"] if f.startswith("exposure")]
    assert len(exposed) == 2
    assert all("bitwarden_export_2" not in f for f in exposed)


def test_drills_never_done_overdue_and_fresh(tmp_path: Path) -> None:
    m = model(tmp_path)
    m["drills"] = {"never": {"last": None, "every_days": 365, "how": "x"},
                   "old": {"last": "2025-01-01", "every_days": 365, "how": "y"},
                   "fresh": {"last": "2026-06-01", "every_days": 365, "how": "z"},
                   "hard": {"last": "2023-01-01", "every_days": 1825, "how": "w"}}
    drills = [f for f in run(m)["failures"] if f.startswith("drill")]
    assert drills == ["drill: never never done (every 365 days): x",
                      "drill: old last done 2025-01-01 (every 365 days): y"]


def test_exposed_server_counts_in_compromise_and_crown_jewel_is_accepted(tmp_path: Path) -> None:
    # the kit on a server opens stores b and c with the passphrase alone
    touch(tmp_path / "kit/1", days_ago=1)
    m = model(tmp_path, srv={"kind": "device", "location": "campus", "exposed": True},
              kp={"kind": "memorized", "practice": "daily"},
              b={"kind": "store", "access": [["dev"]], "backups": [{"glob": f"{tmp_path}/kit/*", "requires": ["srv", "kp"]}]},
              c={"kind": "store", "access": [["dev"]], "backups": [{"glob": f"{tmp_path}/kit/*", "requires": ["srv", "kp"]}]})
    m["max_compromise_stores"] = 1
    verify_all(m)
    assert any(f.startswith("compromise: kp (with the exposed servers) opens 2 stores") for f in run(m)["failures"])
    m["nodes"]["kp"]["crown_jewel"] = "root of trust"
    assert not any(f.startswith("compromise: kp") for f in run(m)["failures"])
    m["nodes"]["srv"]["exposed"] = False
    assert run(m)["compromise"]["kp"] == []


# Evidence: unverified edges never establish a definite verdict.

def vault_browser(tmp: Path, master_in_browser: list[str] | dict | None, export_needs_xpw: bool = False,
               kit: bool = False) -> dict:
    """Synthetic browser / vault model. Browser: laptop + its primary password, or a sync service whose password
    is kept in the vault (verified). Vault: its master, typed from a hardware device (verified) and, depending
    on the fixture, also stored in the browser, and (kit) in a kit file a YubiKey opens. xpw, stored in the
    browser, is the password of a vault export file."""
    for f in ("ff/1", "bw/1", "export/1"):
        touch(tmp / f, days_ago=1)
    master: list = [v("hw-dev")] + ([v("yk")] if kit else [])
    if master_in_browser is not None:
        master.append(master_in_browser)
    bw_backups = [{"glob": f"{tmp}/bw/*", "requires": ["drive", "hw-dev"], "evidence": dict(EV)}]
    if export_needs_xpw:
        bw_backups.append({"glob": f"{tmp}/export/*", "requires": ["xpw"], "evidence": dict(EV)})
    nodes = {
        "laptop": {"kind": "device", "location": "with-me"},
        "drive": {"kind": "device", "location": "home"},
        "hw-dev": {"kind": "device", "location": "work"},
        "yk": {"kind": "device", "location": "home"},
        "browser-pw": {"kind": "memorized", "practice": "daily"},
        "sync-password": {"kind": "derived", "access": [v("vault")]},
        "vault-master": {"kind": "derived", "secret": True, "access": master},
        "xpw": {"kind": "derived", "secret": True, "access": [v("browser")]},
        "browser": {"kind": "store", "access": [v("laptop", "browser-pw"), v("sync-password")],
                    "backups": [{"glob": f"{tmp}/ff/*", "requires": ["drive", "browser-pw"], "evidence": dict(EV)}]},
        "vault": {"kind": "store", "access": [v("vault-master")], "backups": bw_backups},
    }
    return {"max_backup_age_days": 90, "backup_root": str(tmp), "nodes": nodes,
            "sites": {"with-me": {}, "home": {}, "work": {}}}


def cycles(r: dict) -> list[str]:
    return [f for f in r["failures"] if f.startswith("cycle")]


def test_xpw_opening_only_an_export_is_no_cycle(tmp_path: Path) -> None:
    r = run(vault_browser(tmp_path, None, export_needs_xpw=True))
    assert cycles(r) == []
    assert not any(u.startswith("uncertain: cycle") for u in r["uncertain"])
    assert "vault" in r["compromise"]["browser"]  # the export snapshot still leaks: blast radius, not a cycle


def test_verified_master_in_browser_is_a_definite_cycle(tmp_path: Path) -> None:
    r = run(vault_browser(tmp_path, v("browser")))
    # removing the the browser copy would lose the vault with the hardware device: no copy is named for removal
    assert cycles(r) == [("cycle: browser <-> vault open each other, so compromising one opens all; "
                         "cut one of: no single copy (add a second factor)")]
    assert r["recovery"] == "established" and r["uncertain"] == []
    r = run(vault_browser(tmp_path, v("browser"), kit=True))  # a second route to the master: the copy can go
    assert cycles(r) == [("cycle: browser <-> vault open each other, so compromising one opens all; "
                         "cut one of: vault-master stored in browser")]


def test_unknown_master_link_is_uncertain_and_no_all_clear(tmp_path: Path) -> None:
    for legacy in (["browser"], {"requires": ["browser"]},
                   {"requires": ["browser"], "evidence": {"source": "operator", "status": "unverified"}}):
        r = run(vault_browser(tmp_path, legacy))
        assert cycles(r) == []
        assert not any("cut one of" in f or "stored in" in f for f in r["failures"] + r["uncertain"])
        assert "uncertain: cycle: browser <-> vault may open each other through unverified edges; " \
               "verify or refute them before removing any copy" in r["uncertain"]
        # losing the hardware device: the vault's master is left only in the browser, an unverified copy
        assert r["loss"]["hw-dev"] == []
        assert r["loss_unverified"]["hw-dev"] == ["vault"]
        assert any(u.startswith("uncertain: loss: losing hw-dev, recovering vault") for u in r["uncertain"])
        assert r["recovery"] == "incomplete"


def test_unknown_link_cli_exits_uncertain_not_zero(tmp_path: Path) -> None:
    p = tmp_path / "m.json"
    p.write_text(json.dumps(vault_browser(tmp_path, ["browser"])))
    rc = audit.main(["--model", str(p), "--cache", str(tmp_path / "c.json")])
    assert rc != 0
    p.write_text(json.dumps(vault_browser(tmp_path, None)))
    # no cycle, but losing the hardware device loses the vault for sure: a failure
    assert audit.main(["--model", str(p), "--cache", str(tmp_path / "c.json")]) == 1


def test_only_uncertainty_exits_3(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    touch(tmp_path / "a/1", days_ago=1)
    m = model(tmp_path)
    m["nodes"]["pw"]["practice"] = "daily"
    m["nodes"]["dev"]["location"] = "home"
    m["nodes"]["drive"]["location"] = "office"
    m["nodes"]["a"]["access"] = [v("dev")]
    m["nodes"]["a"]["backups"][0]["requires"] = ["drive"]  # legacy, unverified backup route
    m["nodes"]["b"] = {"kind": "store", "access": [v("pw")],  # a second store: one alone is "every store"
                       "backups": [{"glob": f"{tmp_path}/a/*", "requires": ["drive", "dev"], "evidence": dict(EV)}]}
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m))
    assert audit.main(["--model", str(p), "--cache", str(tmp_path / "c.json")]) == audit.EXIT_UNCERTAIN
    assert capsys.readouterr().out == ("uncertain: loss: losing dev, recovering a rests on unverified edges\n"
                                       "uncertain: loss: losing site:home, recovering a rests on unverified edges\n")
    m["nodes"]["a"]["backups"][0]["evidence"] = dict(EV)
    p.write_text(json.dumps(m))
    assert audit.main(["--model", str(p), "--cache", str(tmp_path / "c.json")]) == 0
    assert capsys.readouterr().out == ""


def test_legacy_edges_load_unverified_and_bad_evidence_is_rejected(tmp_path: Path) -> None:
    p = tmp_path / "m.json"
    p.write_text(json.dumps(model(tmp_path)))
    m = audit.load(p)
    assert not audit.is_verified(m["nodes"]["a"]["access"][0])
    for bad in ({"source": "x", "status": "verified"}, {"status": "verified", "date": "2026-11-08"},
                {"source": "x", "status": "probably", "date": "2026-11-08"},
                {"source": "x", "status": "verified", "date": "last week"}):
        p.write_text(json.dumps(model(tmp_path, b={"kind": "store", "access": [{"requires": ["pw"], "evidence": bad}]})))
        with pytest.raises(SystemExit):
            audit.load(p)
