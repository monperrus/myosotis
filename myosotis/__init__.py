"""myosotis: never lose a password, never let one secret open them all.

Two tools: `myosotis-audit` checks a model of where secrets live and what unlocks what (single points
of failure, loss of a device or a site, cycles, backup freshness, drills); `myosotis-kit` keeps a
second, hardware-rooted route (Ledger, YubiKey, OpenPGP card) to every memorized secret.
"""
from __future__ import annotations

__version__ = "0.1.0"
