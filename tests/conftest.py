"""Tests never read the operator's real config: MYOSOTIS_CONFIG points to a file that does not exist."""
from __future__ import annotations

import os

os.environ["MYOSOTIS_CONFIG"] = os.path.join(os.path.dirname(__file__), "no-such-config.toml")
