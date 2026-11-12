"""Settings: environment variable, then the TOML config file, then the built-in default.

The config file is $MYOSOTIS_CONFIG, default ~/.config/myosotis/config.toml; a missing file is an
empty one. Relative paths in it are relative to the file's directory, so a config kept next to a
model (stores.json) can name it by its bare file name.
"""
from __future__ import annotations

import os
import tomllib
from functools import cache
from pathlib import Path
from typing import Any


def config_path() -> Path:
    return Path(os.environ.get("MYOSOTIS_CONFIG", "~/.config/myosotis/config.toml")).expanduser()


@cache
def _config() -> dict[str, Any]:
    p = config_path()
    if not p.exists():
        return {}
    try:
        return tomllib.loads(p.read_text())
    except tomllib.TOMLDecodeError as e:
        raise SystemExit(f"error: {p}: {e}") from None


def value(section: str, key: str, env: str | None = None, default: Any = None) -> Any:
    """The environment variable `env` when set (even empty), else [section] key, else `default`."""
    if env is not None and env in os.environ:
        return os.environ[env]
    return _config().get(section, {}).get(key, default)


def path(section: str, key: str, env: str | None = None, default: str | None = None) -> Path | None:
    """A path setting; "" or absent without default gives None. Relative config values are taken
    relative to the config file, relative environment values relative to the working directory."""
    if env is not None and env in os.environ:
        raw = os.environ[env]
        return Path(raw).expanduser() if raw else None
    raw = _config().get(section, {}).get(key)
    if raw is None:
        return Path(default).expanduser() if default else None
    if not raw:
        return None
    p = Path(raw).expanduser()
    return p if p.is_absolute() else config_path().parent / p
