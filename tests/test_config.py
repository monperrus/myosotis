"""Settings precedence: environment, then config file, then default; config paths relative to the file."""
from __future__ import annotations

from pathlib import Path

import pytest

from myosotis import _config


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    p = tmp_path / "conf" / "config.toml"
    p.parent.mkdir()
    p.write_text('[kit]\ndir = "kit"\nmodel = "/abs/stores.json"\nrepo = ""\nremotes = {a = "h:kit/"}\n')
    monkeypatch.setenv("MYOSOTIS_CONFIG", str(p))
    _config._config.cache_clear()
    yield p
    _config._config.cache_clear()


def test_config_value_and_relative_path(cfg: Path) -> None:
    assert _config.path("kit", "dir", "X_DIR") == cfg.parent / "kit"
    assert _config.path("kit", "model") == Path("/abs/stores.json")
    assert _config.value("kit", "remotes", "X_REMOTES") == {"a": "h:kit/"}


def test_environment_wins_and_empty_disables(cfg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("X_DIR", "/elsewhere")
    assert _config.path("kit", "dir", "X_DIR") == Path("/elsewhere")
    monkeypatch.setenv("X_DIR", "")
    assert _config.path("kit", "dir", "X_DIR") is None
    assert _config.path("kit", "repo", None, "/default") is None   # "" in the file disables too


def test_default_when_absent(cfg: Path) -> None:
    assert _config.path("kit", "stamps", None, "/d/stamps") == Path("/d/stamps")
    assert _config.path("audit", "model") is None
    assert _config.value("kit", "repo_bundle", None, "repo.age") == "repo.age"


def test_missing_file_is_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MYOSOTIS_CONFIG", str(tmp_path / "absent.toml"))
    _config._config.cache_clear()
    assert _config.value("kit", "dir", None, "d") == "d"
    _config._config.cache_clear()
