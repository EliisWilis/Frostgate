"""Tests for the config list/get/set/unset CLI commands."""

from __future__ import annotations

from pathlib import Path

import pytest
import typer
import yaml

from frostgate.cli import config_get, config_list, config_set, config_unset
from frostgate.config import default_config, load_settings


def _config(tmp_path: Path) -> Path:
    values = default_config(tmp_path)
    values["project_root"] = str(tmp_path)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(values), encoding="utf-8")
    return path


def test_config_list_prints_effective_settings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_list(config=_config(tmp_path))
    output = capsys.readouterr().out
    assert "provider: openrouter" in output
    assert "agentic_enabled: false" in output
    assert "agentic_max_steps: 6" in output


def test_config_get_prints_one_setting(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config_get("provider", config=_config(tmp_path))
    assert capsys.readouterr().out.strip() == "openrouter"


def test_config_set_validates_and_persists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _config(tmp_path)
    config_set("agentic_enabled", "true", config=path)
    assert "agentic_enabled: true" in capsys.readouterr().out
    assert load_settings(path).agentic_enabled is True


def test_config_set_rejects_invalid_value_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _config(tmp_path)
    with pytest.raises(typer.Exit):
        config_set("agentic_max_steps", "0", config=path)
    assert "between 1 and 32" in capsys.readouterr().err
    assert load_settings(path).agentic_max_steps == 6


def test_config_set_rejects_unknown_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(typer.Exit):
        config_set("not_a_setting", "1", config=_config(tmp_path))
    assert "Unknown setting name" in capsys.readouterr().err


def test_config_unset_reverts_to_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _config(tmp_path)
    config_set("agentic_enabled", "true", config=path)
    capsys.readouterr()
    config_unset("agentic_enabled", config=path)
    assert "reverted" in capsys.readouterr().out
    assert load_settings(path).agentic_enabled is False
