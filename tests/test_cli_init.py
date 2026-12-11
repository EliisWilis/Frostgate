"""Tests for the model that `frostgate init` writes."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from frostgate.cli import _INIT_DEFAULT_MODELS, app


def _init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> tuple[int, dict]:
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    result = CliRunner().invoke(app, ["init", "--project-root", str(project), *args], input="n\n")
    config_path = home / ".frostgate" / "config.yaml"
    values = yaml.safe_load(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
    return result.exit_code, values


@pytest.mark.parametrize("provider", sorted(_INIT_DEFAULT_MODELS))
def test_init_writes_a_real_model_for_each_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    code, values = _init(tmp_path, monkeypatch, "--provider", provider)
    assert code == 0
    assert values["provider"] == provider
    assert values["model"] == _INIT_DEFAULT_MODELS[provider]
    assert values["model"] != "default"


def test_init_accepts_a_model_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, values = _init(tmp_path, monkeypatch, "--provider", "groq", "--model", "  my-model  ")
    assert code == 0
    assert values["model"] == "my-model"


def test_init_rejects_a_blank_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, values = _init(tmp_path, monkeypatch, "--provider", "groq", "--model", "   ")
    assert code == 2
    assert values == {}
