"""Tests for the in-place self-update CLI command."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import typer

from frostgate.cli import update_command


def _checkout(tmp_path: Path) -> Path:
    root = tmp_path / "frostgate"
    (root / ".git").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname = "frostgate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    return root


class _Runner:
    def __init__(self, results: list[subprocess.CompletedProcess[str]]) -> None:
        self.results = results
        self.calls: list[tuple[list[str], Path]] = []

    def __call__(
        self, command: list[str], *, cwd: Path, check: bool, text: bool, capture_output: bool
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((command, cwd))
        return self.results.pop(0)


def _result(
    returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_update_pulls_and_reinstalls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _checkout(tmp_path)
    runner = _Runner([_result(), _result(), _result()])
    monkeypatch.setattr("frostgate.cli.subprocess.run", runner)

    update_command(repo=root)

    assert runner.calls == [
        (["git", "status", "--porcelain", "--untracked-files=no"], root),
        (["git", "pull", "--ff-only"], root),
        ([sys.executable, "-m", "pip", "install", "--upgrade", "."], root),
    ]
    assert "updated" in capsys.readouterr().out.lower()


def test_update_refuses_tracked_local_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _checkout(tmp_path)
    runner = _Runner([_result(stdout=" M src/frostgate/cli.py\n")])
    monkeypatch.setattr("frostgate.cli.subprocess.run", runner)

    with pytest.raises(typer.Exit) as exc:
        update_command(repo=root)

    assert exc.value.exit_code == 1
    assert len(runner.calls) == 1
    assert "local changes" in capsys.readouterr().err.lower()


def test_update_rejects_a_directory_that_is_not_a_checkout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(typer.Exit) as exc:
        update_command(repo=tmp_path)

    assert exc.value.exit_code == 2
    assert "checkout" in capsys.readouterr().err.lower()


def test_update_reports_pull_failure_without_reinstalling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _checkout(tmp_path)
    runner = _Runner([_result(), _result(returncode=1, stderr="not possible to fast-forward")])
    monkeypatch.setattr("frostgate.cli.subprocess.run", runner)

    with pytest.raises(typer.Exit) as exc:
        update_command(repo=root)

    assert exc.value.exit_code == 1
    assert len(runner.calls) == 2
    assert "fast-forward" in capsys.readouterr().err


def test_update_reports_reinstall_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _checkout(tmp_path)
    runner = _Runner([_result(), _result(), _result(returncode=1, stderr="pip failed")])
    monkeypatch.setattr("frostgate.cli.subprocess.run", runner)

    with pytest.raises(typer.Exit) as exc:
        update_command(repo=root)

    assert exc.value.exit_code == 1
    assert "pip failed" in capsys.readouterr().err
