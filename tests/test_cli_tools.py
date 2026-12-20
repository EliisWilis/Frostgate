"""Tests for the git/snapshot/provenance CLI commands."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import typer

from frostgate.cli import (
    git_scan,
    provenance_keygen,
    snapshot_create,
    snapshot_list,
    snapshot_rollback,
)
from frostgate.config import default_config

_GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(_GIT is None, reason="git executable not available")


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        [_GIT or "git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _init_repo(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test")
    (root / "file.txt").write_text("initial\n", encoding="utf-8")
    _git(root, "add", "file.txt")
    _git(root, "commit", "-q", "-m", "init")


def _config(tmp_path: Path, root: Path) -> Path:
    import yaml

    values = default_config(tmp_path)
    values["project_root"] = str(root)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(values), encoding="utf-8")
    return path


def test_git_scan_reports_findings_without_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / "leak.txt").write_text('password = "abc123supersecret"\n', encoding="utf-8")
    _git(repo, "add", "leak.txt")
    git_scan(staged=True, rev=None, config=_config(tmp_path, repo))
    out = capsys.readouterr().out
    assert "Potential secrets found" in out
    assert "abc123supersecret" not in out


def test_git_scan_clean_diff(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    git_scan(staged=True, rev=None, config=_config(tmp_path, repo))
    assert "No potential secrets" in capsys.readouterr().out


def test_snapshot_create_then_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    config = _config(tmp_path, repo)
    snapshot_create(label="manual", config=config)
    assert "Snapshot created" in capsys.readouterr().out
    snapshot_list(config=config)
    out = capsys.readouterr().out
    assert "refs/frostgate/snapshots/" in out


def test_snapshot_rollback_requires_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    config = _config(tmp_path, repo)
    monkeypatch.setattr("frostgate.cli.typer.confirm", lambda *a, **k: False)
    with pytest.raises(typer.Exit):
        snapshot_rollback(ref="refs/frostgate/snapshots/x", force=True, config=config)


def test_provenance_keygen_creates_private_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from frostgate.egress.provenance import load_key

    key_path = tmp_path / "provenance-key"
    provenance_keygen(path=key_path, force=False, config=None)
    assert key_path.exists()
    assert key_path.stat().st_mode & 0o077 == 0
    assert len(load_key(key_path)) == 32
    assert "Provenance key written" in capsys.readouterr().out


def test_provenance_keygen_refuses_overwrite(tmp_path: Path) -> None:
    key_path = tmp_path / "provenance-key"
    provenance_keygen(path=key_path, force=False, config=None)
    with pytest.raises(typer.Exit):
        provenance_keygen(path=key_path, force=False, config=None)
    provenance_keygen(path=key_path, force=True, config=None)
    assert key_path.exists()


def test_doctor_reports_metadata_only_without_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import yaml

    from frostgate.cli import doctor_command

    root = tmp_path / "proj"
    root.mkdir()
    values = default_config(tmp_path)
    values["project_root"] = str(root)
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump(values), encoding="utf-8")
    (tmp_path / "token").write_text("x" * 40, encoding="ascii")

    doctor_command(config=config)

    output = capsys.readouterr().out
    assert "Frostgate doctor report" in output
    assert "provider=openrouter" in output
    assert "local_auth=true" in output
    assert "agent_restore_secrets_mode=block_unsafe" in output
    assert "code_contract_only=false" in output
    assert "egress_self_check=pass" in output
    assert "audit_events=" in output
    assert str(root) not in output
    assert "x" * 40 not in output


def test_doctor_without_config_reports_unavailable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:

    from frostgate.cli import doctor_command

    config = tmp_path / "missing.yaml"
    doctor_command(config=config)
    output = capsys.readouterr().out
    assert "config=unavailable" in output
    assert "config_error=" in output
