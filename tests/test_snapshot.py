"""Regression tests for Module 18: workspace snapshot and rollback."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from frostgate.snapshot import (
    SnapshotError,
    create_snapshot,
    list_snapshots,
    rollback_snapshot,
)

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


def test_clean_tree_snapshot_points_at_head(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    snapshot = create_snapshot(tmp_path, "clean")
    assert snapshot.dirty is False
    assert snapshot.ref.startswith("refs/frostgate/snapshots/")


def test_dirty_tree_snapshot_captures_changes(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    (tmp_path / "file.txt").write_text("changed\n", encoding="utf-8")
    snapshot = create_snapshot(tmp_path, "dirty")
    assert snapshot.dirty is True
    # The working tree is untouched by the non-destructive snapshot.
    assert (tmp_path / "file.txt").read_text(encoding="utf-8") == "changed\n"


def test_list_snapshots_returns_created_ref(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    snapshot = create_snapshot(tmp_path, "listed")
    refs = {item.ref for item in list_snapshots(tmp_path)}
    assert snapshot.ref in refs


def test_rollback_restores_clean_snapshot(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    snapshot = create_snapshot(tmp_path, "base")
    (tmp_path / "file.txt").write_text("modified\n", encoding="utf-8")
    _git(tmp_path, "commit", "-q", "-am", "change")
    rollback_snapshot(tmp_path, snapshot.ref, force=True)
    assert (tmp_path / "file.txt").read_text(encoding="utf-8") == "initial\n"


def test_rollback_refuses_dirty_tree_without_force(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    snapshot = create_snapshot(tmp_path, "base")
    (tmp_path / "file.txt").write_text("uncommitted\n", encoding="utf-8")
    with pytest.raises(SnapshotError):
        rollback_snapshot(tmp_path, snapshot.ref, force=False)


def test_invalid_label_is_rejected(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    with pytest.raises(SnapshotError):
        create_snapshot(tmp_path, "bad label!")


def test_rollback_rejects_foreign_ref(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    with pytest.raises(SnapshotError):
        rollback_snapshot(tmp_path, "refs/heads/main", force=True)
