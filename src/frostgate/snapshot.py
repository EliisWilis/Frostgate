"""Workspace Git snapshot and rollback helpers (Module 18).

Snapshots are created at the workspace write boundary, not inside the proxy
request pipeline: the proxy never observes later filesystem edits. Snapshot refs
live under ``refs/frostgate/snapshots/`` and are plain Git objects, so normal Git
tooling can inspect them. Rollback is explicit, confirmed, root-confined, and
refuses to overwrite uncommitted work unless the caller forces it.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

__all__ = [
    "SnapshotError",
    "Snapshot",
    "create_snapshot",
    "list_snapshots",
    "rollback_snapshot",
]

_REF_PREFIX = "refs/frostgate/snapshots/"
_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_HEX_RE = re.compile(r"^[0-9a-f]{40,64}$")


class SnapshotError(RuntimeError):
    """A snapshot operation failed; messages never contain secrets."""


@dataclass(frozen=True, slots=True)
class Snapshot:
    ref: str
    commit: str
    dirty: bool

    def as_dict(self) -> dict[str, object]:
        return {"ref": self.ref, "commit": self.commit, "dirty": self.dirty}


def _git(root: Path, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[bytes]:
    command = ["git", "-C", str(root), *args]
    try:
        return subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        raise SnapshotError("Git command could not be executed") from None


def _resolve_root(project_root: Path) -> Path:
    root = Path(project_root).expanduser().resolve(strict=False)
    if not root.is_dir():
        raise SnapshotError("Project root is not a directory")
    return root


def _is_dirty(root: Path) -> bool:
    completed = _git(root, "status", "--porcelain", "--untracked-files=no")
    if completed.returncode != 0:
        raise SnapshotError("Git status failed; is this a repository?")
    return bool(completed.stdout.strip())


def create_snapshot(project_root: Path, label: str = "manual") -> Snapshot:
    """Create a non-destructive snapshot ref for the current workspace state.

    Dirty tracked changes are captured with ``git stash create`` (which does not
    modify the working tree or stash list). A clean tree points at ``HEAD``.
    """
    root = _resolve_root(project_root)
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise SnapshotError("Snapshot label must match [A-Za-z0-9._-]{1,48}")
    dirty = _is_dirty(root)
    if dirty:
        created = _git(root, "stash", "create", "frostgate snapshot")
        if created.returncode != 0 or not created.stdout.strip():
            raise SnapshotError("Could not create a snapshot of the working tree")
        commit = created.stdout.strip().decode("ascii")
    else:
        head = _git(root, "rev-parse", "HEAD")
        if head.returncode != 0:
            raise SnapshotError("Could not resolve repository HEAD")
        commit = head.stdout.strip().decode("ascii")
    if not _HEX_RE.fullmatch(commit):
        raise SnapshotError("Git returned an unexpected snapshot identifier")

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    ref = f"{_REF_PREFIX}{stamp}-{label}"
    update = _git(root, "update-ref", ref, commit)
    if update.returncode != 0:
        raise SnapshotError("Could not record the snapshot reference")
    return Snapshot(ref=ref, commit=commit, dirty=dirty)


def list_snapshots(project_root: Path) -> list[Snapshot]:
    """List snapshot references, newest last, without inspecting file contents."""
    root = _resolve_root(project_root)
    completed = _git(root, "for-each-ref", "--format=%(refname) %(objectname)", _REF_PREFIX)
    if completed.returncode != 0:
        raise SnapshotError("Could not list snapshot references")
    rows: list[Snapshot] = []
    for line in completed.stdout.decode("utf-8", errors="replace").splitlines():
        ref, _, commit = line.partition(" ")
        if ref.startswith(_REF_PREFIX) and _HEX_RE.fullmatch(commit):
            rows.append(Snapshot(ref=ref, commit=commit, dirty=False))
    return rows


def rollback_snapshot(project_root: Path, ref: str, *, force: bool = False) -> Snapshot:
    """Reset the worktree to a snapshot after explicit confirmation.

    Uncommitted tracked changes are refused unless ``force`` is true. The caller
    must still ask the human for confirmation; this function performs no prompt.
    """
    root = _resolve_root(project_root)
    if (
        not isinstance(ref, str)
        or not ref.startswith(_REF_PREFIX)
        or any(char.isspace() or char in "\x00\n\r" for char in ref)
    ):
        raise SnapshotError("Rollback target must be a Frostgate snapshot reference")
    resolved = _git(root, "rev-parse", "--verify", ref)
    if resolved.returncode != 0:
        raise SnapshotError("Snapshot reference does not exist")
    commit = resolved.stdout.strip().decode("ascii")
    if not _HEX_RE.fullmatch(commit):
        raise SnapshotError("Snapshot reference is invalid")
    if not force and _is_dirty(root):
        raise SnapshotError(
            "Working tree has uncommitted tracked changes; commit, stash, or pass --force"
        )
    reset = _git(root, "reset", "--hard", commit)
    if reset.returncode != 0:
        raise SnapshotError("Rollback failed; inspect the repository state manually")
    return Snapshot(ref=ref, commit=commit, dirty=False)
