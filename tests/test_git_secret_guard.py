"""Regression tests for Module 4: Git-context secret scanning."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from frostgate.ingress.git_secret_guard import (
    GitScanError,
    read_git_diff,
    scan_diff_text,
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


def test_scan_diff_text_finds_credential_without_leaking_it() -> None:
    diff = '+password = "abc123supersecret"\n'
    result = scan_diff_text(diff)
    assert result.findings >= 1
    assert "abc123supersecret" not in repr(result)


def test_scan_diff_text_clean_diff_has_no_findings() -> None:
    result = scan_diff_text("+def add(a, b):\n+    return a + b\n")
    assert result.findings == 0
    assert result.lines == ()


def test_scan_diff_text_reports_bounded_line_numbers() -> None:
    diff = "line one\nline two\n+api_key = abcdefghijklmnopqrstuvwxyz\n"
    result = scan_diff_text(diff)
    assert result.findings == 1
    assert result.lines == (3,)


def test_scan_diff_text_rejects_non_string() -> None:
    with pytest.raises(TypeError):
        scan_diff_text(b"bytes")  # type: ignore[arg-type]


def test_read_git_diff_scans_staged_secret(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    (tmp_path / "leak.txt").write_text('password = "abc123supersecret"\n', encoding="utf-8")
    _git(tmp_path, "add", "leak.txt")
    text = read_git_diff(tmp_path, staged=True)
    assert "abc123supersecret" in text
    result = scan_diff_text(text)
    assert result.findings >= 1


def test_read_git_diff_rejects_invalid_root(tmp_path: Path) -> None:
    with pytest.raises(GitScanError):
        read_git_diff(tmp_path / "missing")


def test_read_git_diff_rejects_newline_in_revision(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    with pytest.raises(GitScanError):
        read_git_diff(tmp_path, rev="HEAD\n--output=/tmp/x")


@pytest.mark.parametrize("rev", ["--output=/tmp/x", "--ext-diff", "-p"])
def test_read_git_diff_rejects_option_injection(tmp_path: Path, rev: str) -> None:
    _init_repo(tmp_path)
    with pytest.raises(GitScanError):
        read_git_diff(tmp_path, rev=rev)


def test_read_git_diff_rejects_whitespace_in_revision(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    with pytest.raises(GitScanError):
        read_git_diff(tmp_path, rev="HEAD --output=/tmp/x")
