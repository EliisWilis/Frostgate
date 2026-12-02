"""Local Git-context secret scanning (Module 4).

The proxy only sees chat text, so this helper inspects Git-like content that the
caller explicitly supplies: a staged diff, an unstaged diff, or a commit range
inside the configured project root. It reuses the same secret patterns as
ingress redaction and returns only counts/line numbers, never matched values.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from frostgate.ingress.secret_redactor import find_secret_spans

__all__ = ["GitScanResult", "GitScanError", "scan_diff_text", "read_git_diff"]

_MAX_DIFF_BYTES = 32_000_000


class GitScanError(RuntimeError):
    """A Git operation could not be completed safely; message is non-secret."""


@dataclass(frozen=True, slots=True)
class GitScanResult:
    """Metadata-only summary of a Git secret scan."""

    findings: int
    lines: tuple[int, ...]
    scanned_bytes: int

    def as_dict(self) -> dict[str, object]:
        return {
            "findings": self.findings,
            "lines": list(self.lines),
            "scanned_bytes": self.scanned_bytes,
        }


def scan_diff_text(text: str, *, max_findings: int = 256) -> GitScanResult:
    """Scan diff text for credentials using the ingress secret patterns.

    Only line numbers and lengths are reported. Matched secret values are never
    returned or logged.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(max_findings, int) or max_findings < 1:
        raise ValueError("max_findings must be a positive integer")

    spans = find_secret_spans(text)
    lines: list[int] = []
    cursor = 0
    line_number = 1
    for start, _end in spans[:max_findings]:
        line_number += text.count("\n", cursor, start)
        cursor = start
        lines.append(line_number)
    return GitScanResult(
        findings=len(spans),
        lines=tuple(lines),
        scanned_bytes=len(text.encode("utf-8", errors="replace")),
    )


def read_git_diff(
    project_root: Path,
    *,
    staged: bool = False,
    rev: str | None = None,
) -> str:
    """Read a bounded Git diff from *project_root* without shell interpretation.

    Args:
        project_root: Trusted workspace root.
        staged: Use ``git diff --cached`` instead of the working-tree diff.
        rev: Optional explicit revision/range passed to ``git diff``.

    Raises:
        GitScanError: If Git fails, output is oversized, or the root is invalid.
    """
    root = Path(project_root).expanduser().resolve(strict=False)
    if not root.is_dir():
        raise GitScanError("Project root is not a directory")
    if rev is not None:
        # A revision is passed as a single argv element after Git options. It
        # must never look like an option (e.g. ``--output=...`` or
        # ``--ext-diff``), which would let a caller change Git's behaviour or
        # write files, and it must be a single whitespace-free token.
        if (
            not rev
            or rev.startswith("-")
            or any(char.isspace() or char in "\x00" for char in rev)
        ):
            raise GitScanError("Revision contains invalid characters")

    command = ["git", "-C", str(root), "diff", "--no-color", "--no-ext-diff"]
    if staged:
        command.append("--cached")
    if rev is not None:
        command.append(rev)

    try:
        completed = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        raise GitScanError("Git diff could not be read") from None
    if completed.returncode != 0:
        raise GitScanError("Git diff failed; check the repository and revision")
    if len(completed.stdout) > _MAX_DIFF_BYTES:
        raise GitScanError("Git diff exceeds the scan size limit")
    try:
        return completed.stdout.decode("utf-8", errors="replace")
    except UnicodeError:
        raise GitScanError("Git diff was not valid text") from None
