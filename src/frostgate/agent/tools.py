"""Bounded, read-only tools for the opt-in Frostgate agentic mode.

Only three tools exist: ``read_file``, ``list_dir``, and ``search_text``.
None of them write files, spawn processes, open sockets, follow symlinks out of
the project root, or read paths that match the configured privacy patterns.

Results are bounded in bytes, entries, and matches. A tool result is untrusted
data sent back to the model; the model's next request still passes through the
normal Frostgate ingress redaction and egress inspection path.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

__all__ = ["TOOL_NAMES", "TOOL_SPECS", "ToolError", "execute_tool"]

_MAX_PATH_CHARS = 1024
_MAX_FILE_BYTES = 200_000
_MAX_LIST_ENTRIES = 500
_MAX_SEARCH_FILES = 2_000
_MAX_SEARCH_MATCHES = 50
_MAX_MATCH_LINE_CHARS = 240
_SKIP_DIR_NAMES = frozenset(
    {".git", ".venv", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}
)
_BINARY_SNIFF_BYTES = 8_192
_AGENT_DENY_PATTERNS = (
    ".ssh",
    ".ssh/**",
    "**/.ssh",
    "**/.ssh/**",
    ".aws",
    ".aws/**",
    "**/.aws",
    "**/.aws/**",
    ".gnupg",
    ".gnupg/**",
    "**/.gnupg",
    "**/.gnupg/**",
    ".kube",
    ".kube/**",
    "**/.kube",
    "**/.kube/**",
    ".docker",
    ".docker/**",
    "**/.docker",
    "**/.docker/**",
    ".config/gcloud",
    ".config/gcloud/**",
    "**/.config/gcloud",
    "**/.config/gcloud/**",
    ".netrc",
    "**/.netrc",
    ".npmrc",
    "**/.npmrc",
    ".pypirc",
    "**/.pypirc",
    ".git-credentials",
    "**/.git-credentials",
    "id_ed25519*",
    "**/id_ed25519*",
    "id_ecdsa*",
    "**/id_ecdsa*",
)


class ToolError(Exception):
    """A tool call could not be completed safely.

    Messages are generic and never include file contents or absolute paths.
    """


TOOL_NAMES = frozenset({"read_file", "list_dir", "search_text"})

TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "Read a UTF-8 text file inside the allowed project root. "
                "Sensitive files are refused. Output is bounded."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project-relative path or absolute path inside the root.",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": (
                "List the direct entries of a directory inside the allowed project "
                "root. Returns names and types only, bounded."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project-relative directory path, or '.' for the root.",
                    }
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_text",
            "description": (
                "Search for a literal substring in text files under the allowed "
                "project root. Skipped: binary files, sensitive files, and common "
                "vendor/cache directories. Results are bounded."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Literal text to search for (1-200 characters).",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional subdirectory to search. Defaults to the root.",
                    },
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
)


def _resolve_inside_root(root: Path, raw: Any) -> Path:
    """Resolve *raw* and require it to stay inside the project root."""
    if not isinstance(raw, str):
        raise ToolError("path must be a string")
    value = raw.strip()
    if not value or len(value) > _MAX_PATH_CHARS or "\x00" in value:
        raise ToolError("path is invalid")
    candidate = Path(value)
    try:
        resolved = (
            (candidate if candidate.is_absolute() else (root / candidate))
            .expanduser()
            .resolve(strict=False)
        )
        resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        raise ToolError("path is outside the permitted project root") from None
    if ".git" in resolved.parts:
        raise ToolError("path is not permitted")
    return resolved


def _is_sensitive(resolved: Path, root: Path, patterns: Iterable[str]) -> bool:
    """Match a resolved path against privacy globs using relative POSIX text."""
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError:
        return True
    normalized = relative.casefold()
    basename = resolved.name.casefold()
    for pattern in patterns:
        rule = str(pattern).replace("\\", "/").strip()
        if not rule:
            continue
        rule = rule.lstrip("!").casefold()
        if fnmatch.fnmatchcase(normalized, rule) or fnmatch.fnmatchcase(basename, rule):
            return True
    return False


def _read_text(path: Path, max_bytes: int) -> tuple[str, bool]:
    """Read a bounded UTF-8 text file, rejecting binary content."""
    try:
        info = path.stat()
    except OSError:
        raise ToolError("file is not readable") from None
    if not path.is_file():
        raise ToolError("path is not a regular file")
    if info.st_size > max_bytes:
        payload = path.read_bytes()[:_BINARY_SNIFF_BYTES]
        if b"\x00" in payload:
            raise ToolError("file looks binary")
        return "", True
    try:
        data = path.read_bytes()
    except OSError:
        raise ToolError("file is not readable") from None
    if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
        raise ToolError("file looks binary")
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        raise ToolError("file is not valid UTF-8 text") from None


def _read_file(
    root: Path, patterns: Iterable[str], args: dict[str, Any], max_bytes: int
) -> dict[str, Any]:
    path = _resolve_inside_root(root, args.get("path"))
    if _is_sensitive(path, root, patterns):
        raise ToolError("path is excluded by privacy policy")
    text, truncated = _read_text(path, max_bytes)
    if truncated:
        try:
            text = path.read_bytes()[:max_bytes].decode("utf-8", errors="replace")
        except OSError:
            raise ToolError("file is not readable") from None
    return {"path": path.relative_to(root).as_posix(), "content": text, "truncated": truncated}


def _list_dir(root: Path, patterns: Iterable[str], args: dict[str, Any]) -> dict[str, Any]:
    path = _resolve_inside_root(root, args.get("path", "."))
    if _is_sensitive(path, root, patterns):
        raise ToolError("path is excluded by privacy policy")
    try:
        if not path.is_dir():
            raise ToolError("path is not a directory")
        entries: list[dict[str, str]] = []
        for entry in sorted(path.iterdir(), key=lambda item: item.name.casefold()):
            if entry.name in _SKIP_DIR_NAMES or _is_sensitive(entry, root, patterns):
                continue
            if entry.is_symlink():
                continue
            if entry.is_dir():
                kind = "dir"
            elif entry.is_file():
                kind = "file"
            else:
                continue
            entries.append({"name": entry.name, "type": kind})
            if len(entries) >= _MAX_LIST_ENTRIES:
                break
    except OSError:
        raise ToolError("directory is not readable") from None
    return {"path": path.relative_to(root).as_posix() or ".", "entries": entries}


def _search_text(
    root: Path,
    patterns: Iterable[str],
    args: dict[str, Any],
    max_bytes: int,
) -> dict[str, Any]:
    query = args.get("query")
    if not isinstance(query, str) or not query.strip() or len(query) > 200:
        raise ToolError("query must be a non-empty string of at most 200 characters")
    query = query.strip()

    start = _resolve_inside_root(root, args.get("path", "."))
    if _is_sensitive(start, root, patterns):
        raise ToolError("path is excluded by privacy policy")
    if not start.exists() or not start.is_dir():
        raise ToolError("search path is not a directory")

    matches: list[dict[str, Any]] = []
    scanned = 0
    skipped = 0
    for current_root, dir_names, file_names in os.walk(start):
        dir_names[:] = sorted(
            name
            for name in dir_names
            if name not in _SKIP_DIR_NAMES
            and not _is_sensitive(Path(current_root) / name, root, patterns)
            and not (Path(current_root) / name).is_symlink()
        )
        for name in sorted(file_names):
            if scanned >= _MAX_SEARCH_FILES or len(matches) >= _MAX_SEARCH_MATCHES:
                break
            candidate = Path(current_root) / name
            if candidate.is_symlink():
                skipped += 1
                continue
            try:
                candidate.relative_to(root)
            except ValueError:
                skipped += 1
                continue
            if _is_sensitive(candidate, root, patterns):
                skipped += 1
                continue
            try:
                info = candidate.stat()
            except OSError:
                skipped += 1
                continue
            if not candidate.is_file() or info.st_size > max_bytes:
                skipped += 1
                continue
            try:
                data = candidate.read_bytes()
            except OSError:
                skipped += 1
                continue
            scanned += 1
            if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
                skipped += 1
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                skipped += 1
                continue
            for line_number, line in enumerate(text.splitlines(), start=1):
                if query not in line:
                    continue
                matches.append(
                    {
                        "path": candidate.relative_to(root).as_posix(),
                        "line": line_number,
                        "text": line[:_MAX_MATCH_LINE_CHARS],
                    }
                )
                if len(matches) >= _MAX_SEARCH_MATCHES:
                    break
        if scanned >= _MAX_SEARCH_FILES or len(matches) >= _MAX_SEARCH_MATCHES:
            break
    return {
        "query": query,
        "matches": matches,
        "files_scanned": scanned,
        "files_skipped": skipped,
        "truncated": scanned >= _MAX_SEARCH_FILES or len(matches) >= _MAX_SEARCH_MATCHES,
    }


def execute_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    root: Path,
    privacy_patterns: Iterable[str],
    max_file_bytes: int = _MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Execute one allowlisted read-only tool and return a JSON-ready result.

    Args:
        name: Tool name; must be one of :data:`TOOL_NAMES`.
        arguments: Parsed tool arguments from the model.
        root: Resolved project root.
        privacy_patterns: Glob patterns that must never be read.
        max_file_bytes: Per-file read bound.

    Raises:
        ToolError: For unknown tools, unsafe paths, or unreadable content.
    """
    if name not in TOOL_NAMES:
        raise ToolError("unknown tool")
    if not isinstance(arguments, dict):
        raise ToolError("tool arguments must be an object")
    if type(max_file_bytes) is not int or not 1 <= max_file_bytes <= 5_000_000:
        raise ToolError("max_file_bytes is invalid")
    root = Path(root).resolve(strict=False)
    patterns = (*_AGENT_DENY_PATTERNS, *(str(item) for item in privacy_patterns))
    if name == "read_file":
        return _read_file(root, patterns, arguments, max_file_bytes)
    if name == "list_dir":
        return _list_dir(root, patterns, arguments)
    return _search_text(root, patterns, arguments, max_file_bytes)
