from __future__ import annotations

from pathlib import Path

import pytest

from frostgate.agent.tools import ToolError, execute_tool


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("needle = 1\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("hello needle\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=needle\n", encoding="utf-8")
    (tmp_path / "binary.bin").write_bytes(b"needle\x00tail")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("needle\n", encoding="utf-8")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("needle\n", encoding="utf-8")
    (tmp_path / ".ssh" / "config").write_text("needle\n", encoding="utf-8")
    (tmp_path / ".aws").mkdir()
    (tmp_path / ".aws" / "credentials").write_text("needle\n", encoding="utf-8")
    (tmp_path / ".config" / "gcloud").mkdir(parents=True)
    (tmp_path / ".config" / "gcloud" / "credentials.db").write_text("needle\n", encoding="utf-8")
    return tmp_path


def test_read_file_returns_bounded_text(root: Path) -> None:
    result = execute_tool(
        "read_file",
        {"path": "notes.txt"},
        root=root,
        privacy_patterns=(".env", "**/.env"),
    )
    assert result == {"path": "notes.txt", "content": "hello needle\n", "truncated": False}


def test_read_file_blocks_sensitive_and_binary(root: Path) -> None:
    with pytest.raises(ToolError):
        execute_tool(
            "read_file",
            {"path": ".env"},
            root=root,
            privacy_patterns=(".env", "**/.env"),
        )
    with pytest.raises(ToolError):
        execute_tool(
            "read_file",
            {"path": "binary.bin"},
            root=root,
            privacy_patterns=(),
        )
    for sensitive_path in (
        ".ssh/id_ed25519",
        ".ssh/config",
        ".aws/credentials",
        ".config/gcloud/credentials.db",
    ):
        with pytest.raises(ToolError):
            execute_tool(
                "read_file",
                {"path": sensitive_path},
                root=root,
                privacy_patterns=(),
            )


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", ".git/config"])
def test_read_file_blocks_escape_and_git(root: Path, path: str) -> None:
    with pytest.raises(ToolError):
        execute_tool("read_file", {"path": path}, root=root, privacy_patterns=())


def test_read_file_truncates_large_files(root: Path) -> None:
    result = execute_tool(
        "read_file",
        {"path": "notes.txt"},
        root=root,
        privacy_patterns=(),
        max_file_bytes=5,
    )
    assert result["truncated"] is True
    assert result["content"] == "hello"


def test_list_dir_skips_git_and_symlinks(root: Path) -> None:
    (root / "link.txt").symlink_to(root / "notes.txt")
    result = execute_tool("list_dir", {"path": "."}, root=root, privacy_patterns=())
    names = {entry["name"] for entry in result["entries"]}
    assert "src" in names
    assert "notes.txt" in names
    assert ".git" not in names
    assert ".ssh" not in names
    assert ".aws" not in names
    assert "link.txt" not in names
    config_entries = execute_tool("list_dir", {"path": ".config"}, root=root, privacy_patterns=())
    assert all(entry["name"] != "gcloud" for entry in config_entries["entries"])


def test_search_text_skips_sensitive_binary_and_git(root: Path) -> None:
    result = execute_tool(
        "search_text",
        {"query": "needle"},
        root=root,
        privacy_patterns=(".env", "**/.env"),
    )
    paths = {match["path"] for match in result["matches"]}
    assert paths == {"src/app.py", "notes.txt"}
    assert result["files_scanned"] >= 2


def test_unknown_tool_is_refused(root: Path) -> None:
    with pytest.raises(ToolError):
        execute_tool("shell", {"command": "id"}, root=root, privacy_patterns=())
