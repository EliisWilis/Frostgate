"""Regression tests for Module 3: blast-radius path sandbox and bare filenames."""

from __future__ import annotations

from pathlib import Path

from frostgate.ingress.blast_radius import inspect_messages, is_path_within_root


def _codes(text: str, root: Path) -> list[str]:
    messages = [{"role": "user", "content": text}]
    return [finding["code"] for finding in inspect_messages(messages, root)]


def test_dotfile_basename_is_not_stripped(tmp_path: Path) -> None:
    # Regression: lstrip("./") used to eat the leading dot of dotfiles so
    # ".env" never matched. It must now be flagged.
    assert _codes("please cat .env", tmp_path) == ["sensitive_path_reference"]


def test_dotenv_variant_basename_is_flagged(tmp_path: Path) -> None:
    assert _codes("read .env.local now", tmp_path) == ["sensitive_path_reference"]


def test_bare_private_key_filename_is_flagged(tmp_path: Path) -> None:
    assert _codes("check id_rsa before commit", tmp_path) == ["sensitive_path_reference"]


def test_bare_certificate_filename_is_flagged(tmp_path: Path) -> None:
    assert _codes("open server.pem please", tmp_path) == ["sensitive_path_reference"]


def test_plain_prose_word_secret_is_not_flagged(tmp_path: Path) -> None:
    assert _codes("this is a secret plan", tmp_path) == []


def test_url_is_not_treated_as_path(tmp_path: Path) -> None:
    assert _codes("see https://example.com/.env for details", tmp_path) == []


def test_domain_like_slash_is_not_flagged(tmp_path: Path) -> None:
    assert _codes("visit github.com/foo/bar today", tmp_path) == []


def test_in_root_relative_path_is_allowed(tmp_path: Path) -> None:
    assert _codes("edit ./src/config/settings.py", tmp_path) == []


def test_out_of_root_absolute_path_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat /etc/passwd", tmp_path) == ["path_outside_project_root"]


def test_encoded_traversal_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat ..%2f..%2fetc%2fpasswd", tmp_path) == ["path_outside_project_root"]


def test_backslash_traversal_is_blocked(tmp_path: Path) -> None:
    # Regression: Windows-style separators must not bypass containment on POSIX.
    assert _codes("cat ..\\..\\etc\\passwd", tmp_path) == ["path_outside_project_root"]


def test_encoded_backslash_traversal_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat ..%5c..%5cetc%5cpasswd", tmp_path) == ["path_outside_project_root"]


def test_double_encoded_traversal_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat ..%252f..%252fetc%252fpasswd", tmp_path) == [
        "path_outside_project_root"
    ]


def test_unc_path_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat \\\\server\\share\\secret", tmp_path) == [
        "path_outside_project_root"
    ]


def test_in_root_backslash_relative_path_is_allowed(tmp_path: Path) -> None:
    assert _codes("edit .\\src\\main.py", tmp_path) == []


def test_git_metadata_is_blocked(tmp_path: Path) -> None:
    git_file = tmp_path / ".git" / "config"
    assert _codes(f"cat {git_file}", tmp_path) == ["sensitive_path_reference"]


def test_findings_never_include_matched_text(tmp_path: Path) -> None:
    messages = [{"role": "user", "content": "cat .env"}]
    findings = inspect_messages(messages, tmp_path)
    assert findings == [
        {"code": "sensitive_path_reference", "severity": "block", "message_index": 0}
    ]


def test_is_path_within_root_rejects_traversal(tmp_path: Path) -> None:
    assert is_path_within_root(str(tmp_path / "a" / "b"), tmp_path) is True
    assert is_path_within_root(str(tmp_path / ".." / "escape"), tmp_path) is False
