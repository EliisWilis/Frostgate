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


def test_bare_sensitive_names_can_be_allowed_while_paths_stay_blocked(tmp_path: Path) -> None:
    # Instruction-heavy clients (for example Gemini CLI) name ".env" in their own
    # system prompt. Operators may relax only the bare-filename rule for them.
    instruction = "Rigorously protect `.env` files and `.git`."
    messages = [{"role": "system", "content": instruction}]
    assert [
        finding["code"]
        for finding in inspect_messages(messages, tmp_path, bare_sensitive_names=False)
    ] == []
    assert [finding["code"] for finding in inspect_messages(messages, tmp_path)] == [
        "sensitive_path_reference"
    ]
    outside = [{"role": "user", "content": "please cat /etc/passwd"}]
    assert [
        finding["code"]
        for finding in inspect_messages(outside, tmp_path, bare_sensitive_names=False)
    ] == ["path_outside_project_root"]


def test_url_is_not_treated_as_path(tmp_path: Path) -> None:
    assert _codes("see https://example.com/.env for details", tmp_path) == []


def test_closing_xml_tag_is_not_a_path(tmp_path: Path) -> None:
    # ``</root>`` closes a tag; it is not a reference to the filesystem root.
    assert _codes("<root>x</root>", tmp_path) == []
    assert _codes("cat /root/secret", tmp_path) == ["path_outside_project_root"]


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
    assert _codes("cat ..%252f..%252fetc%252fpasswd", tmp_path) == ["path_outside_project_root"]


def test_unc_path_is_blocked(tmp_path: Path) -> None:
    assert _codes("cat \\\\server\\share\\secret", tmp_path) == ["path_outside_project_root"]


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


def test_foreign_absolute_paths_can_be_allowed(tmp_path: Path) -> None:
    # Agent instructions sometimes contain Windows examples such as
    # ``C:\\repo\\project\\main.rs`` that are not real host references.
    message = [{"role": "system", "content": "Example: C:\\repo\\project\\main.rs:12:5"}]
    assert [item["code"] for item in inspect_messages(message, tmp_path)] == [
        "path_outside_project_root"
    ]
    assert inspect_messages(message, tmp_path, foreign_absolute_paths=False) == []
    still_blocked = [{"role": "user", "content": "cat /etc/passwd"}]
    assert [
        item["code"]
        for item in inspect_messages(still_blocked, tmp_path, foreign_absolute_paths=False)
    ] == ["path_outside_project_root"]
