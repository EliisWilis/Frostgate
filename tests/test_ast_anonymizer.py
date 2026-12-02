"""Regression tests for Module 7: AST-level code anonymizer (fail-closed helper)."""

from __future__ import annotations

import pytest

from frostgate.ingress import ast_anonymizer


def test_disabled_returns_input_unchanged() -> None:
    text = "```python\nx = 1\n```\n"
    assert ast_anonymizer.anonymize_code_blocks(text, {"x": "y"}, enabled=False) == (text, 0)


def test_enabled_without_mapping_returns_input_unchanged() -> None:
    text = "```python\nx = 1\n```\n"
    assert ast_anonymizer.anonymize_code_blocks(text, None, enabled=True) == (text, 0)


def test_missing_parser_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ast_anonymizer, "_make_parser", lambda language: None)
    text = "```python\nx = 1\n```\n"
    assert ast_anonymizer.anonymize_code_blocks(text, {"x": "y"}, enabled=True) == (text, 0)


def test_non_fenced_text_is_never_transformed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ast_anonymizer, "_make_parser", lambda language: None)
    text = "x = 1\nno code fence here"
    assert ast_anonymizer.anonymize_code_blocks(text, {"x": "y"}, enabled=True) == (text, 0)


def test_non_string_input_is_rejected() -> None:
    with pytest.raises(TypeError):
        ast_anonymizer.anonymize_code_blocks(123, {}, enabled=True)  # type: ignore[arg-type]


def test_safe_identifier_rejects_keywords_and_bad_chars() -> None:
    assert ast_anonymizer._is_safe_identifier("renamed", "python") is True
    assert ast_anonymizer._is_safe_identifier("return", "python") is False
    assert ast_anonymizer._is_safe_identifier("1bad", "python") is False
    assert ast_anonymizer._is_safe_identifier("bad-name", "python") is False
