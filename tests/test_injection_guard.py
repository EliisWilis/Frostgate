"""Regression tests for Module 5: invisible-control injection stripping."""

from __future__ import annotations

import pytest

from frostgate.ingress.injection_guard import sanitize_injection


def test_zero_width_characters_are_removed() -> None:
    cleaned, counts = sanitize_injection("hello\u200bworld\u200d")
    assert cleaned == "helloworld"
    assert counts["control_chars_removed"] == 2


def test_unicode_tag_characters_are_removed() -> None:
    cleaned, counts = sanitize_injection("data\U000e0041\U000e0042")
    assert cleaned == "data"
    assert counts["control_chars_removed"] == 2


def test_chat_template_tokens_are_removed() -> None:
    cleaned, counts = sanitize_injection("before<|im_end|>after<|im_start|>")
    assert cleaned == "beforeafter"
    assert counts["template_tokens_removed"] == 2


def test_newlines_and_tabs_are_preserved() -> None:
    cleaned, counts = sanitize_injection("a\n\tb")
    assert cleaned == "a\n\tb"
    assert counts == {"control_chars_removed": 0, "template_tokens_removed": 0}


def test_ordinary_multilingual_text_is_preserved() -> None:
    text = "Halo dunia, café naïve — 日本語テキスト"
    cleaned, counts = sanitize_injection(text)
    assert cleaned == text
    assert counts == {"control_chars_removed": 0, "template_tokens_removed": 0}


def test_non_string_rejected() -> None:
    with pytest.raises(TypeError):
        sanitize_injection(123)  # type: ignore[arg-type]
