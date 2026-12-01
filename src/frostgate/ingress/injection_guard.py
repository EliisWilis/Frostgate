"""Deterministic stripping of invisible prompt-injection control sequences.

This module targets a narrow, well-defined class of text: Unicode bidirectional
overrides, zero-width joiners, Unicode tag characters, and chat-template control
tokens. These constructs have no legitimate place in ordinary source code and
are commonly used to hide instructions from human review.

It deliberately does **not** attempt to classify natural-language instruction
text. Removing words such as "ignore previous instructions" would corrupt valid
documentation and still fail against paraphrases. Treat this module as bounded
input normalisation, not a prompt-injection guarantee.
"""

from __future__ import annotations

import re
import unicodedata

__all__ = ["sanitize_injection"]

# Zero-width, bidi-control, and tag characters. Newlines and tabs are preserved.
_CONTROL_CODEPOINTS = frozenset(
    {
        0x061C,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0xFEFF,
    }
)

_CHAT_TEMPLATE_TOKEN = re.compile(
    r"<\|(?:im_start|im_end|system|developer|assistant|user|endoftext|eot_id|"
    r"start_header_id|end_header_id)\|>",
    re.IGNORECASE,
)


def _is_dropped_character(char: str) -> bool:
    """Return whether a single character is an invisible control to remove."""
    codepoint = ord(char)
    if codepoint in (0x09, 0x0A, 0x0D):
        return False
    if codepoint in _CONTROL_CODEPOINTS:
        return True
    # Unicode tag characters (U+E0000..U+E007F) can smuggle ASCII payloads.
    if 0xE0000 <= codepoint <= 0xE007F:
        return True
    # Other C0/C1 controls and format characters are not valid in model input.
    category = unicodedata.category(char)
    return category in {"Cc", "Cf"}


def sanitize_injection(text: str) -> tuple[str, dict[str, int]]:
    """Remove invisible control sequences and chat-template tokens from text.

    Args:
        text: Untrusted ingress string.

    Returns:
        A ``(sanitized_text, counts)`` pair. ``counts`` records only how many
        control characters and template tokens were removed; it never contains
        the removed content.

    Raises:
        TypeError: If ``text`` is not a string.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text:
        return text, {"control_chars_removed": 0, "template_tokens_removed": 0}

    cleaned = "".join(char for char in text if not _is_dropped_character(char))
    control_removed = len(text) - len(cleaned)
    without_templates, template_removed = _CHAT_TEMPLATE_TOKEN.subn("", cleaned)
    return without_templates, {
        "control_chars_removed": control_removed,
        "template_tokens_removed": template_removed,
    }
