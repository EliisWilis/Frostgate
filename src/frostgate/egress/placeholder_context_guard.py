"""Detect placeholders in contexts where restoring their secrets is unsafe."""

from __future__ import annotations

import re

_PLACEHOLDER = r"__FROSTGATE_SEC_\d{3,}__"
_MARKER = "__FROSTGATE_SEC_"
_UNSAFE_CONTEXTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("placeholder_in_url", re.compile(rf"https?://[^\s)\"']*{_PLACEHOLDER}", re.I)),
    (
        "placeholder_in_shell",
        re.compile(
            rf"(?m)^\s*(?:\$\s*)?(?:sudo\s+)?"
            rf"(?:curl|wget|http|nc|ncat|ssh|scp|rsync|telnet|python|python3|node|deno|bash|sh|zsh|powershell)"
            rf"\b[^\n]*{_PLACEHOLDER}",
            re.I,
        ),
    ),
    (
        "placeholder_in_export",
        re.compile(
            rf"\b(?:export|set|setx)\s+[A-Za-z0-9_]{{1,64}}\s*=\s*[\"']?{_PLACEHOLDER}", re.I
        ),
    ),
    (
        "placeholder_in_header",
        re.compile(
            rf"(?:authorization|x-api-key|api-key|cookie|set-cookie|proxy-authorization)"
            rf"\s*:\s*[^\n]*{_PLACEHOLDER}",
            re.I,
        ),
    ),
    (
        "placeholder_in_query",
        re.compile(rf"[?&][A-Za-z0-9_.-]{{1,64}}=[^\s&#]*{_PLACEHOLDER}"),
    ),
)


def find_unsafe_placeholder_contexts(text: str) -> list[str]:
    """Return rule names only; never include placeholder-adjacent content."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if _MARKER not in text:
        return []
    return [name for name, pattern in _UNSAFE_CONTEXTS if pattern.search(text)]
