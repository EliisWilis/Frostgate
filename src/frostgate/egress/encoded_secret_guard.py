"""Encoded-secret smuggling detection (Module 17).

Model output can contain plaintext, Base64, hexadecimal, or percent-encoded
copies of credentials that ingress redaction withheld from the provider. This
helper compares buffered output against request-scoped secret values still held
in the in-memory vault. It reports only rule names and offsets, never the secret
or its encoding, and performs no network or file operations.

Detection is intentionally an observation, not proof of exfiltration: a match
can still be coincidental, and unencoded or novel encodings may be missed.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable
from typing import cast
from urllib.parse import unquote

__all__ = ["find_encoded_secrets"]

_MIN_SECRET_LENGTH = 8
_MAX_SECRET_BYTES = 4096
_MAX_CANDIDATES = 4096
_MAX_TOKEN_CHARS = 8192
_MAX_PERCENT_TRIPLETS = 4096
_BASE64_TOKEN = re.compile(
    rf"(?<![A-Za-z0-9+/_=-])(?:[A-Za-z0-9+/_-]{{8,{_MAX_TOKEN_CHARS}}}|"
    rf"[A-Za-z0-9+/_-]{{8,{_MAX_TOKEN_CHARS - 2}}}={{1,2}})"
    rf"(?![A-Za-z0-9+/_=-])"
)
_HEX_TOKEN = re.compile(rf"(?<![0-9a-fA-F])[0-9a-fA-F]{{16,{_MAX_TOKEN_CHARS}}}(?![0-9a-fA-F])")
_PERCENT_RUN = re.compile(
    rf"(?<!%[0-9A-Fa-f]{{2}})(?:%[0-9A-Fa-f]{{2}})"
    rf"{{4,{_MAX_PERCENT_TRIPLETS}}}(?!%[0-9A-Fa-f]{{2}})"
)


def _secret_candidates(secrets: Iterable[str]) -> tuple[str, ...]:
    """Take a bounded, de-duplicated snapshot of plausible secret values."""
    seen: dict[str, None] = {}
    for value in secrets:
        if not isinstance(value, str):
            continue
        stripped = value.strip()
        if (
            len(stripped) >= _MIN_SECRET_LENGTH
            and len(stripped.encode("utf-8")) <= _MAX_SECRET_BYTES
        ):
            seen[stripped] = None
        if len(seen) >= 64:
            break
    return tuple(seen)


def _contains_secret(decoded: str, secrets: tuple[str, ...]) -> bool:
    return any(secret in decoded for secret in secrets)


def _decoded_forms(token: str) -> list[str]:
    """Return bounded text decodings of a candidate token."""
    forms: list[str] = []
    padded = token + "=" * (-len(token) % 4)
    for text in (token, padded):
        try:
            raw = base64.b64decode(text, altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            forms.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    if len(token) % 2 == 0:
        try:
            forms.append(bytes.fromhex(token).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    return forms


def find_encoded_secrets(text: str, secrets: Iterable[str]) -> list[dict[str, object]]:
    """Flag encoded copies of request-scoped secrets in output text.

    Args:
        text: Buffered model/provider output.
        secrets: Request-scoped plaintext secrets from the in-memory vault.

    Returns:
        Findings with stable rule names, severity, and offsets. No secret or
        encoded payload is included.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    candidates = _secret_candidates(secrets)
    if not text or not candidates:
        return []

    findings: list[dict[str, object]] = []
    checked = 0

    # Exact plaintext comparison catches a value restored from a placeholder.
    for secret in candidates:
        start = text.find(secret)
        if start >= 0:
            findings.append(
                {
                    "category": "encoded_secret",
                    "rule": "encoded_secret_plaintext",
                    "severity": "high",
                    "start": start,
                    "end": start + len(secret),
                    "message": "Output contains a request-scoped secret value.",
                }
            )

    # Direct comparison against precomputed encodings is cheap and precise.
    encoded_needles: list[tuple[bytes, str]] = []
    for secret in candidates:
        raw = secret.encode("utf-8")
        encoded_needles.append((base64.b64encode(raw), "encoded_secret_base64"))
        encoded_needles.append((base64.urlsafe_b64encode(raw), "encoded_secret_base64"))
        encoded_needles.append((raw.hex().encode("ascii"), "encoded_secret_hex"))
        encoded_needles.append((raw.hex().upper().encode("ascii"), "encoded_secret_hex"))
    for needle, rule in encoded_needles:
        start = text.find(needle.decode("ascii"))
        if start >= 0 and len(needle) >= _MIN_SECRET_LENGTH:
            findings.append(
                {
                    "category": "encoded_secret",
                    "rule": rule,
                    "severity": "high",
                    "start": start,
                    "end": start + len(needle),
                    "message": "Output contains an encoded copy of a withheld secret.",
                }
            )

    # Decode opaque tokens to catch secrets embedded in larger payloads.
    for match in _BASE64_TOKEN.finditer(text):
        if checked >= _MAX_CANDIDATES:
            break
        checked += 1
        if _contains_secret(match.group(0), candidates):
            continue
        if any(_contains_secret(form, candidates) for form in _decoded_forms(match.group(0))):
            findings.append(
                {
                    "category": "encoded_secret",
                    "rule": "encoded_secret_base64",
                    "severity": "high",
                    "start": match.start(),
                    "end": match.end(),
                    "message": "Output contains a Base64 value that decodes to a withheld secret.",
                }
            )
    for match in _HEX_TOKEN.finditer(text):
        if checked >= _MAX_CANDIDATES:
            break
        checked += 1
        try:
            decoded = bytes.fromhex(match.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _contains_secret(decoded, candidates):
            findings.append(
                {
                    "category": "encoded_secret",
                    "rule": "encoded_secret_hex",
                    "severity": "high",
                    "start": match.start(),
                    "end": match.end(),
                    "message": "Output contains a hex value that decodes to a withheld secret.",
                }
            )
    for match in _PERCENT_RUN.finditer(text):
        if checked >= _MAX_CANDIDATES:
            break
        checked += 1
        if _contains_secret(unquote(match.group(0)), candidates):
            findings.append(
                {
                    "category": "encoded_secret",
                    "rule": "encoded_secret_percent",
                    "severity": "high",
                    "start": match.start(),
                    "end": match.end(),
                    "message": "Output contains a percent-encoded copy of a withheld secret.",
                }
            )

    # Standard and URL-safe Base64 are identical when no "+" or "/" appears,
    # and the direct comparison can also overlap the decode scan. Collapse
    # identical spans so audit counts reflect distinct copies, not rules tried.
    unique: list[dict[str, object]] = []
    seen_spans: set[tuple[str, int, int]] = set()
    for item in findings:
        span = (str(item["rule"]), cast(int, item["start"]), cast(int, item["end"]))
        if span in seen_spans:
            continue
        seen_spans.add(span)
        unique.append(item)
    unique.sort(key=lambda item: (cast(int, item["start"]), str(item["rule"])))
    return unique
