"""In-memory secret redaction and restoration for Frostgate ingress.

Secrets are held only in :class:`SessionVault` memory and are never logged.
The module has no mandatory third-party dependencies.
"""

from __future__ import annotations

import math
import re
import threading
import time
from typing import Final

_PLACEHOLDER_PREFIX: Final[str] = "__FROSTGATE_SEC_"
_PLACEHOLDER_RE: Final[re.Pattern[str]] = re.compile(r"__FROSTGATE_SEC_\d{3,}__")
_ENTROPY_MIN_LENGTH: Final[int] = 20
_ENTROPY_THRESHOLD: Final[float] = 4.5
_MAX_REDACTION_SPANS: Final[int] = 2048

_BEARER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\bBearer\s+([A-Za-z0-9._~+/=-]{1,})", re.IGNORECASE
)
# Basic/Token/Negotiate carry a single opaque credential after the scheme word.
# Digest carries comma-separated key/value parameters. Capture only that
# parameter list so unrelated prose later on the same line remains readable.
_AUTH_CREDENTIAL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\bauthorization\b\s*[:=]\s*(?:basic|token|negotiate)\s+([A-Za-z0-9._~+/=-]{1,})",
    re.IGNORECASE,
)
_DIGEST_CREDENTIAL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\bauthorization\b\s*[:=]\s*digest\s+((?:"
    r"[A-Za-z][A-Za-z0-9_-]*\s*=\s*(?:\"(?:\\.|[^\"\\])*\"|[^,\s]+)\s*"
    r")(?:,\s*[A-Za-z][A-Za-z0-9_-]*\s*=\s*"
    r"(?:\"(?:\\.|[^\"\\])*\"|[^,\s]+)\s*)*)",
    re.IGNORECASE,
)
_NAMED_KV_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|secret[_-]?key|password|passwd|credential|private[_-]?key|"
    r"aws_secret_access_key|x-api-key|authorization)\b\s*[:=]\s*(['\"]?)([^\s,;\"']{1,})"
)
_EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b"
)
_PRIVATE_IPV4_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"10\.(?:\d{1,3}\.){2}\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3}"
    r"|192\.168\.(?:\d{1,3}\.)\d{1,3}"
    r"|169\.254\.(?:\d{1,3}\.)\d{1,3}"
    r")\b"
)
_PRIVATE_IPV6_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]{2,}\b|\bfe80:[0-9a-f:]{2,}\b",
    re.IGNORECASE,
)
# Opt-in locale-specific PII candidates. These patterns do not validate that a
# number is actually an Indonesian identity or phone number.
_INDONESIAN_PII_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?<!\d)\d{16}(?!\d)"),
    re.compile(r"(?<![A-Za-z0-9_])(?:\+62|62|0)[ .-]?8[1-9](?:[ .-]?\d){7,10}(?!\d)"),
)
# Authentication scheme words are not secrets; redacting them corrupts the
# header shape without protecting any credential.
_AUTH_SCHEMES: Final[frozenset[str]] = frozenset(
    {"bearer", "basic", "digest", "negotiate", "token"}
)

# Explicit formats are redacted even when their character entropy is low.
_SECRET_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        re.IGNORECASE | re.DOTALL,
    ),
    _BEARER_PATTERN,
    _AUTH_CREDENTIAL_PATTERN,
    _DIGEST_CREDENTIAL_PATTERN,
    re.compile(r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|rk_live_[A-Za-z0-9_-]{12,})\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b"),
    # JWTs are secret-bearing credentials regardless of their measured entropy.
    re.compile(r"\b[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\b"),
    # PII with a stable, bounded shape.
    _EMAIL_PATTERN,
    _PRIVATE_IPV4_PATTERN,
    _PRIVATE_IPV6_PATTERN,
    # Named key/value fields commonly found in configuration and HTTP headers.
    _NAMED_KV_PATTERN,
)

# Candidates for entropy inspection. Punctuation useful in opaque tokens is included.
_ENTROPY_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_./+=~-]{20,}")


class SessionVault:
    """Thread-safe in-memory placeholder vault with a fixed TTL.

    The vault does not persist data and its representation deliberately omits
    stored secrets. Entries expire after ``ttl_seconds`` since insertion.
    """

    __slots__ = ("_ttl", "_entries", "_reverse", "_next_id", "_lock")

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool):
            raise TypeError("ttl_seconds must be a positive number")
        if not math.isfinite(float(ttl_seconds)) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive number")
        self._ttl = float(ttl_seconds)
        self._entries: dict[str, tuple[str, float]] = {}
        self._reverse: dict[str, str] = {}
        self._next_id = 1
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        """Return a representation that never includes secret material."""
        return f"{type(self).__name__}(ttl_seconds={self._ttl:g})"

    def _purge_expired(self, now: float) -> None:
        expired = [
            placeholder for placeholder, (_, deadline) in self._entries.items() if deadline <= now
        ]
        for placeholder in expired:
            secret, _ = self._entries.pop(placeholder)
            # Remove only if the reverse entry still points to this placeholder.
            if self._reverse.get(secret) == placeholder:
                self._reverse.pop(secret, None)

    def store(self, secret: str, *, avoid: str = "") -> str:
        """Store a secret and return its opaque placeholder.

        ``avoid`` is the source text, used to ensure a generated placeholder
        cannot collide with literal text already present in that input.
        """
        if not isinstance(secret, str) or not isinstance(avoid, str):
            raise TypeError("secret and avoid must be strings")
        now = time.monotonic()
        with self._lock:
            self._purge_expired(now)
            existing = self._reverse.get(secret)
            if existing is not None and existing not in avoid:
                self._entries[existing] = (secret, now + self._ttl)
                return existing
            while True:
                placeholder = f"{_PLACEHOLDER_PREFIX}{self._next_id:03d}__"
                self._next_id += 1
                if placeholder not in self._entries and placeholder not in avoid:
                    break
            self._entries[placeholder] = (secret, now + self._ttl)
            self._reverse[secret] = placeholder
            return placeholder

    def resolve(self, placeholder: str) -> str | None:
        """Resolve a live placeholder, or return ``None`` if it is unknown/expired."""
        if not isinstance(placeholder, str):
            return None
        now = time.monotonic()
        with self._lock:
            self._purge_expired(now)
            entry = self._entries.get(placeholder)
            return entry[0] if entry is not None else None

    def clear(self) -> None:
        """Discard all vault contents from this process's in-memory mappings."""
        with self._lock:
            self._entries.clear()
            self._reverse.clear()

    def secret_values(self) -> tuple[str, ...]:
        """Return live secret values for request-scoped output comparison.

        Callers must never log, persist, or return this tuple. It exists so the
        egress path can detect encoded copies of secrets that were meant to be
        withheld from the provider.
        """
        now = time.monotonic()
        with self._lock:
            self._purge_expired(now)
            return tuple(secret for secret, _deadline in self._entries.values())


def _shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character for a string."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _collect_spans(text: str, *, include_indonesian_pii: bool = False) -> list[tuple[int, int]]:
    """Find sensitive spans using known token formats and entropy heuristics."""
    spans: list[tuple[int, int]] = []
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            # For bearer, auth-scheme, and named key/value expressions, redact
            # only the credential value, not the scheme/key words.
            if pattern in (
                _BEARER_PATTERN,
                _AUTH_CREDENTIAL_PATTERN,
                _DIGEST_CREDENTIAL_PATTERN,
            ):
                start, end = match.span(1)
            elif pattern is _NAMED_KV_PATTERN:
                start, end = match.span(2)
                if text[start:end].casefold() in _AUTH_SCHEMES:
                    # The named key/value form captured only the scheme word
                    # (e.g. "Authorization: Bearer"); the token itself is
                    # handled by the dedicated bearer pattern.
                    continue
            else:
                start, end = match.span(0)
            if start < end:
                spans.append((start, end))

    for match in _ENTROPY_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if (
            len(candidate) >= _ENTROPY_MIN_LENGTH
            and _shannon_entropy(candidate) > _ENTROPY_THRESHOLD
        ):
            spans.append(match.span())

    if include_indonesian_pii:
        for pattern in _INDONESIAN_PII_PATTERNS:
            spans.extend(match.span() for match in pattern.finditer(text))

    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = []
    start, end = spans[0]
    for next_start, next_end in spans[1:]:
        if next_start <= end:
            end = max(end, next_end)
        else:
            merged.append((start, end))
            start, end = next_start, next_end
    merged.append((start, end))
    return merged


def find_secret_spans(
    text: str, *, include_indonesian_pii: bool = False
) -> tuple[tuple[int, int], ...]:
    """Return sensitive character spans without exposing matched values.

    This is a read-only view over the same patterns used by :func:`redact_text`,
    intended for local Git-history scanning and audit metadata.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if type(include_indonesian_pii) is not bool:
        raise TypeError("include_indonesian_pii must be a boolean")
    return tuple(_collect_spans(text, include_indonesian_pii=include_indonesian_pii))


def redact_text(
    text: str,
    vault: SessionVault,
    *,
    include_indonesian_pii: bool = False,
) -> tuple[str, int]:
    """Replace detected secrets with vault placeholders.

    Returns the redacted text and the number of distinct secret spans replaced.
    No scanner dependency is required; redaction is performed locally. When
    ``include_indonesian_pii`` is enabled, 16-digit and Indonesian mobile
    number-shaped spans are also treated as candidates. This is not identity
    validation and may redact unrelated numeric values.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(vault, SessionVault):
        raise TypeError("vault must be a SessionVault")
    if type(include_indonesian_pii) is not bool:
        raise TypeError("include_indonesian_pii must be a boolean")
    spans = _collect_spans(text, include_indonesian_pii=include_indonesian_pii)
    if len(spans) > _MAX_REDACTION_SPANS:
        # Refuse oversized inputs rather than redacting only a prefix and
        # accidentally forwarding the remaining candidate secrets.
        raise ValueError("redaction span limit exceeded")
    if not spans:
        return text, 0

    pieces: list[str] = []
    cursor = 0
    for start, end in spans:
        pieces.append(text[cursor:start])
        pieces.append(vault.store(text[start:end], avoid=text))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces), len(spans)


def restore_text(text: str, vault: SessionVault) -> str:
    """Restore unexpired placeholders from ``vault``; leave unknown ones intact."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(vault, SessionVault):
        raise TypeError("vault must be a SessionVault")

    def replace(match: re.Match[str]) -> str:
        secret = vault.resolve(match.group(0))
        return match.group(0) if secret is None else secret

    return _PLACEHOLDER_RE.sub(replace, text)
