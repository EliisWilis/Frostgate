"""Local, dependency-free prompt and output scanning (replaces LLM Guard).

Frostgate's own scanner. It runs entirely in this process with no
third-party package and never contacts a service. Detection is bounded and
heuristic; it is not a semantic jailbreak classifier.

Policy:
- Ingress: strip invisible Unicode control characters and chat-template
  tokens (reusing the injection guard), and fail closed when the text still
  contains a risky execution/command pattern (e.g. ``curl | bash``,
  ``base64 -d | sh``, ``python -c``, ``rm -rf /``).
- Egress: fail closed when the output contains a recognized secret pattern,
  a risky command pattern, or a Markdown link to a remote domain that is not
  explicitly allowed.

Any unexpected internal failure raises :class:`ScannerUnavailable` so callers
fail closed instead of bypassing the configured scan.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from frostgate.egress.egress_firewall import inspect_output
from frostgate.ingress.injection_guard import sanitize_injection
from frostgate.ingress.secret_redactor import find_secret_spans


class ScannerUnavailable(RuntimeError):
    """The local scanner could not run; callers must fail closed."""


class ScanRejected(RuntimeError):
    """The local scanner marked content invalid; callers must block."""


def build_default_scanners() -> tuple[list[Any], list[Any]]:
    """Return inert scanner handles for API compatibility.

    The local scanner needs no runtime state; these handles exist so callers
    that previously constructed LLM Guard scanners keep working unchanged.
    """
    return [_PromptScanner()], [_OutputScanner()]


class _PromptScanner:
    """Marker class representing the local ingress scanner."""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return "LocalPromptScanner()"


class _OutputScanner:
    """Marker class representing the local egress scanner."""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return "LocalOutputScanner()"


def _risky_command_findings(text: str) -> bool:
    """Return whether the text carries a risky execution pattern."""
    return bool(inspect_output(text, allowed_domains=()))


def scan_input(text: str, scanners: Iterable[Any] | None = None) -> tuple[str, int]:
    """Scan untrusted ingress text; return ``(sanitized_text, changed_count)``.

    Raises:
        TypeError: If ``text`` is not a string.
        ScanRejected: If a risky execution pattern remains after sanitization.
        ScannerUnavailable: If the scan itself cannot complete safely.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    try:
        cleaned, counts = sanitize_injection(text)
        changed = sum(counts.values())
        # Execution/command patterns are rejected even after normalization.
        if _risky_command_findings(cleaned):
            raise ScanRejected("Input contains a risky command or execution pattern")
        return cleaned, int(changed > 0)
    except ScanRejected:
        raise
    except Exception as exc:
        raise ScannerUnavailable("Local input scan failed") from exc


def scan_output(
    text: str,
    prompt: str | None = None,
    scanners: Iterable[Any] | None = None,
    *,
    allowed_domains: Iterable[str] = (),
) -> tuple[str, int]:
    """Scan model output; return ``(text, changed_count)`` (never modified).

    The output text is never rewritten; the scan only fails closed. A matched
    secret pattern, risky command pattern, or disallowed remote Markdown link
    raises :class:`ScanRejected`. ``prompt`` is accepted for API compatibility
    and is not used by the local scanner.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    try:
        if find_secret_spans(text):
            raise ScanRejected("Output contains a recognized secret pattern")
        if inspect_output(text, allowed_domains=allowed_domains):
            raise ScanRejected("Output contains a risky command or unapproved remote link")
        return text, 0
    except ScanRejected:
        raise
    except Exception as exc:
        raise ScannerUnavailable("Local output scan failed") from exc
