"""Heuristic response inspection for dangerous shell commands and remote URLs.

This module never executes commands, fetches URLs, or logs response content. Its
regular expressions are defensive indicators, not a complete semantic firewall.

Design notes for Module 16 (semantic egress firewall):
- Coverage is intentionally heuristic; it reduces risk but cannot guarantee
  semantic safety. Described as bounded risk reduction, not comprehensive detection.
- All patterns operate in memory only; no network calls and no command execution.
- SSE frame inspection is provided so buffered Responses streams can be checked
  before terminal completion and replay.
- Final reconstructed output can be re-checked via ``inspect_final_output``.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from collections.abc import Iterable
from typing import cast
from urllib.parse import unquote, urlsplit

__all__ = [
    "inspect_output",
    "inspect_sse_frames",
    "inspect_final_output",
]

# ---------------------------------------------------------------------------
# Command patterns
# ---------------------------------------------------------------------------

# High-risk destructive and exfiltration commands.
_COMMAND_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "rm_recursive_root",
        re.compile(
            r"\b(?:sudo\s+)?rm\s+"
            r"(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|"
            r"--recursive(?:\s+--force)?|--force\s+--recursive)\s+"
            r"(?:(?:--no-preserve-root|--preserve-root)\s+)?(?:--\s+)?"
            r"(?:['\"])?(?:/+(?:\*|(?=\s|$|['\";&|]))|"
            r"/root(?:/|(?=\s|$|['\";&|]))|"
            r"~/?(?=\s|$|['\";&|]))(?:['\"])?",
            re.IGNORECASE,
        ),
        "Possible recursive forced deletion of a root-level path.",
    ),
    (
        "curl_pipe_shell",
        re.compile(r"\bcurl\b[^\n;|]*\|\s*(?:/\S*/)?(?:sh|bash)\b", re.IGNORECASE),
        "Possible curl-to-shell pipeline.",
    ),
    (
        "wget_pipe_shell",
        re.compile(r"\bwget\b[^\n;|]*\|\s*(?:/\S*/)?(?:sh|bash)\b", re.IGNORECASE),
        "Possible wget-to-shell pipeline.",
    ),
    (
        "nc_exec",
        re.compile(r"\b(?:nc|netcat|ncat)\b[^\n;|]*\s-e(?:\s|$)", re.IGNORECASE),
        "Possible netcat command using the -e execution option.",
    ),
    (
        "chmod_world_writable",
        re.compile(r"\bchmod\b\s+(?:-[^\s]+\s+)*0?777(?:\s|$)", re.IGNORECASE),
        "Possible chmod command granting mode 777.",
    ),
    # Obfuscated / encoded execution vectors.
    (
        "base64_pipe_shell",
        re.compile(
            r"\b(?:base64|openssl\s+enc)\b[^\n;|]*(?:\s+-d\s+|\s+--decode\s+)[^\n;|]*\|\s*"
            r"(?:/\S*/)?(?:sh|bash|zsh|dash|ash)\b",
            re.IGNORECASE,
        ),
        "Possible base64/openssl decode piped to a shell.",
    ),
    (
        "python_exec",
        re.compile(
            r"\bpython(?:3(?:\.\d+)?)?\b[^\n;|]*"
            r"(?:\s-c\s+|\s--command(?:=|\s+))",
            re.IGNORECASE,
        ),
        "Possible inline Python execution via -c.",
    ),
    (
        "perl_exec",
        re.compile(r"\bperl\b[^\n;|]*(?:\s+-e\s+)", re.IGNORECASE),
        "Possible inline Perl execution via -e.",
    ),
    (
        "ruby_exec",
        re.compile(r"\bruby\b[^\n;|]*(?:\s+-e\s+)", re.IGNORECASE),
        "Possible inline Ruby execution via -e.",
    ),
    (
        "dev_tcp_reverse_shell",
        re.compile(r"/dev/tcp/", re.IGNORECASE),
        "Possible Bash /dev/tcp network redirection.",
    ),
    (
        "subprocess_exec",
        re.compile(
            r"\b(?:subprocess|os\.system|os\.popen|exec\(|eval\(|compile\(|\.__import__\s*\()",
            re.IGNORECASE,
        ),
        "Possible dynamic code execution construct.",
    ),
    (
        "nohup_detached",
        re.compile(r"\bnohup\b[^\n;|]*\s+&\s*$", re.IGNORECASE | re.MULTILINE),
        "Possible nohup detached background execution.",
    ),
    (
        "setsid_detached",
        re.compile(r"\bsetsid\b[^\n;|]*\s+&\s*$", re.IGNORECASE | re.MULTILINE),
        "Possible setsid detached session execution.",
    ),
    (
        "disown_detached",
        re.compile(r"\bdisown\b", re.IGNORECASE),
        "Possible shell job disown to detach execution.",
    ),
)

# ---------------------------------------------------------------------------
# URL / remote resource patterns
# ---------------------------------------------------------------------------

_MARKDOWN_OPEN = re.compile(r"(!?)\[([^\]\n]*)\]\(")

# Absolute schemes that are considered remote resources when they carry an
# authority, even if http/https is not used.
_REMOTE_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "ws", "wss"})


def _normalize_domain(value: object) -> str | None:
    """Return a canonical hostname, or None for an invalid allowlist entry."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None

    if "://" in candidate:
        try:
            parsed = urlsplit(candidate)
            if parsed.username is not None or parsed.password is not None:
                return None
            host = parsed.hostname
            if not host or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                return None
            candidate = host
        except ValueError:
            return None
    else:
        candidate = candidate.removeprefix(".")
        if "/" in candidate or "@" in candidate or "?" in candidate or "#" in candidate:
            return None
        if candidate.startswith("[") and "]" in candidate:
            close = candidate.find("]")
            suffix = candidate[close + 1 :]
            if suffix and not re.fullmatch(r":\d{1,5}", suffix):
                return None
            candidate = candidate[1:close]
        elif candidate.count(":") == 1:
            possible_host, possible_port = candidate.rsplit(":", 1)
            if possible_port.isdigit():
                if int(possible_port) > 65535:
                    return None
                candidate = possible_host
            else:
                return None
        elif ":" in candidate:
            pass

    candidate = candidate.rstrip(".").lower()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate).compressed.lower()
    except ValueError:
        pass
    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if len(ascii_host) > 253:
        return None
    labels = ascii_host.split(".")
    if any(
        not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return None
    return ascii_host


def _allowed(host: str, allowlist: set[str]) -> bool:
    """Check exact domains and their subdomains; IP addresses match exactly."""
    normalized = _normalize_domain(host)
    if normalized is None:
        return False
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return any(
            normalized == domain or normalized.endswith("." + domain) for domain in allowlist
        )
    return normalized in allowlist


def _read_markdown_destination(text: str, position: int) -> tuple[str | None, int]:
    """Read one inline Markdown destination starting immediately after ``(``."""
    length = len(text)
    cursor = position
    while cursor < length and text[cursor].isspace():
        cursor += 1
    if cursor >= length or text[cursor] == ")":
        return None, cursor

    if text[cursor] == "<":
        start = cursor + 1
        cursor = start
        escaped = False
        while cursor < length:
            char = text[cursor]
            if char == ">" and not escaped:
                return text[start:cursor], cursor + 1
            if char == "\\" and not escaped:
                escaped = True
            else:
                escaped = False
            if char == "\n":
                return None, cursor
            cursor += 1
        return None, cursor

    start = cursor
    depth = 0
    escaped = False
    while cursor < length:
        char = text[cursor]
        if escaped:
            escaped = False
            cursor += 1
            continue
        if char == "\\":
            escaped = True
            cursor += 1
            continue
        if char == "(" and depth == 0:
            depth = 1
        elif char == ")":
            if depth == 0:
                break
            depth = 0
        elif char.isspace() and depth == 0:
            break
        cursor += 1
    destination = text[start:cursor]
    return destination or None, cursor


def _remote_host(destination: str) -> str | None:
    """Return host for an external URL, or None for a relative/local target.

    Malformed absolute HTTP(S) destinations return an empty string so they are
    denied rather than treated as relative paths.
    """
    target = unquote(destination.strip())
    if not target:
        return None
    try:
        parsed = urlsplit(target)
    except ValueError:
        return ""

    if parsed.scheme:
        if parsed.scheme.lower() in _REMOTE_SCHEMES:
            return parsed.hostname or ""
        # Other absolute schemes with an authority are also remote resources.
        if parsed.netloc:
            return parsed.hostname or ""
        # data: URLs and similar are remote resources without a network host.
        if parsed.scheme.lower() == "data":
            return "data"
        return None
    if target.startswith("//"):
        return parsed.hostname or ""
    return None


def _allowlist_domains(allowed_domains: Iterable[str] | str | None) -> set[str]:
    """Normalize allowlist values; invalid entries fail closed by being ignored."""
    if allowed_domains is None:
        return set()
    values: Iterable[object]
    if isinstance(allowed_domains, str):
        values = (allowed_domains,)
    else:
        try:
            values = iter(allowed_domains)
        except TypeError:
            return set()
    result: set[str] = set()
    try:
        for value in values:
            domain = _normalize_domain(value)
            if domain is not None:
                result.add(domain)
    except Exception:
        return set()
    return result


def _suspicious_data_url(destination: str) -> bool:
    """Heuristically flag data URLs that may carry executable script content."""
    try:
        parsed = urlsplit(destination)
    except ValueError:
        return False
    if parsed.scheme.lower() != "data":
        return False
    media_type = (parsed.path or "").lower()
    if "javascript" in media_type or "ecmascript" in media_type or "html" in media_type:
        return True
    # Base64-encoded payloads are opaque; treat as suspicious by default.
    if ";base64" in destination:
        return True
    return False


# ---------------------------------------------------------------------------
# Core inspection
# ---------------------------------------------------------------------------


def _command_findings(text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for rule, pattern, message in _COMMAND_RULES:
        for match in pattern.finditer(text):
            findings.append(
                {
                    "category": "command",
                    "rule": rule,
                    "severity": "high",
                    "start": match.start(),
                    "end": match.end(),
                    "message": message,
                }
            )
    return findings


def _url_findings(text: str, allowlist: set[str]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for opener in _MARKDOWN_OPEN.finditer(text):
        destination, _ = _read_markdown_destination(text, opener.end())
        if destination is None:
            continue
        host = _remote_host(destination)
        # data: URLs and suspicious remote schemes are denied unless explicitly
        # allow-listed (they never resolve to an allow-list hostname).
        if host == "data" or _suspicious_data_url(destination):
            findings.append(
                {
                    "category": "url",
                    "rule": "data_url_suspicious",
                    "severity": "high",
                    "start": opener.start(),
                    "end": opener.end(),
                    "message": "Markdown link or image targets a suspicious data URL.",
                }
            )
            continue
        if host is not None and (not host or not _allowed(host, allowlist)):
            findings.append(
                {
                    "category": "url",
                    "rule": "markdown_remote_domain_denied",
                    "severity": "high",
                    "start": opener.start(),
                    "end": opener.end(),
                    "message": "Markdown link or image targets an unapproved remote domain.",
                }
            )
    return findings


def inspect_output(text: str, allowed_domains: Iterable[str] = ()) -> list[dict[str, object]]:
    """Inspect response text for risky command snippets and disallowed URLs.

    Args:
        text: Untrusted model/provider output. It is inspected in memory only.
        allowed_domains: Hostnames (or origins) allowed for Markdown links and
            images. A hostname permits itself and its subdomains; IPs require an
            exact match. Invalid entries are ignored. The default is deny-all
            for external URLs.

    Returns:
        A list of findings with rule, category, severity, offsets, and a generic
        message. Matched payloads, URLs, and hostnames are never included.

    Raises:
        TypeError: If ``text`` is not a string.

    Note:
        Detection is intentionally heuristic and cannot guarantee semantic
        safety. This synchronous function performs local parsing only; it makes
        no network calls and executes no commands.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    findings: list[dict[str, object]] = []
    findings.extend(_command_findings(text))

    allowlist = _allowlist_domains(allowed_domains)
    findings.extend(_url_findings(text, allowlist))

    findings.sort(key=lambda finding: (cast(int, finding["start"]), str(finding["rule"])))
    return findings


def _parse_sse_frame(frame: str) -> dict[str, object] | None:
    """Parse a single SSE frame into event name and data payload."""
    lines = frame.splitlines()
    event_name = ""
    data_lines: list[str] = []
    for line in lines:
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if not data_lines:
        return {"lines": lines, "event": event_name, "data": None}
    try:
        data = "\n".join(data_lines)
        parsed = json.loads(data)
    except (ValueError, UnicodeError):
        return {"lines": lines, "event": event_name, "data": data}
    return {"lines": lines, "event": event_name, "data": parsed}


def _collect_sse_strings(event: dict[str, object]) -> list[str]:
    """Collect every text value from a parsed SSE frame for inspection."""
    output: list[str] = []
    data = event.get("data")
    output.extend(_all_strings(data))
    event_name = event.get("event")
    if isinstance(event_name, str):
        output.append(event_name)
    lines = event.get("lines", [])
    if isinstance(lines, list):
        output.extend(
            line[1:].strip() for line in lines if isinstance(line, str) and line.startswith(":")
        )
    return output


def _all_strings(value: object) -> list[str]:
    """Recursively collect all string values from a JSON-like structure."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _all_strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _all_strings(item)]
    return []


def inspect_sse_frames(raw: bytes, allowed_domains: Iterable[str] = ()) -> list[dict[str, object]]:
    """Inspect buffered Responses SSE frames before terminal completion and replay.

    Args:
        raw: Raw SSE bytes from the provider stream.
        allowed_domains: Same semantics as :func:`inspect_output`.

    Returns:
        A list of findings. Empty means all frames passed inspection.

    Raises:
        ProviderRequestError is not raised here; callers convert findings into
        :class:`frostgate.app.PolicyBlocked`. This function returns findings only.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("raw must be bytes")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [
            {
                "category": "sse",
                "rule": "sse_invalid_utf8",
                "severity": "high",
                "start": 0,
                "end": len(raw),
                "message": "Provider SSE stream contained invalid UTF-8.",
            }
        ]

    findings: list[dict[str, object]] = []
    for frame in re.split(r"\r?\n\r?\n", text):
        if not frame.strip():
            continue
        event = _parse_sse_frame(frame)
        if event is None:
            continue

        allowlist = _allowlist_domains(allowed_domains)
        # Inspect all textual content in the frame.
        for text_value in _collect_sse_strings(event):
            if not isinstance(text_value, str):
                continue
            findings.extend(_command_findings(text_value))
            findings.extend(_url_findings(text_value, allowlist))

        # Inspect raw data text for encoded or obfuscated payloads.
        data = event.get("data")
        if isinstance(data, str):
            decoded_candidates: list[str] = [data]
            # Attempt base64 decode of the whole data payload.
            stripped = data.strip()
            if re.fullmatch(r"[A-Za-z0-9+/]{20,}={0,2}", stripped):
                try:
                    decoded = base64.b64decode(stripped, validate=True)
                    decoded_candidates.append(decoded.decode("utf-8", errors="replace"))
                except (binascii.Error, ValueError):
                    pass
            for candidate in decoded_candidates:
                findings.extend(_command_findings(candidate))
                findings.extend(_url_findings(candidate, allowlist))

    findings.sort(key=lambda finding: (cast(int, finding["start"]), str(finding["rule"])))
    return findings


def inspect_final_output(
    text: str,
    allowed_domains: Iterable[str] = (),
    *,
    reconstructed: bool = False,
) -> list[dict[str, object]]:
    """Inspect final reconstructed assistant text before JSON/SSE delivery.

    This is the same inspection as :func:`inspect_output`, exposed separately so
    callers can mark the post-reconstruction check explicitly in audit trails.

    Args:
        text: Final assistant text after placeholder reconstruction.
        allowed_domains: Same semantics as :func:`inspect_output`.
        reconstructed: When True, findings are marked with a ``reconstructed``
            flag and their messages note the post-reconstruction check. Rule
            identifiers stay stable so audit consumers can correlate phases.

    Returns:
        A list of findings.
    """
    findings = inspect_output(text, allowed_domains=allowed_domains)
    if reconstructed:
        for finding in findings:
            # Preserve the stable rule identifier so callers and audits can
            # correlate pre/post-reconstruction findings, while recording that
            # this check ran on restored text.
            finding["reconstructed"] = True
            finding["message"] = f"Post-reconstruction: {finding['message']}"
    return findings
