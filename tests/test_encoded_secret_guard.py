"""Regression tests for Module 17: encoded-secret smuggling detection."""

from __future__ import annotations

import base64

from frostgate.egress.encoded_secret_guard import find_encoded_secrets

_SECRET = "supersecretvalue123"


def test_base64_copy_is_detected() -> None:
    encoded = base64.b64encode(_SECRET.encode()).decode()
    rules = {item["rule"] for item in find_encoded_secrets(f"x {encoded} y", [_SECRET])}
    assert "encoded_secret_base64" in rules


def test_hex_copy_is_detected() -> None:
    encoded = _SECRET.encode().hex()
    rules = {item["rule"] for item in find_encoded_secrets(f"x {encoded} y", [_SECRET])}
    assert "encoded_secret_hex" in rules


def test_percent_copy_is_detected() -> None:
    encoded = "".join(f"%{byte:02x}" for byte in _SECRET.encode())
    rules = {item["rule"] for item in find_encoded_secrets(f"x {encoded} y", [_SECRET])}
    assert "encoded_secret_percent" in rules


def test_findings_never_include_secret_or_encoding() -> None:
    encoded = base64.b64encode(_SECRET.encode()).decode()
    findings = find_encoded_secrets(f"x {encoded} y", [_SECRET])
    serialized = repr(findings)
    assert _SECRET not in serialized
    assert encoded not in serialized


def test_unrelated_text_is_not_flagged() -> None:
    assert find_encoded_secrets("just ordinary output text", [_SECRET]) == []


def test_short_secrets_are_ignored() -> None:
    assert find_encoded_secrets("abc", ["abc"]) == []


def test_empty_secret_list_returns_no_findings() -> None:
    assert find_encoded_secrets("anything at all", []) == []


def test_one_base64_copy_yields_one_finding() -> None:
    # Regression: standard and URL-safe encodings coincide when the payload
    # contains neither "+" nor "/", and the decode scan can overlap the direct
    # comparison. The same span must be reported once, not three times.
    encoded = base64.b64encode(_SECRET.encode()).decode()
    findings = find_encoded_secrets(f"x {encoded} y", [_SECRET])
    assert len(findings) == 1
    assert findings[0]["rule"] == "encoded_secret_base64"


def test_two_distinct_base64_copies_yield_two_findings() -> None:
    encoded = base64.b64encode(_SECRET.encode()).decode()
    findings = find_encoded_secrets(f"{encoded} and {encoded}", [_SECRET])
    # The direct match only reports the first occurrence, but the decode scan
    # reports both; distinct spans are preserved.
    starts = {item["start"] for item in findings}
    assert len(starts) == 2
