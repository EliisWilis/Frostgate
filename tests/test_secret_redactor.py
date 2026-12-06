"""Regression tests for Module 6: secret, PII, and entropy redaction."""

from __future__ import annotations

import time

from frostgate.ingress.secret_redactor import (
    SessionVault,
    find_secret_spans,
    redact_text,
    restore_text,
)


def test_email_is_redacted() -> None:
    vault = SessionVault()
    redacted, count = redact_text("contact alice@example.com", vault)
    assert count == 1
    assert "alice@example.com" not in redacted


def test_private_ipv4_is_redacted() -> None:
    vault = SessionVault()
    redacted, count = redact_text("host 192.168.1.10 is internal", vault)
    assert count == 1
    assert "192.168.1.10" not in redacted


def test_bearer_value_is_redacted_but_prefix_kept() -> None:
    vault = SessionVault()
    redacted, count = redact_text("Authorization: Bearer abcdefghijklmnop", vault)
    assert count == 1
    assert redacted.startswith("Authorization: Bearer ")
    assert "abcdefghijklmnop" not in redacted


def test_basic_auth_credential_is_redacted() -> None:
    vault = SessionVault()
    redacted, count = redact_text("Authorization: Basic dXNlcjpwYXNz", vault)
    assert count == 1
    assert "dXNlcjpwYXNz" not in redacted
    assert redacted.startswith("Authorization: Basic ")


def test_digest_auth_parameters_are_redacted() -> None:
    vault = SessionVault()
    header = 'Authorization: Digest username="u", response="deadbeef"'
    redacted, count = redact_text(header, vault)
    assert count == 1
    assert "deadbeef" not in redacted
    assert 'username="u"' not in redacted


def test_digest_redaction_preserves_prose_after_parameter_list() -> None:
    vault = SessionVault()
    header = (
        'Authorization: Digest username="u", response="deadbeef" '
        "request completed successfully"
    )
    redacted, count = redact_text(header, vault)
    assert count == 1
    assert "deadbeef" not in redacted
    assert 'username="u"' not in redacted
    assert redacted.endswith("request completed successfully")


def test_basic_word_in_prose_is_not_redacted() -> None:
    vault = SessionVault()
    redacted, count = redact_text("basic configuration is fine", vault)
    assert count == 0
    assert redacted == "basic configuration is fine"


def test_known_api_key_is_redacted() -> None:
    vault = SessionVault()
    redacted, count = redact_text("token sk-proj-ABCDEFGHIJKLMNOP1234", vault)
    assert count == 1
    assert "sk-proj-ABCDEFGHIJKLMNOP1234" not in redacted


def test_indonesian_number_candidates_are_opt_in_and_reversible() -> None:
    original = "NIK 3175082301940001, phone +62 812-3456-7890"
    default_redacted, default_count = redact_text(original, SessionVault())
    assert default_count == 0
    assert default_redacted == original

    vault = SessionVault()
    redacted, count = redact_text(original, vault, include_indonesian_pii=True)
    assert count == 2
    assert "3175082301940001" not in redacted
    assert "+62 812-3456-7890" not in redacted
    assert restore_text(redacted, vault) == original
    assert len(find_secret_spans(original, include_indonesian_pii=True)) == 2


def test_redact_then_restore_roundtrip() -> None:
    vault = SessionVault()
    original = "email bob@example.com and ip 10.0.0.5"
    redacted, count = redact_text(original, vault)
    assert count == 2
    restored = restore_text(redacted, vault)
    assert restored == original


def test_unknown_placeholder_is_left_intact() -> None:
    vault = SessionVault()
    assert restore_text("__FROSTGATE_SEC_999__", vault) == "__FROSTGATE_SEC_999__"


def test_vault_repr_does_not_leak_secret() -> None:
    vault = SessionVault()
    vault.store("top-secret-value")
    assert "top-secret-value" not in repr(vault)


def test_vault_secret_values_are_request_scoped() -> None:
    vault = SessionVault()
    vault.store("supersecretvalue123")
    assert vault.secret_values() == ("supersecretvalue123",)
    vault.clear()
    assert vault.secret_values() == ()


def test_vault_entries_expire() -> None:
    vault = SessionVault(ttl_seconds=0.01)
    placeholder = vault.store("expiring-secret")
    assert vault.resolve(placeholder) == "expiring-secret"
    time.sleep(0.02)
    assert vault.resolve(placeholder) is None


def test_find_secret_spans_reports_spans_only() -> None:
    spans = find_secret_spans("token = abcdefghijklmnopqrstuvwxyz123456")
    assert spans
    start, end = spans[0]
    assert 0 <= start < end


def test_no_false_positive_for_plain_text() -> None:
    vault = SessionVault()
    redacted, count = redact_text("just a normal sentence about design", vault)
    assert count == 0
    assert redacted == "just a normal sentence about design"
