"""Offline demo of Frostgate's local code-privacy building blocks.

Run after installing the project, for example with ``pip install -e .`` and
``python examples/privacy_pipeline_demo.py``. No provider, network, or external
scanner is contacted. AST renaming is opt-in and requires an optional Tree-sitter
parser/grammar; if unavailable or parsing fails, the source stays unchanged.

This example uses only a synthetic credential. It demonstrates mechanics, not a
complete privacy guarantee: regex/entropy scanning can miss secrets, and changing
identifiers can break reflection, public APIs, serialized names, or other code.
"""

from __future__ import annotations

from frostgate.egress.reconstructor import reconstruct
from frostgate.ingress.ast_anonymizer import anonymize_code_blocks
from frostgate.ingress.secret_redactor import SessionVault, redact_text, restore_text

_SYNTHETIC_MARKDOWN = """Here is a local-only example:

```python
def summarize_order(order_id):
    return load_order(order_id, access_token="sk-proj-DEMOFAKE0123456789AB")
```
"""

# Explicit allowlist: only these identifiers in supported fenced code are renamed.
# Do not include external API names, protocol fields, or names whose spelling is
# part of a public/serialized contract. These replacements are valid identifiers.
_IDENTIFIER_FORWARD = {
    "summarize_order": "_fg_func_001",
    "order_id": "_fg_local_001",
}
_IDENTIFIER_REVERSE = {
    replacement: original for original, replacement in _IDENTIFIER_FORWARD.items()
}


def main() -> None:
    """Run the redaction/masking/restoration round trip entirely in this process."""
    vault = SessionVault(ttl_seconds=120)
    try:
        redacted, secret_count = redact_text(_SYNTHETIC_MARKDOWN, vault)
        sanitized, renamed_count = anonymize_code_blocks(
            redacted,
            mapping=_IDENTIFIER_FORWARD,
            enabled=True,
        )

        # In production, the provider response would be passed here instead.
        restored_identifiers, restore_counts = reconstruct(
            sanitized,
            identifier_map=_IDENTIFIER_REVERSE,
        )
        restored = restore_text(restored_identifiers, vault)

        print("=== Locally sanitized preview (not a safety guarantee) ===")
        print(sanitized)
        print(f"Secret spans tokenized locally: {secret_count}")
        print(f"AST identifier occurrences renamed: {renamed_count}")
        if renamed_count == 0:
            print(
                "AST renaming did not run (optional parser/grammar may be absent, "
                "or the block was unsupported/invalid); source was kept unchanged."
            )

        print("=== Restored locally from this request's in-memory mappings ===")
        print(restored)
        print(f"Identifier occurrences restored: {restore_counts['identifiers_restored']}")
    finally:
        # Drops this demo's references; Python does not guarantee secure memory erasure.
        vault.clear()


if __name__ == "__main__":
    main()
