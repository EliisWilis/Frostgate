"""Regression tests for opt-in contract-only fenced code reduction."""

from __future__ import annotations

import pytest

from frostgate.ingress.code_contract import (
    NO_PUBLIC_CONTRACT,
    OMITTED_CODE_BLOCK,
    contract_only_code_blocks,
)


def test_disabled_returns_input_unchanged() -> None:
    text = "```python\nsecret = 'do-not-forward'\n```\n"
    assert contract_only_code_blocks(text, enabled=False) == (text, 0)


def test_python_function_and_class_bodies_are_removed() -> None:
    source = """Before
```python
import internal.billing

API_TOKEN = "synthetic-secret-value"
\"\"\"Module docstring that should not leave.\"\"\"

@some_decorator
def calculate_price(items: list[int], coupon: str = "SAVE50", *, debug: bool = False) -> int:
    \"\"\"Private pricing rule.\"\"\"
    total = sum(items) * 42
    return total


class PriceCalculator:
    \"\"\"Private class details.\"\"\"
    rate: int = 7
    label = "private-label"

    def __init__(self, base: int = 42) -> None:
        self.base = base

    def _internal(self, x: int) -> int:
        return x * 2

    def quote(self, amount: int) -> str:
        return f"secret-{amount}"
```
After
"""
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert transformed.startswith("Before\n")
    assert transformed.endswith("After\n")
    for leaked in (
        "synthetic-secret-value",
        "Module docstring",
        "some_decorator",
        "SAVE50",
        "Private pricing rule",
        "sum(items)",
        "42",
        "private-label",
        "self.base",
        "x * 2",
        "secret-",
        "internal.billing",
        "classmethod",
    ):
        assert leaked not in transformed
    assert (
        "def calculate_price(items: list[int], coupon: str=..., *, debug: bool=...) -> int:"
        in transformed
    )
    assert "class PriceCalculator:" in transformed
    assert "rate: int" in transformed
    assert "def __init__(self, base: int=...) -> None:" in transformed
    assert "def quote(self, amount: int) -> str:" in transformed
    assert "_internal" not in transformed


def test_non_python_and_unlabelled_fences_are_omitted() -> None:
    source = """```javascript
const secret = "do-not-forward";
```
```text
plain fenced secret
```
"""
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 2
    assert "do-not-forward" not in transformed
    assert "plain fenced secret" not in transformed
    assert transformed.count(OMITTED_CODE_BLOCK) == 2
    assert transformed.count("```") == 4


def test_malformed_or_oversized_python_is_omitted(monkeypatch: pytest.MonkeyPatch) -> None:
    malformed = "```python\ndef broken(:\n    secret = 1\n```\n"
    transformed, count = contract_only_code_blocks(malformed, enabled=True)
    assert count == 1
    assert "secret = 1" not in transformed
    assert OMITTED_CODE_BLOCK in transformed

    monkeypatch.setattr("frostgate.ingress.code_contract._MAX_BLOCK_BYTES", 8)
    oversized = "```python\ndef f():\n    return 'long secret'\n```\n"
    transformed, count = contract_only_code_blocks(oversized, enabled=True)
    assert count == 1
    assert "long secret" not in transformed
    assert OMITTED_CODE_BLOCK in transformed


def test_python_without_public_declarations_gets_no_contract() -> None:
    source = "```python\nSECRET = 'do-not-forward'\n```\n"
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "do-not-forward" not in transformed
    assert NO_PUBLIC_CONTRACT in transformed


def test_empty_and_unterminated_fences_fail_closed() -> None:
    empty = "```js\n```\n```python\n```\n"
    transformed, count = contract_only_code_blocks(empty, enabled=True)
    assert count == 2
    assert transformed.count(OMITTED_CODE_BLOCK) == 1
    assert transformed.count(NO_PUBLIC_CONTRACT) == 1

    unterminated = "Before\n```python"
    transformed, count = contract_only_code_blocks(unterminated, enabled=True)
    assert count == 1
    assert transformed == f"Before\n```python\n{OMITTED_CODE_BLOCK}\n"


def test_unterminated_fence_fails_closed() -> None:
    source = "Before\n```python\nSECRET = 'do-not-forward'\n"
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "do-not-forward" not in transformed
    assert transformed.startswith("Before\n```python\n")
    assert OMITTED_CODE_BLOCK in transformed


def test_surrogate_python_source_is_omitted() -> None:
    source = "```python\nSECRET = '\ud800'\n```\n"
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "SECRET" not in transformed
    assert OMITTED_CODE_BLOCK in transformed


def test_prose_and_inline_code_are_not_rewritten() -> None:
    source = "Use `secret_function()` in prose with x = 1.\n"
    assert contract_only_code_blocks(source, enabled=True) == (source, 0)
