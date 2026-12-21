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


def test_blockquote_python_fence_is_contracted() -> None:
    source = """Before
> ```python
> def total(items: list[int], tax: int = 21) -> int:
>     return sum(items) * tax
> ```
After
"""
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "sum(items) * tax" not in transformed
    assert "def total(items: list[int], tax: int=...) -> int:" in transformed
    assert transformed.startswith("Before\n> ```python\n")
    assert transformed.endswith("> ```\nAfter\n")


def test_list_python_fence_is_contracted() -> None:
    source = (
        "1. item\n\n"
        "    ```python\n"
        "    def total(items: list[int]) -> int:\n"
        "        return sum(items) * 42\n"
        "    ```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "sum(items) * 42" not in transformed
    assert "def total(items: list[int]) -> int:" in transformed
    assert "[frostgate:" not in transformed


def test_same_line_list_python_fence_is_contracted() -> None:
    source = (
        "- ```python\n  def total(items: list[int]) -> int:\n      return sum(items) * 42\n  ```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "sum(items) * 42" not in transformed
    assert "return" not in transformed
    assert transformed == ("- ```python\n  def total(items: list[int]) -> int:\n      ...\n  ```\n")


def test_same_line_ordered_list_and_quote_list_fences_are_contracted() -> None:
    source = (
        "1. ```python\n"
        "   def first(items: list[int]) -> int:\n"
        "       return sum(items) * 42\n"
        "   ```\n"
        "\n"
        "> - ```python\n"
        ">   def second(items: list[int]) -> int:\n"
        ">       return sum(items) * 43\n"
        ">   ```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 2
    assert "sum(items)" not in transformed
    assert "return" not in transformed
    assert transformed == (
        "1. ```python\n"
        "   def first(items: list[int]) -> int:\n"
        "       ...\n"
        "   ```\n"
        "\n"
        "> - ```python\n"
        ">   def second(items: list[int]) -> int:\n"
        ">       ...\n"
        ">   ```\n"
    )


def test_mixed_list_and_quote_container_fences_are_contracted() -> None:
    source = (
        "- > ```python SYNTHETIC_INFO\n"
        "  > def in_quote(items: list[int]) -> int:\n"
        "  >     return sum(items) * 44\n"
        "  > ```\n"
        "\n"
        "> - > ```python\n"
        ">   > def in_quote_list(items: list[int]) -> int:\n"
        ">   >     return sum(items) * 45\n"
        ">   > ```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 2
    assert "SYNTHETIC_INFO" not in transformed
    assert "sum(items)" not in transformed
    assert "return" not in transformed
    assert transformed == (
        "- > ```python\n"
        "  > def in_quote(items: list[int]) -> int:\n"
        "  >     ...\n"
        "  > ```\n"
        "\n"
        "> - > ```python\n"
        ">   > def in_quote_list(items: list[int]) -> int:\n"
        ">   >     ...\n"
        ">   > ```\n"
    )


def test_tab_indented_list_and_quote_fences_are_contracted() -> None:
    source = (
        "-\t```python\n"
        "\tdef total(items: list[int]) -> int:\n"
        "\t\treturn sum(items) * 42\n"
        "\t```\n"
        "\n"
        "1.\t```python\n"
        "\tdef other(items: list[int]) -> int:\n"
        "\t\treturn sum(items) * 43\n"
        "\t```\n"
        "\n"
        ">\t```python\n"
        ">\tdef quoted(items: list[int]) -> int:\n"
        ">\t\treturn sum(items) * 44\n"
        ">\t```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 3
    assert "sum(items)" not in transformed
    assert "return" not in transformed
    assert OMITTED_CODE_BLOCK not in transformed
    assert transformed == (
        "-   ```python\n"
        "    def total(items: list[int]) -> int:\n"
        "        ...\n"
        "    ```\n"
        "\n"
        "1.  ```python\n"
        "    def other(items: list[int]) -> int:\n"
        "        ...\n"
        "    ```\n"
        "\n"
        ">   ```python\n"
        ">   def quoted(items: list[int]) -> int:\n"
        ">       ...\n"
        ">   ```\n"
    )


@pytest.mark.parametrize(
    "source",
    [
        "-```python\n  def hidden():\n      return 'SYNTHETIC_SECRET'\n  ```\nAfter\n",
        "1.```python\n   def hidden():\n       return 'SYNTHETIC_SECRET'\n   ```\nAfter\n",
        "-     ```python\n  def hidden():\n      return 'SYNTHETIC_SECRET'\n  ```\nAfter\n",
        "1.     ```python\n   def hidden():\n       return 'SYNTHETIC_SECRET'\n   ```\nAfter\n",
        ">     ```python\n>     def hidden():\n>         return 'SYNTHETIC_SECRET'\n>     ```\nAfter\n",
        "> -```python\n>   def hidden():\n>       return 'SYNTHETIC_SECRET'\n>   ```\nAfter\n",
        "- >     ```python\n  >     def hidden():\n  >         return 'SYNTHETIC_SECRET'\n  >     ```\nAfter\n",
        "\t```python\n\tdef hidden():\n\t\treturn 'SYNTHETIC_SECRET'\n\t```\nAfter\n",
        "    ```python\n    def hidden():\n        return 'SYNTHETIC_SECRET'\n    ```\nAfter\n",
        ">\t\t```python\n>\t\tdef hidden():\n>\t\t\treturn 'SYNTHETIC_SECRET'\n>\t\t```\nAfter\n",
        "-~~~python\n  def hidden():\n      return 'SYNTHETIC_SECRET'\n  ~~~\nAfter\n",
    ],
    ids=[
        "bullet-no-space",
        "ordered-no-space",
        "bullet-five-spaces",
        "ordered-five-spaces",
        "quote-five-spaces",
        "quote-bullet-no-space",
        "bullet-quote-five-spaces",
        "tab-indented-top",
        "space-indented-top",
        "quote-double-tab",
        "bullet-no-space-tilde",
    ],
)
def test_fence_like_non_commonmark_variants_fail_closed(source: str) -> None:
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "SYNTHETIC_SECRET" not in transformed
    assert "def hidden" not in transformed
    assert "return" not in transformed
    assert transformed.count(OMITTED_CODE_BLOCK) == 1
    assert "After\n" in transformed


def test_unclosed_suspicious_fence_omits_rest() -> None:
    source = "-```python\n  def hidden():\n      return 'SYNTHETIC_SECRET'\nAfter\n"
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert transformed == f"- {OMITTED_CODE_BLOCK}\n"
    assert "SYNTHETIC_SECRET" not in transformed
    assert "After" not in transformed


def test_non_fence_indented_and_inline_markdown_passes_through() -> None:
    source = (
        "    SECRET = 'indented-code-not-fenced'\n"
        "- ```inline``` sample\n"
        "-     prose with indent but no fence\n"
    )
    assert contract_only_code_blocks(source, enabled=True) == (source, 0)


@pytest.mark.parametrize("trailing", ["\u00a0", "\u2003"])
def test_closing_fence_rejects_non_ascii_trailing_whitespace(trailing: str) -> None:
    source = (
        "```python\n"
        "def ok() -> int:\n"
        "    return 1\n"
        f"```{trailing}\n"
        "SECRET_AFTER = 'do-not-forward'\n"
        "```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "SECRET_AFTER" not in transformed
    assert "do-not-forward" not in transformed
    assert OMITTED_CODE_BLOCK in transformed


def test_closing_fence_allows_ascii_space_and_tab() -> None:
    source = "```python\ndef ok() -> int:\n    return 1\n``` \t\n"
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 1
    assert "def ok() -> int:" in transformed
    assert "return 1" not in transformed


def test_fence_info_string_is_removed() -> None:
    source = (
        "```python SECRET_INFO\n"
        "def ok() -> int:\n"
        "    return 1\n"
        "```\n"
        "```javascript SECRET_META\n"
        "const hidden = 'do-not-forward';\n"
        "```\n"
    )
    transformed, count = contract_only_code_blocks(source, enabled=True)

    assert count == 2
    assert "SECRET_INFO" not in transformed
    assert "SECRET_META" not in transformed
    assert "do-not-forward" not in transformed
    assert "def ok() -> int:" in transformed
    assert transformed.startswith("```python\n")
    assert OMITTED_CODE_BLOCK in transformed
