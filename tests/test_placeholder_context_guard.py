import pytest

from frostgate.egress.placeholder_context_guard import find_unsafe_placeholder_contexts


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Token aman: __FROSTGATE_SEC_001__", []),
        ("https://example.test/__FROSTGATE_SEC_001__", ["placeholder_in_url"]),
        (
            "curl https://example.test/?token=__FROSTGATE_SEC_001__",
            [
                "placeholder_in_url",
                "placeholder_in_shell",
                "placeholder_in_query",
            ],
        ),
        ("export API_KEY=__FROSTGATE_SEC_001__", ["placeholder_in_export"]),
        ("Authorization: Bearer __FROSTGATE_SEC_001__", ["placeholder_in_header"]),
    ],
)
def test_unsafe_placeholder_contexts(text: str, expected: list[str]) -> None:
    assert find_unsafe_placeholder_contexts(text) == expected


def test_non_string_input_is_rejected() -> None:
    with pytest.raises(TypeError, match="text must be a string"):
        find_unsafe_placeholder_contexts(None)  # type: ignore[arg-type]
