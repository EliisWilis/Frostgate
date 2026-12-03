from __future__ import annotations

import pytest

from frostgate.synthetic_data import SyntheticDataError, generate_records

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "age": {"type": "integer", "minimum": 18, "maximum": 90},
        "score": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "plan": {"type": "string", "enum": ["basic", "standard", "premium"]},
        "enabled": {"type": "boolean"},
        "sample_id": {"type": "string", "minLength": 12, "maxLength": 24},
    },
    "required": ["age", "plan"],
}


def test_generate_records_from_explicit_schema_only() -> None:
    rows = generate_records(SCHEMA, count=8, seed=7)

    assert len(rows) == 8
    for row in rows:
        assert set(row) == set(SCHEMA["properties"])
        assert type(row["age"]) is int and 18 <= row["age"] <= 90
        assert type(row["score"]) is float and 0.0 <= row["score"] <= 1.0
        assert row["plan"] in {"basic", "standard", "premium"}
        assert type(row["enabled"]) is bool
        assert isinstance(row["sample_id"], str)
        assert 12 <= len(row["sample_id"]) <= 24
        assert row["sample_id"].startswith("synthetic_")


def test_seed_makes_generation_reproducible() -> None:
    assert generate_records(SCHEMA, count=20, seed=42) == generate_records(
        SCHEMA, count=20, seed=42
    )


def test_string_enum_and_exact_numeric_enum_types_are_supported() -> None:
    schema = {
        "type": "object",
        "properties": {
            "choice": {"type": "integer", "enum": [1, 2, 3]},
            "label": {"type": "string", "enum": ["synthetic-a", "synthetic-b"]},
            "flag": {"type": "boolean", "enum": [False]},
        },
    }
    rows = generate_records(schema, count=4, seed=5)

    assert all(row["choice"] in {1, 2, 3} and type(row["choice"]) is int for row in rows)
    assert all(row["label"] in {"synthetic-a", "synthetic-b"} for row in rows)
    assert all(row["flag"] is False for row in rows)


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "array", "items": {"type": "string"}},
        {"type": "object", "properties": {"age": {"type": "integer"}}},
        {
            "type": "object",
            "properties": {"name": {"type": "string", "pattern": ".*"}},
        },
        {
            "type": "object",
            "additionalProperties": True,
            "properties": {"enabled": {"type": "boolean"}},
        },
        {"type": "object", "properties": {"nested": {"type": "object"}}},
        {"type": "object", "properties": {}},
    ],
)
def test_rejects_unsupported_or_unbounded_schemas(schema: object) -> None:
    with pytest.raises(SyntheticDataError):
        generate_records(schema, count=1)


def test_rejects_invalid_enums_required_fields_and_bounds() -> None:
    with pytest.raises(SyntheticDataError, match="enum"):
        generate_records(
            {"type": "object", "properties": {"flag": {"type": "boolean", "enum": []}}}
        )
    with pytest.raises(SyntheticDataError, match="required"):
        generate_records(
            {
                "type": "object",
                "required": ["missing"],
                "properties": {"age": {"type": "integer", "minimum": 1, "maximum": 2}},
            }
        )
    with pytest.raises(SyntheticDataError, match="bounds"):
        generate_records(
            {
                "type": "object",
                "properties": {"age": {"type": "integer", "minimum": 9, "maximum": 2}},
            }
        )


@pytest.mark.parametrize("count", [0, -1, 1_001, True, 2.5])
def test_generation_count_is_bounded_and_strict(count: object) -> None:
    with pytest.raises(SyntheticDataError, match="count"):
        generate_records(SCHEMA, count=count)  # type: ignore[arg-type]


def test_seed_rejects_bool_and_out_of_range_values() -> None:
    for seed in (True, 2**63, -(2**63) - 1):
        with pytest.raises(SyntheticDataError, match="seed"):
            generate_records(SCHEMA, count=1, seed=seed)  # type: ignore[arg-type]
