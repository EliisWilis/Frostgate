from __future__ import annotations

from copy import deepcopy

import pytest

from frostgate.k_anonymity import KAnonymityError, anonymize_records

ROWS = [
    {"person_id": "synthetic-001", "age": 21, "district": "North", "segment": "alpha"},
    {"person_id": "synthetic-002", "age": 22, "district": "North", "segment": "beta"},
    {"person_id": "synthetic-003", "age": 23, "district": "North", "segment": "alpha"},
    {"person_id": "synthetic-004", "age": 41, "district": "South", "segment": "beta"},
    {"person_id": "synthetic-005", "age": 42, "district": "South", "segment": "alpha"},
    {"person_id": "synthetic-006", "age": 61, "district": "East", "segment": "beta"},
]

POLICY = {
    "k": 3,
    "direct_identifiers": ["person_id"],
    "output_fields": ["age", "district", "segment"],
    "quasi_identifiers": {
        "age": [{"type": "integer_bucket", "width": 10}],
        "district": [
            {
                "type": "category_map",
                "values": {"North": "Metro", "South": "Metro", "East": "Metro"},
            }
        ],
    },
}


def test_release_generalizes_qi_drops_direct_ids_and_suppresses_small_classes() -> None:
    original = deepcopy(ROWS)
    result = anonymize_records(ROWS, POLICY)

    assert result.input_count == 6
    assert result.released_count == 3
    assert result.suppressed_count == 3
    assert result.k == 3
    assert result.generalization_levels == {"age": 1, "district": 1}
    assert ROWS == original
    assert all("person_id" not in row for row in result.records)
    assert all(set(row) == {"age", "district", "segment"} for row in result.records)
    assert all(row["age"] == "[20,29]" for row in result.records)
    assert all(row["district"] == "Metro" for row in result.records)

    final_groups: dict[tuple[object, object], int] = {}
    for row in result.records:
        key = (row["age"], row["district"])
        final_groups[key] = final_groups.get(key, 0) + 1
    assert final_groups and all(size >= result.k for size in final_groups.values())


def test_wildcard_generalization_can_merge_remaining_classes() -> None:
    rows = [
        {"person_id": "s1", "age": 20, "region": "N"},
        {"person_id": "s2", "age": 40, "region": "S"},
    ]
    policy = {
        "k": 2,
        "direct_identifiers": ["person_id"],
        "output_fields": ["age", "region"],
        "quasi_identifiers": {
            "age": [
                {"type": "integer_bucket", "width": 10},
                {"type": "wildcard"},
            ],
            "region": [{"type": "wildcard"}],
        },
    }

    result = anonymize_records(rows, policy)

    assert result.released_count == 2
    assert result.suppressed_count == 0
    assert [row["age"] for row in result.records] == ["*", "*"]
    assert [row["region"] for row in result.records] == ["*", "*"]
    assert result.generalization_levels == {"age": 2, "region": 1}


def test_k_greater_than_input_suppresses_every_row() -> None:
    policy = {**POLICY, "k": 7}

    result = anonymize_records(ROWS, policy)

    assert result.input_count == 6
    assert result.released_count == 0
    assert result.suppressed_count == 6


@pytest.mark.parametrize(
    ("records", "policy"),
    [
        ([], POLICY),
        ([{"person_id": "x", "age": 20, "district": "N", "segment": ["nested"]}], POLICY),
        (
            [{"person_id": "x", "age": 20, "district": "N", "segment": "x", "extra": "hidden"}],
            POLICY,
        ),
        (
            [{"person_id": "x", "age": 20, "district": "N"}],
            POLICY,
        ),
    ],
)
def test_rejects_empty_nested_or_unclassified_input(records: object, policy: object) -> None:
    with pytest.raises(KAnonymityError):
        anonymize_records(records, policy)


@pytest.mark.parametrize("invalid_number", [float("nan"), float("inf"), float("-inf")])
def test_rejects_non_finite_numbers(invalid_number: float) -> None:
    rows = [{**ROWS[0], "segment": invalid_number}]

    with pytest.raises(KAnonymityError, match="non-finite"):
        anonymize_records(rows, POLICY)


def test_rejects_bool_k_and_direct_identifier_in_output_allowlist() -> None:
    with pytest.raises(KAnonymityError, match="k must"):
        anonymize_records(ROWS, {**POLICY, "k": True})
    with pytest.raises(KAnonymityError, match="direct identifiers"):
        anonymize_records(ROWS, {**POLICY, "output_fields": ["person_id", "age", "district"]})


def test_rejects_quasi_identifier_not_in_output_fields() -> None:
    policy = {**POLICY, "output_fields": ["district", "segment"]}

    with pytest.raises(KAnonymityError, match="quasi-identifier"):
        anonymize_records(ROWS, policy)


def test_category_mapping_must_cover_observed_values_before_any_release() -> None:
    rows = [
        {"person_id": "x1", "district": "North"},
        {"person_id": "x2", "district": "Unknown"},
    ]
    policy = {
        "k": 3,
        "direct_identifiers": ["person_id"],
        "output_fields": ["district"],
        "quasi_identifiers": {"district": [{"type": "category_map", "values": {"North": "Metro"}}]},
    }

    with pytest.raises(KAnonymityError, match="does not cover"):
        anonymize_records(rows, policy)


def test_integer_bucket_uses_floor_for_negative_values() -> None:
    rows = [
        {"person_id": "n1", "age": -2},
        {"person_id": "n2", "age": -1},
    ]
    policy = {
        "k": 2,
        "direct_identifiers": ["person_id"],
        "output_fields": ["age"],
        "quasi_identifiers": {"age": [{"type": "integer_bucket", "width": 10}]},
    }

    result = anonymize_records(rows, policy)

    assert [row["age"] for row in result.records] == ["[-10,-1]", "[-10,-1]"]


def test_string_prefix_generalization_is_deterministic() -> None:
    rows = [
        {"person_id": "x1", "postal": "AB123"},
        {"person_id": "x2", "postal": "AB999"},
    ]
    policy = {
        "k": 2,
        "direct_identifiers": ["person_id"],
        "output_fields": ["postal"],
        "quasi_identifiers": {"postal": [{"type": "string_prefix", "length": 2}]},
    }

    result = anonymize_records(rows, policy)

    assert [row["postal"] for row in result.records] == ["AB*", "AB*"]


def test_string_prefix_masks_values_shorter_than_requested_prefix() -> None:
    rows = [
        {"person_id": "x1", "postal": "A"},
        {"person_id": "x2", "postal": "B"},
    ]
    policy = {
        "k": 2,
        "direct_identifiers": ["person_id"],
        "output_fields": ["postal"],
        "quasi_identifiers": {"postal": [{"type": "string_prefix", "length": 2}]},
    }

    result = anonymize_records(rows, policy)

    assert [row["postal"] for row in result.records] == ["*", "*"]


def test_rejects_malformed_and_unsupported_policy() -> None:
    with pytest.raises(KAnonymityError, match="unsupported type"):
        anonymize_records(
            ROWS,
            {
                **POLICY,
                "quasi_identifiers": {"age": [{"type": "unknown"}]},
            },
        )
    with pytest.raises(KAnonymityError, match="width or origin"):
        anonymize_records(
            ROWS,
            {
                **POLICY,
                "quasi_identifiers": {"age": [{"type": "integer_bucket", "width": True}]},
            },
        )
    with pytest.raises(KAnonymityError, match="exactly match"):
        anonymize_records(
            ROWS,
            {
                **POLICY,
                "output_fields": ["age", "district", "segment", "undeclared"],
            },
        )


LDIVERSITY_POLICY = {
    "k": 2,
    "direct_identifiers": ["record_id"],
    "output_fields": ["age", "condition"],
    "quasi_identifiers": {"age": [{"type": "integer_bucket", "width": 10}]},
    "l_diversity": {"l": 2, "sensitive_fields": ["condition"]},
}


def test_distinct_l_diversity_suppresses_homogeneous_qi_classes() -> None:
    rows = [
        {"record_id": "a", "age": 21, "condition": "alpha"},
        {"record_id": "b", "age": 22, "condition": "alpha"},
        {"record_id": "c", "age": 41, "condition": "beta"},
        {"record_id": "d", "age": 42, "condition": "gamma"},
    ]

    result = anonymize_records(rows, LDIVERSITY_POLICY)

    assert result.k == 2
    assert result.l_diversity == 2
    assert result.released_count == 2
    assert result.suppressed_count == 2
    assert {row["condition"] for row in result.records} == {"beta", "gamma"}
    assert all(row["age"] == "[40,49]" for row in result.records)


def test_l_diversity_generalizes_qis_until_classes_have_distinct_values() -> None:
    rows = [
        {"record_id": "a", "age": 20, "condition": "alpha"},
        {"record_id": "b", "age": 20, "condition": "alpha"},
        {"record_id": "c", "age": 40, "condition": "beta"},
        {"record_id": "d", "age": 40, "condition": "gamma"},
    ]
    policy = {
        **LDIVERSITY_POLICY,
        "quasi_identifiers": {
            "age": [
                {"type": "integer_bucket", "width": 10},
                {"type": "wildcard"},
            ]
        },
    }

    result = anonymize_records(rows, policy)

    assert result.released_count == 4
    assert result.suppressed_count == 0
    assert all(row["age"] == "*" for row in result.records)
    assert result.generalization_levels == {"age": 2}


def test_l_diversity_compares_scalar_types_without_python_bool_int_collision() -> None:
    rows = [
        {"record_id": "a", "age": 20, "condition": True},
        {"record_id": "b", "age": 20, "condition": 1},
    ]
    policy = {
        **LDIVERSITY_POLICY,
        "output_fields": ["age", "condition"],
        "quasi_identifiers": {"age": [{"type": "wildcard"}]},
    }

    result = anonymize_records(rows, policy)

    assert result.released_count == 2
    assert [row["condition"] for row in result.records] == [True, 1]
    assert result.generalization_levels == {"age": 0}


def test_l_diversity_rejects_invalid_threshold_and_field_classification() -> None:
    with pytest.raises(KAnonymityError, match="l must"):
        anonymize_records(
            ROWS, {**POLICY, "l_diversity": {"l": True, "sensitive_fields": ["segment"]}}
        )
    with pytest.raises(KAnonymityError, match="must not also be quasi-identifiers"):
        anonymize_records(
            ROWS,
            {**POLICY, "l_diversity": {"l": 2, "sensitive_fields": ["age"]}},
        )
    with pytest.raises(KAnonymityError, match="included in output_fields"):
        anonymize_records(
            ROWS,
            {
                **POLICY,
                "output_fields": ["age", "district"],
                "l_diversity": {"l": 2, "sensitive_fields": ["segment"]},
            },
        )
