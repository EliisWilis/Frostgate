"""Bounded k-anonymity transformations for explicitly scoped scalar tables.

The guarantee, when the caller has correctly identified quasi-identifiers and
fields to release, applies only to equivalence classes in this transformed
release. This module does not provide differential privacy or universal
anonymity.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any, TypeAlias

JSONScalar: TypeAlias = str | int | float | bool | None
MAX_RECORDS = 20_000
MAX_FIELDS = 64
MAX_QUASI_IDENTIFIERS = 16
MAX_SENSITIVE_ATTRIBUTES = 16
MAX_GENERALIZATION_LEVELS = 8
MAX_FIELD_NAME_LENGTH = 128
MAX_STRING_VALUE_LENGTH = 4_096
MAX_INTEGER_ABS = 2**63 - 1
MAX_BUCKET_WIDTH = 1_000_000_000
MAX_DATE_BUCKET_WIDTH_YEARS = 1_000
MAX_CATEGORY_MAP_ENTRIES = 4_096
MAX_POLICY_BYTES = 64 * 1024
MAX_JSONL_BYTES = 16 * 1024 * 1024
MAX_JSONL_LINE_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024


class KAnonymityError(ValueError):
    """Raised when a table or policy is invalid or exceeds local bounds."""


@dataclass(frozen=True)
class _Generalization:
    kind: str
    width: int = 0
    origin: int = 0
    prefix_length: int = 0
    category_map: Mapping[str, str] | None = None


@dataclass(frozen=True)
class _Policy:
    k: int
    quasi_identifiers: tuple[str, ...]
    generalizations: Mapping[str, tuple[_Generalization, ...]]
    direct_identifiers: tuple[str, ...]
    output_fields: tuple[str, ...]
    l_diversity: _LDiversity | None


@dataclass(frozen=True)
class _LDiversity:
    threshold: int
    sensitive_fields: tuple[str, ...]


@dataclass(frozen=True)
class KAnonymityResult:
    """Sanitized rows and content-free summary counts for one release."""

    records: tuple[dict[str, JSONScalar], ...]
    input_count: int
    suppressed_count: int
    k: int
    generalization_levels: Mapping[str, int]
    l_diversity: int | None

    @property
    def released_count(self) -> int:
        return len(self.records)


def _object(value: object, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise KAnonymityError(f"{location} must be an object with string keys")
    return value


def _check_keys(value: Mapping[str, Any], allowed: frozenset[str], location: str) -> None:
    if any(key not in allowed for key in value):
        raise KAnonymityError(f"{location} contains an unsupported field")


def _valid_name(value: object) -> bool:
    return (
        type(value) is str
        and 0 < len(value) <= MAX_FIELD_NAME_LENGTH
        and all(character.isprintable() for character in value)
    )


def _name_list(value: object, location: str, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not _valid_name(name) for name in value):
        raise KAnonymityError(f"{location} must be a list of bounded field names")
    names = tuple(value)
    if (not allow_empty and not names) or len(names) != len(set(names)):
        raise KAnonymityError(f"{location} must contain unique field names")
    return names


def _parse_generalization(raw: object, field: str) -> _Generalization:
    rule = _object(raw, f"generalization for {field}")
    kind = rule.get("type")
    if not isinstance(kind, str):
        raise KAnonymityError(f"generalization for {field} has no supported type")

    if kind == "integer_bucket":
        _check_keys(rule, frozenset({"type", "width", "origin"}), f"generalization for {field}")
        width = rule.get("width")
        origin = rule.get("origin", 0)
        if (
            type(width) is not int
            or not 1 <= width <= MAX_BUCKET_WIDTH
            or type(origin) is not int
            or abs(origin) > MAX_INTEGER_ABS
        ):
            raise KAnonymityError(f"integer bucket for {field} has invalid width or origin")
        return _Generalization(kind=kind, width=width, origin=origin)

    if kind == "string_prefix":
        _check_keys(rule, frozenset({"type", "length"}), f"generalization for {field}")
        length = rule.get("length")
        if type(length) is not int or not 1 <= length <= MAX_FIELD_NAME_LENGTH:
            raise KAnonymityError(f"string prefix for {field} has an invalid length")
        return _Generalization(kind=kind, prefix_length=length)

    if kind == "date_bucket":
        _check_keys(rule, frozenset({"type", "width_years"}), f"generalization for {field}")
        width_years = rule.get("width_years")
        if type(width_years) is not int or not 1 <= width_years <= MAX_DATE_BUCKET_WIDTH_YEARS:
            raise KAnonymityError(f"date bucket for {field} has an invalid width_years")
        return _Generalization(kind=kind, width=width_years)

    if kind == "category_map":
        _check_keys(rule, frozenset({"type", "values"}), f"generalization for {field}")
        values = _object(rule.get("values"), f"category map for {field}")
        if not 1 <= len(values) <= MAX_CATEGORY_MAP_ENTRIES:
            raise KAnonymityError(f"category map for {field} has an invalid size")
        mapping: dict[str, str] = {}
        for source, target in values.items():
            if (
                len(source) > MAX_STRING_VALUE_LENGTH
                or type(target) is not str
                or len(target) > MAX_STRING_VALUE_LENGTH
                or not all(character.isprintable() for character in source + target)
            ):
                raise KAnonymityError(f"category map for {field} contains invalid values")
            mapping[source] = target
        return _Generalization(kind=kind, category_map=mapping)

    if kind == "wildcard":
        _check_keys(rule, frozenset({"type"}), f"generalization for {field}")
        return _Generalization(kind=kind)

    raise KAnonymityError(f"generalization for {field} uses an unsupported type")


def _parse_policy(raw: object) -> _Policy:
    policy = _object(raw, "policy")
    required_keys = frozenset({"k", "quasi_identifiers", "direct_identifiers", "output_fields"})
    _check_keys(policy, required_keys | {"l_diversity"}, "policy")
    if any(key not in policy for key in required_keys):
        raise KAnonymityError(
            "policy must define k, quasi_identifiers, direct_identifiers, and output_fields"
        )

    k = policy["k"]
    if type(k) is not int or not 2 <= k <= MAX_RECORDS:
        raise KAnonymityError(f"k must be an integer between 2 and {MAX_RECORDS}")

    raw_qis = _object(policy["quasi_identifiers"], "quasi_identifiers")
    if not 1 <= len(raw_qis) <= MAX_QUASI_IDENTIFIERS or any(
        not _valid_name(name) for name in raw_qis
    ):
        raise KAnonymityError(f"quasi_identifiers must name 1 to {MAX_QUASI_IDENTIFIERS} fields")
    generalizations: dict[str, tuple[_Generalization, ...]] = {}
    for name, raw_levels in raw_qis.items():
        if (
            not isinstance(raw_levels, list)
            or not 1 <= len(raw_levels) <= MAX_GENERALIZATION_LEVELS
        ):
            raise KAnonymityError(
                f"quasi-identifier {name} needs 1 to {MAX_GENERALIZATION_LEVELS} levels"
            )
        generalizations[name] = tuple(_parse_generalization(level, name) for level in raw_levels)

    direct_identifiers = _name_list(
        policy["direct_identifiers"], "direct_identifiers", allow_empty=True
    )
    output_fields = _name_list(policy["output_fields"], "output_fields", allow_empty=False)
    qis = tuple(raw_qis)

    l_diversity: _LDiversity | None = None
    if "l_diversity" in policy:
        diversity_policy = _object(policy["l_diversity"], "l_diversity")
        diversity_keys = frozenset({"l", "sensitive_fields"})
        _check_keys(diversity_policy, diversity_keys, "l_diversity")
        if any(key not in diversity_policy for key in diversity_keys):
            raise KAnonymityError("l_diversity must define l and sensitive_fields")
        threshold = diversity_policy["l"]
        if type(threshold) is not int or not 2 <= threshold <= MAX_RECORDS:
            raise KAnonymityError(f"l must be an integer between 2 and {MAX_RECORDS}")
        sensitive_fields = _name_list(
            diversity_policy["sensitive_fields"], "sensitive_fields", allow_empty=False
        )
        if len(sensitive_fields) > MAX_SENSITIVE_ATTRIBUTES:
            raise KAnonymityError(
                f"l_diversity may name no more than {MAX_SENSITIVE_ATTRIBUTES} fields"
            )
        if not set(sensitive_fields).issubset(output_fields):
            raise KAnonymityError("l-diversity sensitive fields must be included in output_fields")
        if set(sensitive_fields) & set(qis):
            raise KAnonymityError("l-diversity sensitive fields must not also be quasi-identifiers")
        l_diversity = _LDiversity(threshold=threshold, sensitive_fields=sensitive_fields)

    if len(set(direct_identifiers) | set(output_fields)) > MAX_FIELDS:
        raise KAnonymityError(f"policy may classify no more than {MAX_FIELDS} fields")
    if set(direct_identifiers) & set(output_fields):
        raise KAnonymityError("direct identifiers must not be included in output_fields")
    if not set(qis).issubset(output_fields):
        raise KAnonymityError("every quasi-identifier must be included in output_fields")

    return _Policy(
        k=k,
        quasi_identifiers=qis,
        generalizations=generalizations,
        direct_identifiers=direct_identifiers,
        output_fields=output_fields,
        l_diversity=l_diversity,
    )


def _validate_scalar(value: object, location: str) -> None:
    if type(value) is str:
        if len(value) > MAX_STRING_VALUE_LENGTH or not all(ch.isprintable() for ch in value):
            raise KAnonymityError(f"{location} contains an invalid string value")
        return
    if type(value) is bool or value is None:
        return
    if type(value) is int:
        if abs(value) > MAX_INTEGER_ABS:
            raise KAnonymityError(f"{location} contains an out-of-range integer")
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise KAnonymityError(f"{location} contains a non-finite number")
        return
    raise KAnonymityError(f"{location} must contain only scalar JSON values")


def _validate_records(records: object, policy: _Policy) -> list[dict[str, JSONScalar]]:
    if (
        not isinstance(records, Sequence)
        or isinstance(records, (str, bytes, bytearray))
        or not 1 <= len(records) <= MAX_RECORDS
    ):
        raise KAnonymityError(f"records must contain 1 to {MAX_RECORDS} table rows")

    classified_fields = set(policy.output_fields) | set(policy.direct_identifiers)
    if len(classified_fields) > MAX_FIELDS:
        raise KAnonymityError(f"input may contain no more than {MAX_FIELDS} fields")

    rows: list[dict[str, JSONScalar]] = []
    expected_fields = classified_fields
    for index, raw_row in enumerate(records):
        row = _object(raw_row, f"record {index + 1}")
        if len(row) > MAX_FIELDS or set(row) != expected_fields:
            raise KAnonymityError(
                f"record {index + 1} fields must exactly match the policy classification"
            )
        normalized: dict[str, JSONScalar] = {}
        for name, value in row.items():
            _validate_scalar(value, f"record {index + 1}, field {name}")
            normalized[name] = value
        rows.append(normalized)
    return rows


def _apply_generalization(value: JSONScalar, rule: _Generalization, field: str) -> JSONScalar:
    if rule.kind == "integer_bucket":
        if type(value) is not int:
            raise KAnonymityError(f"integer bucket for {field} requires integer values")
        lower = rule.origin + ((value - rule.origin) // rule.width) * rule.width
        upper = lower + rule.width - 1
        return f"[{lower},{upper}]"
    if rule.kind == "date_bucket":
        if type(value) is not str or len(value) != 10 or value[4] != "-" or value[7] != "-":
            raise KAnonymityError(f"date bucket for {field} requires YYYY-MM-DD strings")
        try:
            parsed_date = date.fromisoformat(value)
        except ValueError:
            raise KAnonymityError(
                f"date bucket for {field} requires valid ISO calendar dates"
            ) from None
        lower_unclamped = (parsed_date.year // rule.width) * rule.width
        upper_unclamped = lower_unclamped + rule.width - 1
        lower = max(1, lower_unclamped)
        upper = min(9999, upper_unclamped)
        return f"[{lower:04d},{upper:04d}]"
    if rule.kind == "string_prefix":
        if type(value) is not str:
            raise KAnonymityError(f"string prefix for {field} requires string values")
        if len(value) <= rule.prefix_length:
            return "*"
        return value[: rule.prefix_length] + "*"
    if rule.kind == "category_map":
        if type(value) is not str or rule.category_map is None:
            raise KAnonymityError(f"category map for {field} requires string values")
        if value not in rule.category_map:
            raise KAnonymityError(f"category map for {field} does not cover every observed value")
        return rule.category_map[value]
    return "*"


def _equivalence_key(row: Mapping[str, JSONScalar], quasi_identifiers: tuple[str, ...]) -> str:
    return json.dumps(
        [row[field] for field in quasi_identifiers],
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )


def _class_counts(
    rows: Sequence[Mapping[str, JSONScalar]], quasi_identifiers: tuple[str, ...]
) -> Counter[str]:
    return Counter(_equivalence_key(row, quasi_identifiers) for row in rows)


def _eligible_equivalence_classes(
    rows: Sequence[Mapping[str, JSONScalar]], policy: _Policy
) -> set[str]:
    counts = _class_counts(rows, policy.quasi_identifiers)
    eligible = {key for key, size in counts.items() if size >= policy.k}
    diversity = policy.l_diversity
    if diversity is None or not eligible:
        return eligible

    distinct_values: dict[str, dict[str, set[str]]] = {}
    for row in rows:
        class_key = _equivalence_key(row, policy.quasi_identifiers)
        field_values = distinct_values.setdefault(
            class_key, {field: set() for field in diversity.sensitive_fields}
        )
        for field in diversity.sensitive_fields:
            field_values[field].add(_equivalence_key(row, (field,)))

    return {
        class_key
        for class_key in eligible
        if all(
            len(distinct_values[class_key][field]) >= diversity.threshold
            for field in diversity.sensitive_fields
        )
    }


def anonymize_records(records: object, policy: object) -> KAnonymityResult:
    """Generalize and suppress a scalar table under an explicit QI policy.

    Only ``output_fields`` are released. Every input field must be classified
    as either an output field or a direct identifier to drop. This function
    never mutates its inputs and does not read files or contact a provider.
    """
    parsed_policy = _parse_policy(policy)
    source_rows = _validate_records(records, parsed_policy)
    rows = [{field: row[field] for field in parsed_policy.output_fields} for row in source_rows]
    levels_used = {field: 0 for field in parsed_policy.quasi_identifiers}
    for field in parsed_policy.quasi_identifiers:
        levels = parsed_policy.generalizations[field]
        if levels[0].kind == "date_bucket":
            for row in rows:
                row[field] = _apply_generalization(row[field], levels[0], field)
            levels_used[field] = 1

    while True:
        counts = _class_counts(rows, parsed_policy.quasi_identifiers)
        eligible = _eligible_equivalence_classes(rows, parsed_policy)
        if counts and len(eligible) == len(counts):
            break
        advanced = False
        for field in parsed_policy.quasi_identifiers:
            level_index = levels_used[field]
            levels = parsed_policy.generalizations[field]
            if level_index >= len(levels):
                continue
            rule = levels[level_index]
            for row in rows:
                row[field] = _apply_generalization(row[field], rule, field)
            levels_used[field] += 1
            advanced = True
        if not advanced:
            break

    eligible = _eligible_equivalence_classes(rows, parsed_policy)
    released = tuple(
        row for row in rows if _equivalence_key(row, parsed_policy.quasi_identifiers) in eligible
    )
    verified_counts = _class_counts(released, parsed_policy.quasi_identifiers)
    if set(verified_counts) != _eligible_equivalence_classes(released, parsed_policy):
        raise RuntimeError("privacy constraint postcondition failed")

    return KAnonymityResult(
        records=released,
        input_count=len(source_rows),
        suppressed_count=len(source_rows) - len(released),
        k=parsed_policy.k,
        generalization_levels=levels_used,
        l_diversity=(parsed_policy.l_diversity.threshold if parsed_policy.l_diversity else None),
    )
