"""Generate bounded synthetic JSON records from a small, explicit schema subset.

This module never reads source datasets and makes no statistical privacy or
anonymization guarantee. See the README for the supported schema contract.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, TypeAlias

JSONScalar: TypeAlias = str | int | float | bool | None
MAX_RECORDS = 1_000
MAX_FIELDS = 32
MAX_FIELD_NAME_LENGTH = 64
MAX_STRING_LENGTH = 256
MAX_ENUM_VALUES = 128
MAX_SCHEMA_BYTES = 64 * 1024


class SyntheticDataError(ValueError):
    """Raised when the requested schema or generation bounds are unsupported."""


@dataclass(frozen=True)
class _FieldSpec:
    name: str
    kind: str
    enum: tuple[JSONScalar, ...] | None = None
    minimum: int | float | None = None
    maximum: int | float | None = None
    min_length: int = 1
    max_length: int = 64


def _is_finite_number(value: object) -> bool:
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def _within_numeric_bounds(value: JSONScalar, lower: int | float, upper: int | float) -> bool:
    if type(value) is int:
        candidate: int | float = value
    elif type(value) is float:
        candidate = value
    else:
        return False
    return lower <= candidate <= upper


def _require_schema_object(value: object, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise SyntheticDataError(f"{location} must be an object with string keys")
    return value


def _check_keywords(value: Mapping[str, Any], allowed: frozenset[str], location: str) -> None:
    if any(key not in allowed for key in value):
        raise SyntheticDataError(f"{location} contains an unsupported schema keyword")


def _valid_scalar(value: object) -> bool:
    if type(value) is str:
        return len(value) <= MAX_STRING_LENGTH and all(
            character.isprintable() for character in value
        )
    if type(value) is bool or value is None:
        return True
    return _is_finite_number(value)


def _parse_enum(value: object, kind: str, location: str) -> tuple[JSONScalar, ...]:
    if not isinstance(value, list) or not value or len(value) > MAX_ENUM_VALUES:
        raise SyntheticDataError(f"{location} enum must contain 1 to {MAX_ENUM_VALUES} values")
    result: list[JSONScalar] = []
    seen: set[tuple[str, str]] = set()
    for item in value:
        matches_type = (
            (kind == "string" and type(item) is str)
            or (kind == "integer" and type(item) is int)
            or (kind == "number" and type(item) in (int, float))
            or (kind == "boolean" and type(item) is bool)
        )
        if not matches_type or not _valid_scalar(item):
            raise SyntheticDataError(f"{location} enum contains an unsupported value")
        identity = (type(item).__name__, repr(item))
        if identity in seen:
            raise SyntheticDataError(f"{location} enum values must be unique")
        seen.add(identity)
        result.append(item)
    return tuple(result)


def _parse_field(name: str, raw: object) -> _FieldSpec:
    if not name or len(name) > MAX_FIELD_NAME_LENGTH or not all(ch.isprintable() for ch in name):
        raise SyntheticDataError("schema property names must be printable and bounded")
    field = _require_schema_object(raw, f"property {name}")
    kind = field.get("type")
    if not isinstance(kind, str) or kind not in {"string", "integer", "number", "boolean"}:
        raise SyntheticDataError(f"property {name} uses an unsupported type")

    common = {"type", "enum"}
    if kind == "string":
        _check_keywords(field, frozenset(common | {"minLength", "maxLength"}), f"property {name}")
        min_length = field.get("minLength", 1)
        max_length = field.get("maxLength", 64)
        if (
            type(min_length) is not int
            or type(max_length) is not int
            or min_length < 0
            or max_length < min_length
            or max_length > MAX_STRING_LENGTH
        ):
            raise SyntheticDataError(f"property {name} has invalid string length bounds")
        enum = _parse_enum(field["enum"], kind, f"property {name}") if "enum" in field else None
        if enum is not None:
            for item in enum:
                if type(item) is not str or not min_length <= len(item) <= max_length:
                    raise SyntheticDataError(
                        f"property {name} enum violates its string length bounds"
                    )
        return _FieldSpec(name, kind, enum=enum, min_length=min_length, max_length=max_length)

    if kind in {"integer", "number"}:
        _check_keywords(field, frozenset(common | {"minimum", "maximum"}), f"property {name}")
        has_minimum = "minimum" in field
        has_maximum = "maximum" in field
        if has_minimum != has_maximum:
            raise SyntheticDataError(f"property {name} must define both minimum and maximum")
        minimum: int | float | None = None
        maximum: int | float | None = None
        if has_minimum:
            minimum = field["minimum"]
            maximum = field["maximum"]
            if kind == "integer":
                valid_bounds = type(minimum) is int and type(maximum) is int
            else:
                valid_bounds = _is_finite_number(minimum) and _is_finite_number(maximum)
            if not valid_bounds or minimum > maximum:
                raise SyntheticDataError(f"property {name} has invalid numeric bounds")
            if maximum - minimum > 1_000_000_000_000:
                raise SyntheticDataError(f"property {name} numeric range is too wide")
        enum = _parse_enum(field["enum"], kind, f"property {name}") if "enum" in field else None
        if enum is None and not has_minimum:
            raise SyntheticDataError(f"property {name} needs bounded numeric limits or an enum")
        if enum is not None and has_minimum:
            assert minimum is not None and maximum is not None
            if any(not _within_numeric_bounds(item, minimum, maximum) for item in enum):
                raise SyntheticDataError(f"property {name} enum violates its numeric bounds")
        return _FieldSpec(name, kind, enum=enum, minimum=minimum, maximum=maximum)

    _check_keywords(field, frozenset(common), f"property {name}")
    enum = _parse_enum(field["enum"], kind, f"property {name}") if "enum" in field else None
    return _FieldSpec(name, kind, enum=enum)


def _parse_schema(schema: object) -> tuple[_FieldSpec, ...]:
    raw = _require_schema_object(schema, "schema")
    _check_keywords(
        raw,
        frozenset({"type", "properties", "required", "additionalProperties"}),
        "schema",
    )
    if raw.get("type") != "object":
        raise SyntheticDataError("schema type must be object")
    if raw.get("additionalProperties", False) is not False:
        raise SyntheticDataError("additionalProperties must be false or omitted")
    properties = _require_schema_object(raw.get("properties"), "schema properties")
    if not properties or len(properties) > MAX_FIELDS:
        raise SyntheticDataError(f"schema must define 1 to {MAX_FIELDS} properties")
    if "required" in raw:
        required = raw["required"]
        if (
            not isinstance(required, list)
            or any(not isinstance(name, str) for name in required)
            or len(required) != len(set(required))
            or any(name not in properties for name in required)
        ):
            raise SyntheticDataError("schema required must list unique declared properties")
    return tuple(_parse_field(name, field) for name, field in properties.items())


def _synthetic_string(index: int, min_length: int, max_length: int) -> str:
    if max_length == 0:
        return ""
    marker = f"synthetic_{index + 1:06d}"
    if len(marker) > max_length:
        marker = f"s{index + 1}"
        if len(marker) > max_length:
            marker = marker[-max_length:]
    if len(marker) < min_length:
        marker += "x" * (min_length - len(marker))
    return marker[:max_length]


def generate_records(
    schema: Mapping[str, Any], *, count: int = 10, seed: int | None = None
) -> list[dict[str, JSONScalar]]:
    """Generate JSON-safe records from a bounded, explicit object schema.

    Supported property types are string, integer, number, and boolean. Strings
    may use enum or length bounds; numeric fields require an enum or finite
    minimum/maximum bounds; booleans may use enum. No sample dataset is read.
    """
    if type(count) is not int or not 1 <= count <= MAX_RECORDS:
        raise SyntheticDataError(f"count must be between 1 and {MAX_RECORDS}")
    if seed is not None and (type(seed) is not int or not -(2**63) <= seed < 2**63):
        raise SyntheticDataError("seed must be a signed 64-bit integer")

    fields = _parse_schema(schema)
    rng = random.Random(seed)
    records: list[dict[str, JSONScalar]] = []
    for index in range(count):
        record: dict[str, JSONScalar] = {}
        for field in fields:
            if field.enum is not None:
                value = rng.choice(field.enum)
            elif field.kind == "string":
                value = _synthetic_string(index, field.min_length, field.max_length)
            elif field.kind == "integer":
                assert field.minimum is not None and field.maximum is not None
                value = rng.randint(int(field.minimum), int(field.maximum))
            elif field.kind == "number":
                assert field.minimum is not None and field.maximum is not None
                value = rng.uniform(float(field.minimum), float(field.maximum))
            else:
                value = bool(rng.getrandbits(1))
            record[field.name] = value
        records.append(record)
    return records
