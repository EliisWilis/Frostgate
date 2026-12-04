from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from frostgate.cli import app

_ROWS = [
    {
        "person_id": "synthetic-001",
        "age": 21,
        "birth_date": "2005-04-10",
        "district": "North",
        "segment": "alpha",
    },
    {
        "person_id": "synthetic-002",
        "age": 22,
        "birth_date": "2004-06-07",
        "district": "North",
        "segment": "beta",
    },
    {
        "person_id": "synthetic-003",
        "age": 23,
        "birth_date": "2003-12-25",
        "district": "North",
        "segment": "alpha",
    },
    {
        "person_id": "synthetic-004",
        "age": 41,
        "birth_date": "1985-04-04",
        "district": "South",
        "segment": "beta",
    },
    {
        "person_id": "synthetic-005",
        "age": 42,
        "birth_date": "1984-07-09",
        "district": "South",
        "segment": "alpha",
    },
    {
        "person_id": "synthetic-006",
        "age": 61,
        "birth_date": "1965-11-13",
        "district": "East",
        "segment": "beta",
    },
]
_POLICY = {
    "k": 3,
    "direct_identifiers": ["person_id"],
    "output_fields": ["age", "birth_date", "district", "segment"],
    "quasi_identifiers": {
        "age": [{"type": "integer_bucket", "width": 10}],
        "birth_date": [{"type": "date_bucket", "width_years": 10}],
        "district": [
            {
                "type": "category_map",
                "values": {"North": "Metro", "South": "Metro", "East": "Metro"},
            }
        ],
    },
    "l_diversity": {"l": 2, "sensitive_fields": ["segment"]},
}


def _write_inputs(tmp_path: Path) -> tuple[Path, Path]:
    input_path = tmp_path / "records.jsonl"
    input_path.write_text("\n".join(json.dumps(row) for row in _ROWS) + "\n", encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_POLICY), encoding="utf-8")
    return input_path, policy_path


def test_k_anonymize_cli_emits_only_released_jsonl_and_safe_summary(tmp_path: Path) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    original = input_path.read_bytes()

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 0, result.output
    released = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(released) == 3
    assert all("person_id" not in row for row in released)
    assert all(row["age"] == "[20,29]" and row["district"] == "Metro" for row in released)
    assert all(row["birth_date"] == "[2000,2009]" for row in released)
    assert "input=6 released=3 suppressed=3" in result.stderr
    assert "l-diversity=2" in result.stderr
    assert "alpha" not in result.stderr and "beta" not in result.stderr
    assert "synthetic-" not in result.stderr
    assert input_path.read_bytes() == original


def test_k_anonymize_cli_validates_all_lines_before_emitting_stdout(tmp_path: Path) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    input_path.write_text(
        json.dumps(_ROWS[0]) + "\nnot-json\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "JSONL line 2 is invalid JSON" in result.stderr
    assert "synthetic-001" not in result.stderr


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("input", "record 1, field segment must contain only scalar JSON values"),
        ("policy", "policy must be an object with string keys"),
    ],
)
def test_k_anonymize_cli_rejects_nested_values_and_non_object_policy(
    tmp_path: Path, target: str, message: str
) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    deeply_nested = "[" * 1500 + "0" + "]" * 1500
    if target == "input":
        input_path.write_text(
            '{"person_id":"synthetic","age":20,"birth_date":"2001-01-01","district":"N","segment":'
            + deeply_nested
            + "}\n",
            encoding="utf-8",
        )
    else:
        policy_path.write_text(deeply_nested, encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert message in result.stderr


def test_k_anonymize_cli_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    _, policy_path = _write_inputs(tmp_path)
    input_path = tmp_path / "duplicate.jsonl"
    input_path.write_text(
        '{"person_id":"x","person_id":"y","age":20,"district":"N","segment":"a"}\n',
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "duplicate JSON object keys" in result.stderr


def test_k_anonymize_cli_rejects_invalid_date_without_echoing_input(tmp_path: Path) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    input_path.write_text(
        '{"person_id":"x1","age":20,"birth_date":"2001-02-29","district":"N","segment":"alpha"}\n'
        '{"person_id":"x2","age":21,"birth_date":"2001-01-01","district":"N","segment":"beta"}\n',
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "valid ISO calendar dates" in result.stderr
    assert "2001-02-29" not in result.stderr


def test_k_anonymize_cli_rejects_oversized_input_before_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    monkeypatch.setattr("frostgate.cli.MAX_JSONL_BYTES", 4)

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "JSONL input exceeds the local size limit" in result.stderr


def test_k_anonymize_cli_rejects_duplicate_policy_keys(tmp_path: Path) -> None:
    input_path, policy_path = _write_inputs(tmp_path)
    policy_path.write_text('{"k":3,"k":4}', encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["k-anonymize", "--input", str(input_path), "--policy", str(policy_path)],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "duplicate JSON object keys" in result.stderr
