from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from frostgate.cli import app

_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "age": {"type": "integer", "minimum": 18, "maximum": 65},
        "label": {"type": "string", "enum": ["basic", "standard"]},
    },
    "required": ["age", "label"],
}


def test_synthetic_data_cli_emits_parseable_jsonl(tmp_path: Path) -> None:
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(_SCHEMA), encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(
        app,
        ["synthetic-data", "--schema", str(schema_path), "--count", "4", "--seed", "12"],
    )

    assert result.exit_code == 0, result.output
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == 4
    assert all(18 <= row["age"] <= 65 for row in rows)
    assert all(row["label"] in {"basic", "standard"} for row in rows)


def test_synthetic_data_cli_seed_is_reproducible(tmp_path: Path) -> None:
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(_SCHEMA), encoding="utf-8")
    runner = CliRunner()
    args = ["synthetic-data", "--schema", str(schema_path), "--count", "3", "--seed", "91"]

    first = runner.invoke(app, args)
    second = runner.invoke(app, args)

    assert first.exit_code == second.exit_code == 0
    assert first.stdout == second.stdout


def test_synthetic_data_cli_parse_error_does_not_echo_schema_contents(tmp_path: Path) -> None:
    schema_path = tmp_path / "schema.json"
    schema_path.write_text('{"private_example":"never-print-this"', encoding="utf-8")

    result = CliRunner().invoke(app, ["synthetic-data", "--schema", str(schema_path)])

    assert result.exit_code == 2
    assert "Schema file could not be read or parsed" in result.stderr
    assert "never-print-this" not in result.stdout + result.stderr
