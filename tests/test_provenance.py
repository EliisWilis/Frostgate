"""Regression tests for Module 20: HMAC provenance signing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from frostgate.egress.provenance import (
    ProvenanceUnavailable,
    key_id,
    load_key,
    provenance_header,
    sign_bytes,
    sign_json,
)


def _write_key(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.write_bytes(data)
    os.chmod(path, mode)


def test_loads_raw_key(tmp_path: Path) -> None:
    key = os.urandom(32)
    path = tmp_path / "key"
    _write_key(path, key)
    assert load_key(path) == key


def test_loads_raw_key_with_boundary_whitespace_bytes(tmp_path: Path) -> None:
    key = b"\t" + b"x" * 30 + b"\n"
    path = tmp_path / "key"
    _write_key(path, key)
    assert load_key(path) == key


def test_loads_hex_key(tmp_path: Path) -> None:
    key = os.urandom(32)
    path = tmp_path / "key"
    _write_key(path, key.hex().encode("ascii"))
    assert load_key(path) == key


def test_world_readable_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "key"
    _write_key(path, os.urandom(32), mode=0o644)
    with pytest.raises(ProvenanceUnavailable):
        load_key(path)


def test_short_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "key"
    _write_key(path, b"tooshort")
    with pytest.raises(ProvenanceUnavailable):
        load_key(path)


def test_missing_key_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ProvenanceUnavailable):
        load_key(tmp_path / "absent")


def test_signatures_are_deterministic() -> None:
    key = os.urandom(32)
    assert sign_bytes(b"payload", key) == sign_bytes(b"payload", key)


def test_sign_json_is_key_order_independent() -> None:
    key = os.urandom(32)
    assert sign_json({"a": 1, "b": 2}, key) == sign_json({"b": 2, "a": 1}, key)


def test_header_carries_signature_and_key_id() -> None:
    key = os.urandom(32)
    signature = sign_bytes(b"payload", key)
    headers = provenance_header(signature, key)
    assert headers["X-Frostgate-Provenance"] == f"hmac-sha256={signature}"
    assert headers["X-Frostgate-Provenance-Key-Id"] == key_id(key)
