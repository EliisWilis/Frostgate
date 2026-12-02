"""HMAC provenance signing for final gateway responses (Module 20).

This attests that a response body was produced by this gateway instance under a
locally held key. It is **shared-key integrity attestation**, not proof of model
authorship and not non-repudiation. The key is read from an owner-only file and
never written to audit logs.

Signatures cover a canonical JSON encoding of the delivered JSON body, or the
raw bytes of a buffered SSE replay. Clients that do not share the key can still
use the signature to detect accidental corruption when the operator publishes a
verification procedure.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from pathlib import Path

__all__ = [
    "ProvenanceUnavailable",
    "load_key",
    "key_id",
    "sign_bytes",
    "sign_json",
    "provenance_header",
]

_HEADER_NAME = "X-Frostgate-Provenance"


class ProvenanceUnavailable(RuntimeError):
    """The signing key is missing or unsafe; response signing cannot proceed."""


def _is_private_regular_file(info: os.stat_result, uid: int) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == uid
        and stat.S_IMODE(info.st_mode) & 0o077 == 0
        and 32 <= info.st_size <= 4096
    )


def load_key(path: Path, *, purpose: str = "Provenance signing") -> bytes:
    """Read a private raw or hex-encoded HMAC key without logging its value.

    ``purpose`` only changes the non-secret error message and never appears in
    audit records.
    """
    target = Path(path).expanduser()
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError:
        raise ProvenanceUnavailable(f"{purpose} key is not available") from None
    try:
        info = os.fstat(descriptor)
        if not _is_private_regular_file(info, os.getuid()):
            raise ProvenanceUnavailable(f"{purpose} key must be a private owner-only regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            raw = source.read(4097)
    except ProvenanceUnavailable:
        raise
    except OSError:
        raise ProvenanceUnavailable(f"{purpose} key could not be read") from None
    finally:
        os.close(descriptor)

    hex_text = raw.removesuffix(b"\n").removesuffix(b"\r")
    is_hex_key = len(hex_text) == 64 and all(
        character in b"0123456789abcdefABCDEF" for character in hex_text
    )
    decoded = bytes.fromhex(hex_text.decode("ascii")) if is_hex_key else raw
    if len(decoded) < 32:
        raise ProvenanceUnavailable(f"{purpose} key must contain at least 32 bytes")
    return decoded


def key_id(key: bytes) -> str:
    """Return a non-secret identifier derived from the signing key."""
    return hashlib.sha256(b"frostgate-provenance-key-id\x00" + key).hexdigest()[:16]


def sign_bytes(body: bytes, key: bytes) -> str:
    """Return a hexadecimal HMAC-SHA256 signature for exact response bytes."""
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def _canonical_json(payload: object) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_json(payload: object, key: bytes) -> str:
    """Sign a canonical JSON encoding of a response object."""
    return sign_bytes(_canonical_json(payload), key)


def provenance_header(signature: str, key: bytes) -> dict[str, str]:
    """Build response headers carrying signature and key identifier."""
    return {
        _HEADER_NAME: f"hmac-sha256={signature}",
        f"{_HEADER_NAME}-Key-Id": key_id(key),
    }
