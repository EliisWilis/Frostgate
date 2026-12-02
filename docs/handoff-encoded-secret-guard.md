# Encoded-secret guard handoff

- **Validation date:** 2 December 2026
- **Repository:** <https://github.com/EliisWilis/blue-ice-project>
- **Scope:** Opt-in encoded-secret egress checks and final local validation for the current Frostgate revision.

## Summary

Frostgate is a local gateway for AI coding agents, designed to help reduce accidental user-data exposure through bounded, configurable checks on supported requests and responses. It is not itself an autonomous agent, a complete security boundary, an OS sandbox, a certification, or a guarantee of confidentiality or zero data retention. See the [README](../README.md), [security review](security-review.md), and [security-module matrix](security-module-matrix.md).

The encoded-secret output check is controlled by `encoded_secret_check_enabled`, which defaults to `false`. When explicitly enabled, the bounded matcher checks buffered output against request-scoped secret values in plaintext, Base64/Base64URL, hexadecimal, and percent-encoded forms. A match withholds the response and records rule metadata without logging the secret value. The check runs on supported Chat Completions, Responses, native Anthropic, and native Gemini paths; Anthropic/Gemini JSON and SSE output is checked again after placeholder reconstruction and before replay.

The public project description is aligned with these limits:

> Local AI gateway for coding agents with configurable checks to help reduce accidental data exposure.

## Matcher bounds and limitations

- At most **64** eligible, distinct request-scoped values are considered.
- Each value is limited to **4,096 UTF-8 bytes**; values shorter than **8 characters** are ignored.
- At most **4,096 candidate tokens per output** are decoded/scanned.
- Base64/Base64URL and hexadecimal candidate tokens are limited to **8,192 characters**.
- A percent-encoded candidate run is limited to **4,096 triplets**.
- Only the listed encodings and known request-scoped values are covered. New transformations, split/reordered fragments, over-limit values, or other representations can be missed. Coincidental text can match.
- A match is a heuristic indication that a known value appears in output; it is not proof of provider exfiltration, provider training, or malicious behavior. The guard is not comprehensive secret-leak prevention.
- Provider-bound content that remains after configured checks is still sent to the selected provider and remains subject to that provider's handling and retention terms. Local metadata-only audit is not a zero-retention guarantee.

## Related reliability fix

Full-suite validation exposed an existing edge case in HMAC provenance key loading: trimming raw key bytes could corrupt an otherwise valid 32-byte binary key when its first or last byte was whitespace. The loader now preserves raw key bytes exactly and recognizes only strict 64-character hexadecimal text (optionally followed by a line ending). A deterministic regression test covers leading and trailing whitespace bytes. This change does not alter the provenance claim: HMAC demonstrates integrity under a shared key, not model authorship or non-repudiation.

## Validation performed

All tests use local synthetic values and fake providers. No real prompt or secret was sent to a live provider, website, or external scanner.

- `PYTHONPATH=src python3 -m pytest -q` — **332 passed**.
- `ruff check src tests` — passed.
- `ruff format --check` on the nine changed Python files — passed.
- `mypy src/frostgate` — no issues in 32 source files.
- `python3 -m compileall -q src tests` — passed.
- `npm --prefix cli-node run build` — passed; `node cli-node/dist/index.js --help` smoke test passed.
- `config.example.yaml` parsed successfully (35 top-level keys).
- `git diff --check` — passed.
- Repository-wide `ruff format --check src tests` still reports **13 other files** that would be reformatted; those unrelated files were not changed. The modified Python files are formatted.

These checks provide regression evidence, not proof of safety, complete coverage, or absence of defects.

## Security-module maturity

Module 17 (encoded-secret smuggling detector) is **partial**, not complete. The current matrix has **13 partial** and **7 missing** modules; none is complete. Modules 1, 2, and 8 remain deferred; Module 9's reversible numeric scaling must not be represented as differential privacy and remains `do_not_implement_as_written`. See the [full matrix](security-module-matrix.md) for every module and its remaining scope.
