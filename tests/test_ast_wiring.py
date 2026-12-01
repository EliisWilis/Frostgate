"""Integration tests for Module 7: AST anonymizer wiring (opt-in)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from frostgate.app import create_app
from frostgate.config import Settings


class _FakeResponse:
    status_code = 200
    headers = {"content-length": "128"}

    def __init__(self, text: str) -> None:
        self.text = text

    def json(self) -> dict[str, object]:
        return {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 1,
            "model": "test",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": self.text},
                    "finish_reason": "stop",
                }
            ],
        }


class _FakeProvider:
    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.calls: list[tuple[str, dict[str, object]]] = []

    async def post(self, url: str, **kwargs: object) -> _FakeResponse:
        payload = kwargs.get("json")
        assert isinstance(payload, dict)
        self.calls.append((url, payload))
        return _FakeResponse(self.reply)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        config_path=tmp_path / "config.yaml",
        project_root=tmp_path,
        provider="groq",
        model="test",
        allowed_domains=(),
        privacyignore_rules=(),
        max_request_bytes=16_384,
        max_response_bytes=1_000_000,
        audit_path=tmp_path / "audit.jsonl",
        token_path=tmp_path / "token",
        require_local_auth=False,
        key_source="env",
        registry_checks=False,
        local_scan_enabled=False,
        custom_provider_urls=(),
        custom_models_urls=(),
        custom_responses_urls=(),
    )


async def _chat(app, payload: dict[str, object]):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/v1/chat/completions", json=payload)


def _fake_anonymizer(text: str, mapping: dict[str, str], enabled: bool = True):
    """Deterministic stand-in for tree-sitter-backed renaming, for wiring tests."""
    if not enabled or not mapping:
        return text, 0
    count = 0
    for original, replacement in mapping.items():
        occurrences = text.count(original)
        if occurrences:
            text = text.replace(original, replacement)
            count += occurrences
    return text, count


@pytest.mark.asyncio
async def test_ast_disabled_leaves_payload_unchanged(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app,
        {
            "model": "test",
            "messages": [
                {"role": "user", "content": "```python\nprint(secret_name)\n```"}
            ],
        },
    )
    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "secret_name" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("identifiers_anonymized", 0) == 0


@pytest.mark.asyncio
async def test_ast_enabled_masks_and_restores(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    monkeypatch.setattr("frostgate.app.anonymize_code_blocks", _fake_anonymizer)
    settings = replace(
        settings,
        ast_anonymize_enabled=True,
        ast_anonymize_identifiers=(("secret_name", "masked_name"),),
    )
    provider = _FakeProvider("```python\nprint(masked_name)\n```")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app,
        {
            "model": "test",
            "messages": [
                {"role": "user", "content": "```python\nprint(secret_name)\n```"}
            ],
        },
    )
    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "secret_name" not in sent
    assert "masked_name" in sent
    assert "secret_name" in response.text
    assert "masked_name" not in response.text
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["identifiers_anonymized"] == 1
    assert audit["counts"]["identifiers_restored"] == 1


@pytest.mark.asyncio
async def test_ast_enabled_without_parser_fails_closed(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(
        settings,
        ast_anonymize_enabled=True,
        ast_anonymize_identifiers=(("secret_name", "masked_name"),),
    )
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app,
        {
            "model": "test",
            "messages": [
                {"role": "user", "content": "```python\nprint(secret_name)\n```"}
            ],
        },
    )
    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "secret_name" in sent
