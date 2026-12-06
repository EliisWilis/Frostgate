"""Integration tests for Module 13: hybrid summarizer wiring (opt-in)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest

from frostgate.app import create_app
from frostgate.config import Settings

_OLLAMA_URL = "http://127.0.0.1:11434/api/generate"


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


class _FakeOllamaResponse:
    status_code = 200
    headers = {"content-length": "128"}

    def json(self) -> dict[str, object]:
        return {"response": "short summary of the long prompt"}


class _FakeResponsesBody:
    status_code = 200
    headers = {"content-type": "application/json", "content-length": "64"}

    async def aiter_bytes(self):
        yield b'{"id":"resp-test","status":"completed","output":[]}'


class _FakeResponsesProvider:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    @asynccontextmanager
    async def stream(self, method: str, url: str, **kwargs: object):
        payload = kwargs.get("json")
        assert isinstance(payload, dict)
        self.calls.append((url, payload))
        yield _FakeResponsesBody()


class _FakeProvider:
    """Distinguishes the loopback Ollama endpoint from the provider endpoint."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    async def post(self, url: str, **kwargs: object) -> _FakeResponse | _FakeOllamaResponse:
        payload = kwargs.get("json")
        assert isinstance(payload, dict)
        self.calls.append((url, payload))
        if url == _OLLAMA_URL:
            return _FakeOllamaResponse()
        return _FakeResponse("plain answer")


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


@pytest.mark.asyncio
async def test_summarizer_disabled_sends_full_text(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    long_text = "word " * 1000
    response = await _chat(
        app,
        {"model": "test", "messages": [{"role": "user", "content": long_text}]},
    )
    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "word word" in sent
    assert any(url == _OLLAMA_URL for url, _ in provider.calls) is False
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("messages_summarized", 0) == 0


@pytest.mark.asyncio
async def test_summarizer_replaces_long_prompt(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(
        settings,
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=500,
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    long_text = "word " * 1000
    response = await _chat(
        app,
        {"model": "test", "messages": [{"role": "user", "content": long_text}]},
    )
    assert response.status_code == 200
    sent = json.dumps(next(payload for url, payload in provider.calls if url != _OLLAMA_URL))
    assert "short summary of the long prompt" in sent
    assert "word word" not in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["messages_summarized"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_closed", [True, False])
async def test_failed_local_summary_obeys_configured_failure_policy(
    settings, monkeypatch, fail_closed
):
    from dataclasses import replace

    async def no_summary(*_args, **_kwargs):
        return None

    monkeypatch.setattr("frostgate.app.summarize_locally", no_summary)
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(
        settings,
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=500,
        hybrid_summarize_fail_closed=fail_closed,
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    long_text = "synthetic prompt text " * 100

    response = await _chat(
        app,
        {"model": "test", "messages": [{"role": "user", "content": long_text}]},
    )

    if fail_closed:
        assert response.status_code == 403
        assert response.json()["error"]["rules"] == ["hybrid_summarizer_unavailable"]
        assert provider.calls == []
    else:
        assert response.status_code == 200
        upstream_payload = next(payload for url, payload in provider.calls if url != _OLLAMA_URL)
        assert long_text in json.dumps(upstream_payload)


@pytest.mark.asyncio
async def test_summarizer_keeps_short_prompt(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(
        settings,
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=500,
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app,
        {"model": "test", "messages": [{"role": "user", "content": "short hello"}]},
    )
    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "short hello" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("messages_summarized", 0) == 0


@pytest.mark.asyncio
async def test_summarizer_does_not_replace_tool_output(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(
        settings,
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=500,
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    long_tool_output = "word " * 1000
    response = await _chat(
        app,
        {
            "model": "test",
            "messages": [
                {"role": "user", "content": "short"},
                {"role": "tool", "tool_call_id": "call_1", "content": long_tool_output},
            ],
        },
    )
    assert response.status_code == 200
    sent = json.dumps(next(payload for url, payload in provider.calls if url != _OLLAMA_URL))
    assert "word word" in sent
    assert any(url == _OLLAMA_URL for url, _ in provider.calls) is False
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("messages_summarized", 0) == 0


@pytest.mark.asyncio
async def test_summarizer_replaces_responses_input_and_audits_count(settings, monkeypatch):
    from dataclasses import replace

    async def summarize(*_args, **_kwargs):
        return "short summary of the long prompt"

    monkeypatch.setattr("frostgate.app.summarize_locally", summarize)
    monkeypatch.setenv("FROSTGATE_OPENAI_API_KEY", "openai-test-key")
    settings = replace(
        settings,
        provider="openai",
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=500,
    )
    provider = _FakeResponsesProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    long_text = "word " * 1000
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/responses",
            json={
                "model": "test",
                "input": [{"role": "user", "content": [{"type": "input_text", "text": long_text}]}],
            },
        )

    assert response.status_code == 200, response.text
    forwarded = provider.calls[0][1]
    assert forwarded["input"] == [
        {
            "role": "user",
            "content": [{"type": "input_text", "text": "short summary of the long prompt"}],
        }
    ]
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["messages_summarized"] == 1


@pytest.mark.asyncio
async def test_responses_summarizer_fail_closed_blocks_before_provider(settings, monkeypatch):
    from dataclasses import replace

    async def no_summary(*_args, **_kwargs):
        return None

    monkeypatch.setattr("frostgate.app.summarize_locally", no_summary)
    monkeypatch.setenv("FROSTGATE_OPENAI_API_KEY", "openai-test-key")
    settings = replace(
        settings,
        provider="openai",
        hybrid_summarize_enabled=True,
        hybrid_summarize_min_chars=100,
        hybrid_summarize_fail_closed=True,
    )
    provider = _FakeResponsesProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/responses", json={"model": "test", "input": "long prompt " * 20}
        )
    assert response.status_code == 403
    assert response.json()["error"]["rules"] == ["hybrid_summarizer_unavailable"]
    assert provider.calls == []


@pytest.mark.asyncio
async def test_responses_short_input_does_not_call_summarizer(settings, monkeypatch):
    from dataclasses import replace

    async def unexpected_summary(*_args, **_kwargs):
        raise AssertionError("short input must not be summarized")

    monkeypatch.setattr("frostgate.app.summarize_locally", unexpected_summary)
    monkeypatch.setenv("FROSTGATE_OPENAI_API_KEY", "openai-test-key")
    settings = replace(settings, provider="openai", hybrid_summarize_enabled=True)
    provider = _FakeResponsesProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/responses", json={"model": "test", "input": "short input"}
        )
    assert response.status_code == 200, response.text
    assert provider.calls[0][1]["input"] == "short input"
