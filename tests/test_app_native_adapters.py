from __future__ import annotations

import dataclasses
from pathlib import Path

import httpx
import pytest

from frostgate.app import create_app
from frostgate.config import Settings


class FakeResponse:
    status_code = 200
    headers = {"content-length": "128"}

    def json(self):
        return {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 1,
            "model": "test-model",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "Returned __FROSTGATE_SEC_001__"},
                    "finish_reason": "stop",
                }
            ],
        }


class FakeProvider:
    def __init__(self):
        self.calls = []

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    (tmp_path / ".privacyignore").write_text(".env\n", encoding="utf-8")
    return Settings(
        config_path=tmp_path / "config.yaml",
        project_root=tmp_path,
        provider="groq",
        model="test-model",
        allowed_domains=(),
        privacyignore_rules=(".env", "**/.env"),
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


@pytest.mark.asyncio
async def test_anthropic_messages_endpoint_translates_through_gateway(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/messages",
            json={
                "model": "claude-test",
                "max_tokens": 20,
                "messages": [{"role": "user", "content": "Hello"}],
            },
        )
    assert response.status_code == 200
    assert response.json()["type"] == "message"
    assert response.json()["content"][0]["text"] == "Returned __FROSTGATE_SEC_001__"
    assert provider.calls[0][1]["json"]["messages"][0]["role"] == "user"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "payload", "header_name"),
    [
        (
            "/v1/messages",
            {
                "model": "claude-test",
                "max_tokens": 20,
                "messages": [{"role": "user", "content": "Hello"}],
            },
            "x-api-key",
        ),
        (
            "/v1beta/models/gemini-test:generateContent",
            {"contents": [{"role": "user", "parts": [{"text": "Hello"}]}]},
            "x-goog-api-key",
        ),
    ],
)
async def test_translated_native_adapters_accept_native_auth_headers(
    settings, monkeypatch, path, payload, header_name
):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings.token_path.write_text("0123456789abcdef0123456789abcdef", encoding="ascii")
    settings.token_path.chmod(0o600)
    provider = FakeProvider()
    app = create_app(dataclasses.replace(settings, require_local_auth=True), http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            path, json=payload, headers={header_name: "0123456789abcdef0123456789abcdef"}
        )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_gemini_generate_content_endpoint_translates_through_gateway(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1beta/models/gemini-test:generateContent",
            json={"contents": [{"role": "user", "parts": [{"text": "Hello"}]}]},
        )
    assert response.status_code == 200
    assert response.json()["candidates"][0]["content"]["parts"]
    assert provider.calls[0][1]["json"]["model"] == "gemini-test"


@pytest.mark.asyncio
async def test_gemini_generate_content_accepts_provider_model_ids_with_slashes(
    settings, monkeypatch
):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1beta/models/openrouter/auto:generateContent",
            json={"contents": [{"role": "user", "parts": [{"text": "Hello"}]}]},
        )
    assert response.status_code == 200
    assert provider.calls[0][1]["json"]["model"] == "openrouter/auto"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "payload"),
    [
        (
            "/v1/messages",
            {
                "model": "claude-test",
                "max_tokens": 20,
                "messages": [
                    {"role": "user", "content": "NIK 3175082301940001; phone +62 812-3456-7890"}
                ],
            },
        ),
        (
            "/v1beta/models/gemini-test:generateContent",
            {
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": "NIK 3175082301940001; phone +62 812-3456-7890"}],
                    }
                ]
            },
        ),
    ],
)
async def test_translated_native_adapters_apply_indonesian_pii_redaction(
    settings, monkeypatch, path, payload
):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "synthetic-groq-key")
    settings = replace(
        settings,
        indonesian_pii_redaction_enabled=True,
    )
    provider = FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(path, json=payload)

    assert response.status_code == 200
    forwarded = str(provider.calls[0][1]["json"])
    assert "3175082301940001" not in forwarded
    assert "+62 812-3456-7890" not in forwarded
    assert "__FROSTGATE_SEC_" in forwarded


@pytest.mark.asyncio
async def test_anthropic_messages_endpoint_replays_buffered_sse(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/messages",
            json={
                "model": "claude-test",
                "stream": True,
                "max_tokens": 20,
                "messages": [{"role": "user", "content": "Hello"}],
            },
        )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "event: message_start" in response.text
    assert "event: message_stop" in response.text


class FakeNativeResponse:
    def __init__(self, body: bytes) -> None:
        self.status_code = 200
        self.content = body
        self.headers = {
            "content-type": "application/json",
            "content-length": str(len(body)),
        }

    def json(self):
        import json

        return json.loads(self.content)


class FakeNativeProvider:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.calls = []

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeNativeResponse(self.body)


@pytest.mark.asyncio
async def test_anthropic_native_blocks_command_formed_after_reconstruction(settings, monkeypatch):
    # Regression: the direct native-Anthropic path inspected output only before
    # placeholder reconstruction, so a secret restored into a command could be
    # delivered. The post-reconstruction check must now block it.
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_ANTHROPIC_API_KEY", "anthropic-test-key")
    settings = replace(settings, native_anthropic_enabled=True)
    body = (
        b'{"id":"msg_1","type":"message","role":"assistant","content":'
        b'[{"type":"text","text":"__FROSTGATE_SEC_001__ -rf /"}]}'
    )
    provider = FakeNativeProvider(body)
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/messages",
            json={
                "model": "claude-test",
                "max_tokens": 20,
                "messages": [{"role": "user", "content": "password: rm"}],
            },
        )
    assert response.status_code == 403
    assert "rm -rf /" not in response.text
