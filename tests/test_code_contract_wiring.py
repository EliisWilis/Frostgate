"""Integration tests for opt-in contract-only code reduction in the proxy."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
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


class _StreamBody:
    status_code = 200

    def __init__(self, body: bytes, content_type: str) -> None:
        self.body = body
        self.headers = {"content-type": content_type, "content-length": str(len(body))}

    async def aiter_bytes(self):
        yield self.body


class _StreamProvider:
    def __init__(self, body: bytes, content_type: str = "application/json") -> None:
        self.body = body
        self.content_type = content_type
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    @asynccontextmanager
    async def stream(self, method: str, url: str, **kwargs: object):
        self.calls.append((method, url, kwargs))
        yield _StreamBody(self.body, self.content_type)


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
async def test_contract_disabled_forwards_code_unchanged(settings, monkeypatch):
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef invoice_total(items):\n    return sum(items) * 42\n```"
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    assert "sum(items) * 42" in json.dumps(provider.calls[0][1])
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("code_blocks_contracted", 0) == 0


@pytest.mark.asyncio
async def test_contract_enabled_sends_only_public_signatures(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = (
        "```python\n"
        "def invoice_total(items: list[int], tax: int = 11) -> int:\n"
        "    return sum(items) * tax\n"
        "```"
    )
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "sum(items) * tax" not in sent
    assert "tax: int=..." in sent
    assert "def invoice_total" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_omits_unsupported_fence_before_provider(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```ruby\nsecret = 'synthetic-do-not-forward'\n```"
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "synthetic-do-not-forward" not in sent
    assert "[frostgate: code block omitted]" in sent


@pytest.mark.asyncio
async def test_contract_enabled_reduces_supported_language_fences_before_provider(
    settings, monkeypatch
):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = (
        "```javascript\n"
        "export function jsTotal(items) {\n"
        "  return items.length * 41;\n"
        "}\n"
        "```\n"
        "```typescript\n"
        "export function tsTotal(items: number[]): number {\n"
        "  return items.length * 42;\n"
        "}\n"
        "```\n"
        "```go\n"
        "func GoTotal(items []int) int {\n"
        "  return len(items) * 43\n"
        "}\n"
        "```\n"
        "```c\n"
        "int c_total(int count) {\n"
        "  return count * 44;\n"
        "}\n"
        "```\n"
    )
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    for leaked in ("items.length * 41", "items.length * 42", "len(items) * 43", "count * 44"):
        assert leaked not in sent
    assert "export function jsTotal(items) { ... }" in sent
    assert "export function tsTotal(items: number[]): number { ... }" in sent
    assert "func GoTotal(items []int) int { ... }" in sent
    assert "int c_total(int count) { ... }" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 4


@pytest.mark.asyncio
async def test_contract_enabled_reduces_native_gemini_input(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GOOGLE_API_KEY", "synthetic-google-key")
    settings = replace(
        settings,
        code_contract_only_enabled=True,
        native_gemini_enabled=True,
    )
    body = {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": "safe answer"}]},
                "finishReason": "STOP",
            }
        ]
    }
    provider = _StreamProvider(json.dumps(body).encode())
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef total(items: list[int]) -> int:\n    return sum(items) * 42\n```"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1beta/models/gemini-test:generateContent",
            json={"contents": [{"role": "user", "parts": [{"text": code}]}]},
        )

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][2]["json"])
    assert "sum(items) * 42" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_reduces_translated_adapter_input(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "synthetic-groq-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("safe answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef total(items: list[int]) -> int:\n    return sum(items) * 42\n```"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/messages",
            json={
                "model": "claude-test",
                "max_tokens": 50,
                "messages": [{"role": "user", "content": code}],
            },
        )

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "sum(items) * 42" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_reduces_agent_input(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "synthetic-groq-key")
    settings = replace(
        settings,
        code_contract_only_enabled=True,
        agentic_enabled=True,
    )
    provider = _FakeProvider("safe answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef total(items: list[int]) -> int:\n    return sum(items) * 42\n```"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/v1/frostgate/agent", json={"input": code})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "sum(items) * 42" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    events = [
        json.loads(line) for line in settings.audit_path.read_text(encoding="utf-8").splitlines()
    ]
    chat_events = [event for event in events if event.get("event") == "chat_request"]
    assert chat_events[0]["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_reduces_native_anthropic_input(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_ANTHROPIC_API_KEY", "synthetic-anthropic-key")
    settings = replace(
        settings,
        code_contract_only_enabled=True,
        native_anthropic_enabled=True,
    )
    body = {
        "type": "message",
        "id": "msg_test",
        "role": "assistant",
        "model": "claude-test",
        "content": [{"type": "text", "text": "safe answer"}],
        "stop_reason": "end_turn",
    }
    provider = _StreamProvider(json.dumps(body).encode())
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef total(items: list[int]) -> int:\n    return sum(items) * 42\n```"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/messages",
            json={
                "model": "claude-test",
                "max_tokens": 50,
                "messages": [{"role": "user", "content": code}],
            },
        )

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][2]["json"])
    assert "sum(items) * 42" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_reduces_responses_input(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_OPENAI_API_KEY", "synthetic-openai-key")
    settings = replace(
        settings,
        provider="openai",
        code_contract_only_enabled=True,
    )
    body = {
        "id": "resp_test",
        "status": "completed",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "safe answer"}],
            }
        ],
    }
    provider = _StreamProvider(json.dumps(body).encode())
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = "```python\ndef total(items: list[int]) -> int:\n    return sum(items) * 42\n```"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/responses",
            json={"model": "test", "input": code},
        )

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][2]["json"])
    assert "sum(items) * 42" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1


@pytest.mark.asyncio
async def test_contract_enabled_reduces_container_fences_and_drops_info_text(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = (
        "> ```python SYNTHETIC_INFO\n"
        "> def total(items: list[int]) -> int:\n"
        ">     return sum(items) * 42\n"
        "> ```\n"
        "> - ```python\n"
        ">   def nested(items: list[int]) -> int:\n"
        ">       return 'synthetic-body-secret'\n"
        ">   ```"
    )
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "SYNTHETIC_INFO" not in sent
    assert "sum(items) * 42" not in sent
    assert "synthetic-body-secret" not in sent
    assert "def total(items: list[int]) -> int:" in sent
    assert "def nested(items: list[int]) -> int:" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 2


@pytest.mark.asyncio
async def test_contract_enabled_handles_tab_fences_and_omits_suspicious_fences(
    settings, monkeypatch
):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = (
        "-\t```python\n"
        "\tdef tab_total(items: list[int]) -> int:\n"
        "\t\treturn sum(items) * 46\n"
        "\t```\n"
        "\n"
        "-```python\n"
        "  def hidden():\n"
        "      return 'synthetic-suspicious-body'\n"
        "  ```"
    )
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "sum(items) * 46" not in sent
    assert "synthetic-suspicious-body" not in sent
    assert "def hidden" not in sent
    assert "def tab_total(items: list[int]) -> int:" in sent
    assert "[frostgate: code block omitted]" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 2


@pytest.mark.asyncio
async def test_contract_enabled_fails_closed_on_unicode_closing_whitespace(settings, monkeypatch):
    from dataclasses import replace

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, code_contract_only_enabled=True)
    provider = _FakeProvider("plain answer")
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    code = (
        "```python\n"
        "def ok() -> int:\n"
        "    return 1\n"
        "```\u00a0\n"
        "SECRET_AFTER = 'synthetic-after'\n"
        "```\n"
    )
    response = await _chat(app, {"model": "test", "messages": [{"role": "user", "content": code}]})

    assert response.status_code == 200
    sent = json.dumps(provider.calls[0][1])
    assert "SECRET_AFTER" not in sent
    assert "synthetic-after" not in sent
    assert "[frostgate: code block omitted]" in sent
    audit = json.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["code_blocks_contracted"] == 1
