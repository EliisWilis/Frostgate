from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from frostgate.app import create_app
from frostgate.audit import read_events
from frostgate.config import Settings


class JsonResponse:
    status_code = 200

    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body
        encoded = json.dumps(body).encode("utf-8")
        self.content = encoded
        self.headers = {"content-length": str(len(encoded))}

    def json(self) -> dict[str, Any]:
        return self.body


class SequenceProvider:
    def __init__(self, bodies: list[dict[str, Any]]) -> None:
        self.bodies = bodies
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def post(self, url: str, **kwargs: Any) -> JsonResponse:
        self.calls.append((url, kwargs))
        return JsonResponse(self.bodies.pop(0))


def _completion(message: dict[str, Any]) -> dict[str, Any]:
    return {"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}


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


async def _agent_request(app, payload: dict[str, Any], headers: dict[str, str] | None = None):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/v1/frostgate/agent", json=payload, headers=headers or {})


@pytest.mark.asyncio
async def test_agent_endpoint_is_404_when_disabled(settings: Settings) -> None:
    provider = SequenceProvider([])
    app = create_app(settings, http_client=provider)

    response = await _agent_request(app, {"input": "hello"})

    assert response.status_code == 404
    assert provider.calls == []


@pytest.mark.asyncio
async def test_agent_endpoint_runs_read_only_tool_loop(settings: Settings, monkeypatch) -> None:
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    (settings.project_root / "notes.txt").write_text("needle\n", encoding="utf-8")
    settings = replace(settings, agentic_enabled=True)
    provider = SequenceProvider(
        [
            _completion(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "read_file",
                                "arguments": '{"path":"notes.txt"}',
                            },
                        }
                    ],
                }
            ),
            _completion({"role": "assistant", "content": "The file contains a needle."}),
        ]
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Read notes.txt"})

    assert response.status_code == 200
    body = response.json()
    assert body["object"] == "frostgate.agent"
    assert body["status"] == "completed"
    assert body["output"] == "The file contains a needle."
    assert body["steps"] == 2
    assert body["tool_calls"] == 1
    assert body["tools_used"] == {"read_file": 1}
    assert len(provider.calls) == 2
    second_payload = provider.calls[1][1]["json"]
    tool_messages = [m for m in second_payload["messages"] if m["role"] == "tool"]
    assert json.loads(tool_messages[0]["content"])["content"] == "needle\n"

    events = read_events(settings.audit_path, limit=20)
    agent_events = [event for event in events if event["event"] == "agent_request"]
    assert len(agent_events) == 1
    assert agent_events[0]["counts"]["agent_tool_calls"] == 1
    assert "Read notes.txt" not in json.dumps(agent_events[0])


@pytest.mark.asyncio
async def test_agent_endpoint_rejects_non_object_input(settings: Settings) -> None:
    settings = replace(settings, agentic_enabled=True)
    app = create_app(settings, http_client=SequenceProvider([]))

    response = await _agent_request(app, {"input": 123})

    assert response.status_code == 400


@pytest.mark.asyncio
async def test_capabilities_advertise_agentic_mode(settings: Settings) -> None:
    settings = replace(settings, agentic_enabled=True, agentic_max_steps=4)
    app = create_app(settings, http_client=SequenceProvider([]))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/v1/frostgate/capabilities")

    assert response.status_code == 200
    agentic = response.json()["security"]["agentic"]
    assert agentic["enabled"] is True
    assert agentic["mode"] == "read_only"
    assert agentic["tools"] == ["read_file", "list_dir", "search_text"]
    assert agentic["max_steps"] == 4
    assert agentic["write_access"] is False
    assert agentic["command_execution"] is False
    assert agentic["network_access"] is False


@pytest.mark.asyncio
async def test_agent_endpoint_maps_invalid_provider_response_to_502(
    settings: Settings, monkeypatch
) -> None:
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = replace(settings, agentic_enabled=True)
    provider = SequenceProvider([{}])
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "hello"})

    assert response.status_code == 502
