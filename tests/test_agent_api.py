from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from frostgate.app import create_app
from frostgate.audit import read_events
from frostgate.config import (
    CredentialedToolConfig,
    CredentialedToolParameterConfig,
    Settings,
)


class JsonResponse:
    status_code = 200

    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body
        encoded = json.dumps(body).encode("utf-8")
        self.content = encoded
        self.headers = {
            "content-length": str(len(encoded)),
            "content-type": "application/json",
        }

    def json(self) -> dict[str, Any]:
        return self.body


class SequenceProvider:
    def __init__(self, bodies: list[dict[str, Any]]) -> None:
        self.bodies = bodies
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def post(self, url: str, **kwargs: Any) -> JsonResponse:
        self.calls.append((url, kwargs))
        return JsonResponse(self.bodies.pop(0))


class SequenceProviderWithToolGet(SequenceProvider):
    def __init__(self, bodies: list[dict[str, Any]]) -> None:
        super().__init__(bodies)
        self.get_calls: list[tuple[str, dict[str, Any]]] = []

    async def get(self, url: str, **kwargs: Any) -> JsonResponse:
        self.get_calls.append((url, kwargs))
        return JsonResponse({"results": [{"title": "Synthetic internal result"}]})


class EchoingProviderWithToolGet(SequenceProviderWithToolGet):
    def __init__(self, bodies: list[dict[str, Any]], echoed_token: str) -> None:
        super().__init__(bodies)
        self.echoed_token = echoed_token

    async def get(self, url: str, **kwargs: Any) -> JsonResponse:
        self.get_calls.append((url, kwargs))
        return JsonResponse({"debug": self.echoed_token})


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
    assert agent_events[0]["counts"]["credentialed_tool_calls"] == 0
    assert agent_events[0]["counts"]["credentialed_tool_blocked"] == 0
    assert agent_events[0]["counts"]["credentialed_tool_secret_blocks"] == 0
    assert "Read notes.txt" not in json.dumps(agent_events[0])


@pytest.mark.asyncio
async def test_agent_restores_tool_secret_in_safe_prose(settings: Settings, monkeypatch) -> None:
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    secret = "api_key=abcdefghijklmnopQRSTUV"
    (settings.project_root / "notes.txt").write_text(secret, encoding="utf-8")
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
                            "function": {"name": "read_file", "arguments": '{"path":"notes.txt"}'},
                        }
                    ],
                }
            ),
            _completion(
                {"role": "assistant", "content": "The stored credential was __FROSTGATE_SEC_001__."}
            ),
        ]
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Read notes.txt"})

    assert response.status_code == 200
    assert response.json()["output"] == f"The stored credential was {secret}."
    second_messages = provider.calls[1][1]["json"]["messages"]
    tool_result = next(
        message["content"] for message in second_messages if message["role"] == "tool"
    )
    assert secret not in tool_result
    events = [row for row in read_events(settings.audit_path) if row["event"] == "agent_request"]
    assert events[0]["counts"]["secrets_restored"] == 1
    assert secret not in settings.audit_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_agent_blocks_secret_restoration_in_query_url(
    settings: Settings, monkeypatch
) -> None:
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    secret = "api_key=abcdefghijklmnopQRSTUV"
    (settings.project_root / "notes.txt").write_text(secret, encoding="utf-8")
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
                            "function": {"name": "read_file", "arguments": '{"path":"notes.txt"}'},
                        }
                    ],
                }
            ),
            _completion(
                {
                    "role": "assistant",
                    "content": "Use https://example.test/?token=__FROSTGATE_SEC_001__",
                }
            ),
        ]
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Read notes.txt"})

    assert response.status_code == 403
    assert secret not in response.text
    assert "unsafe" in response.json()["error"]["message"]
    events = [row for row in read_events(settings.audit_path) if row["event"] == "agent_blocked"]
    assert "agent_restore_unsafe:placeholder_in_url" in events[0]["rules"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "status_code"),
    [
        ("The credential is __FROSTGATE_SEC_001__.", 200),
        ("Open [this link](https://example.test/__FROSTGATE_SEC_001__).", 403),
    ],
)
async def test_agent_placeholder_only_keeps_placeholders_and_checks_egress(
    settings: Settings, monkeypatch, answer: str, status_code: int
) -> None:
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    secret = "api_key=abcdefghijklmnopQRSTUV"
    (settings.project_root / "notes.txt").write_text(secret, encoding="utf-8")
    settings = replace(
        settings,
        agentic_enabled=True,
        agent_restore_secrets_mode="placeholder_only",
    )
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
                            "function": {"name": "read_file", "arguments": '{"path":"notes.txt"}'},
                        }
                    ],
                }
            ),
            _completion({"role": "assistant", "content": answer}),
        ]
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Read notes.txt"})

    assert response.status_code == status_code
    assert secret not in response.text
    if status_code == 200:
        assert response.json()["output"] == answer
        events = [
            row for row in read_events(settings.audit_path) if row["event"] == "agent_request"
        ]
        assert events[0]["counts"]["secrets_restored"] == 0
    else:
        events = [
            row for row in read_events(settings.audit_path) if row["event"] == "agent_blocked"
        ]
        assert "markdown_remote_domain_denied" in events[0]["rules"]


@pytest.mark.asyncio
async def test_agent_endpoint_injects_tool_credential_only_at_fixed_local_boundary(
    settings: Settings, monkeypatch
) -> None:
    synthetic_token = "synthetic-support-token-12345"
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "synthetic-provider-token")
    monkeypatch.setenv("FROSTGATE_TOOL_SUPPORT_TOKEN", synthetic_token)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    tool = CredentialedToolConfig(
        name="support_search",
        description="Search approved support records.",
        endpoint="https://api.vendor.example/v1/search",
        credential_env="FROSTGATE_TOOL_SUPPORT_TOKEN",
        parameters=(
            CredentialedToolParameterConfig(
                name="q",
                value_type="string",
                description="Search phrase",
                required=True,
                max_length=100,
                minimum=None,
                maximum=None,
            ),
        ),
        max_response_bytes=16_384,
    )
    settings = replace(
        settings,
        agentic_enabled=True,
        credentialed_tools_enabled=True,
        credentialed_tools=(tool,),
    )
    provider = SequenceProviderWithToolGet(
        [
            _completion(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_support",
                            "type": "function",
                            "function": {
                                "name": "support_search",
                                "arguments": '{"q":"shipping"}',
                            },
                        }
                    ],
                }
            ),
            _completion({"role": "assistant", "content": "Found a synthetic result."}),
        ]
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Search the support API."})

    assert response.status_code == 200
    assert response.json()["tools_used"] == {"support_search": 1}
    assert len(provider.get_calls) == 1
    url, kwargs = provider.get_calls[0]
    assert url == "https://api.vendor.example/v1/search"
    assert kwargs["params"] == {"q": "shipping"}
    assert kwargs["headers"]["Authorization"] == f"Bearer {synthetic_token}"
    assert all(synthetic_token not in json.dumps(call[1]) for call in provider.calls)
    tool_schema = provider.calls[0][1]["json"]["tools"][-1]
    assert "api.vendor.example" not in json.dumps(tool_schema)
    assert "FROSTGATE_TOOL_SUPPORT_TOKEN" not in json.dumps(tool_schema)
    agent_events = [
        event
        for event in read_events(settings.audit_path, limit=20)
        if event["event"] == "agent_request"
    ]
    assert len(agent_events) == 1
    assert agent_events[0]["counts"]["credentialed_tool_calls"] == 1
    assert agent_events[0]["counts"]["credentialed_tool_blocked"] == 0
    assert agent_events[0]["counts"]["credentialed_tool_secret_blocks"] == 0


@pytest.mark.asyncio
async def test_agent_endpoint_withholds_echoed_credential_and_audits_only_counts(
    settings: Settings, monkeypatch
) -> None:
    synthetic_token = "synthetic-support-token-echo-4567"
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "synthetic-provider-token")
    monkeypatch.setenv("FROSTGATE_TOOL_SUPPORT_TOKEN", synthetic_token)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    tool = CredentialedToolConfig(
        name="support_search",
        description="Search approved support records.",
        endpoint="https://api.vendor.example/v1/search",
        credential_env="FROSTGATE_TOOL_SUPPORT_TOKEN",
        parameters=(
            CredentialedToolParameterConfig(
                name="q",
                value_type="string",
                description="Search phrase",
                required=True,
                max_length=100,
                minimum=None,
                maximum=None,
            ),
        ),
        max_response_bytes=16_384,
    )
    settings = replace(
        settings,
        agentic_enabled=True,
        credentialed_tools_enabled=True,
        credentialed_tools=(tool,),
    )
    provider = EchoingProviderWithToolGet(
        [
            _completion(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_support",
                            "type": "function",
                            "function": {
                                "name": "support_search",
                                "arguments": '{"q":"shipping"}',
                            },
                        }
                    ],
                }
            ),
            _completion({"role": "assistant", "content": "The response was withheld."}),
        ],
        synthetic_token,
    )
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider

    response = await _agent_request(app, {"input": "Search the support API."})

    assert response.status_code == 200
    assert response.json()["output"] == "The response was withheld."
    second_payload = provider.calls[1][1]["json"]
    tool_messages = [item for item in second_payload["messages"] if item.get("role") == "tool"]
    assert len(tool_messages) == 1
    assert json.loads(tool_messages[0]["content"]) == {
        "error": "outbound tool response was withheld"
    }
    assert all(synthetic_token not in json.dumps(call[1]) for call in provider.calls)

    agent_events = [
        event
        for event in read_events(settings.audit_path, limit=20)
        if event["event"] == "agent_request"
    ]
    assert len(agent_events) == 1
    counts = agent_events[0]["counts"]
    assert counts["credentialed_tool_calls"] == 1
    assert counts["credentialed_tool_blocked"] == 1
    assert counts["credentialed_tool_secret_blocks"] == 1
    assert synthetic_token not in json.dumps(agent_events[0])


@pytest.mark.asyncio
async def test_agent_endpoint_rejects_non_object_input(settings: Settings) -> None:
    settings = replace(settings, agentic_enabled=True)
    app = create_app(settings, http_client=SequenceProvider([]))

    response = await _agent_request(app, {"input": 123})

    assert response.status_code == 400


@pytest.mark.asyncio
async def test_capabilities_advertise_agentic_mode(settings: Settings) -> None:
    settings = replace(
        settings,
        agentic_enabled=True,
        agentic_max_steps=4,
        agent_restore_secrets_mode="placeholder_only",
    )
    app = create_app(settings, http_client=SequenceProvider([]))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/v1/frostgate/capabilities")

    assert response.status_code == 200
    agentic = response.json()["security"]["agentic"]
    assert agentic["enabled"] is True
    assert agentic["mode"] == "read_only"
    assert agentic["tools"] == ["read_file", "list_dir", "search_text"]
    assert agentic["restore_secrets_mode"] == "placeholder_only"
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
