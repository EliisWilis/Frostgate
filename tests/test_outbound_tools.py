from __future__ import annotations

import base64
import json
import socket
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from frostgate.agent.loop import run_agent_loop
from frostgate.agent.outbound_tools import credentialed_tool_specs, execute_credentialed_tool
from frostgate.agent.tools import ToolError
from frostgate.config import CredentialedToolConfig, CredentialedToolParameterConfig

_SECRET = "synthetic-tool-token-9f17"


def _tool() -> CredentialedToolConfig:
    return CredentialedToolConfig(
        name="docs_search",
        description="Search the approved documentation service.",
        endpoint="https://api.vendor.example/v1/search",
        credential_env="FROSTGATE_TOOL_DOCS_TOKEN",
        parameters=(
            CredentialedToolParameterConfig(
                name="q",
                value_type="string",
                description="Search query",
                required=True,
                max_length=100,
                minimum=None,
                maximum=None,
            ),
        ),
        max_response_bytes=16_384,
    )


def _mock_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def public_records(*_args: Any, **_kwargs: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", public_records)


def _completion(message: dict[str, Any]) -> dict[str, Any]:
    return {"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}


def _call() -> dict[str, Any]:
    return {
        "id": "call_search",
        "type": "function",
        "function": {"name": "docs_search", "arguments": json.dumps({"q": "privacy"})},
    }


def test_model_visible_schema_does_not_disclose_destination_or_credential_env() -> None:
    rendered = json.dumps(credentialed_tool_specs((_tool(),)))
    assert "api.vendor.example" not in rendered
    assert "FROSTGATE_TOOL_DOCS_TOKEN" not in rendered
    assert "docs_search" in rendered
    assert "q" in rendered


@pytest.mark.asyncio
async def test_fixed_get_injects_token_locally_and_returns_bounded_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_public_dns(monkeypatch)
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)
    received: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        received.append(request)
        return httpx.Response(
            200,
            json={"results": [{"title": "Synthetic result"}]},
            headers={"content-type": "application/json"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await execute_credentialed_tool(
            "docs_search", {"q": "privacy"}, configured=(_tool(),), client=client
        )

    assert result == {"results": [{"title": "Synthetic result"}]}
    assert len(received) == 1
    request = received[0]
    assert request.method == "GET"
    assert request.url == "https://api.vendor.example/v1/search?q=privacy"
    assert request.headers["authorization"] == f"Bearer {_SECRET}"
    assert _SECRET not in json.dumps(result)


@pytest.mark.asyncio
async def test_model_cannot_select_destination_or_add_unregistered_query_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_public_dns(monkeypatch)
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)
    requests = 0

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"results": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ToolError):
            await execute_credentialed_tool(
                "docs_search",
                {"q": "privacy", "url": "https://attacker.example/"},
                configured=(_tool(),),
                client=client,
            )

    assert requests == 0


@pytest.mark.asyncio
async def test_non_public_dns_answer_is_blocked_before_http_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    requests = 0

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"results": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ToolError):
            await execute_credentialed_tool(
                "docs_search", {"q": "privacy"}, configured=(_tool(),), client=client
            )

    assert requests == 0


@pytest.mark.asyncio
async def test_response_echoing_raw_credential_is_withheld(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_public_dns(monkeypatch)
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"debug": {"authorization": _SECRET}},
            headers={"content-type": "application/json"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ToolError, match="response was refused"):
            await execute_credentialed_tool(
                "docs_search", {"q": "privacy"}, configured=(_tool(),), client=client
            )


@pytest.mark.parametrize(
    "encoded",
    [
        base64.b64encode(_SECRET.encode()).decode(),
        _SECRET.encode().hex(),
        quote(_SECRET, safe=""),
    ],
)
@pytest.mark.asyncio
async def test_response_with_common_encoded_credential_is_withheld(
    monkeypatch: pytest.MonkeyPatch, encoded: str
) -> None:
    _mock_public_dns(monkeypatch)
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"debug": encoded},
            headers={"content-type": "application/json"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ToolError, match="response was refused"):
            await execute_credentialed_tool(
                "docs_search", {"q": "privacy"}, configured=(_tool(),), client=client
            )


@pytest.mark.asyncio
async def test_agent_loop_keeps_credential_out_of_model_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_public_dns(monkeypatch)
    monkeypatch.setenv("FROSTGATE_TOOL_DOCS_TOKEN", _SECRET)
    requests: list[httpx.Request] = []
    model_payloads: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={"results": [{"title": "Synthetic result"}]},
            headers={"content-type": "application/json"},
        )

    replies = [
        _completion({"role": "assistant", "content": None, "tool_calls": [_call()]}),
        _completion({"role": "assistant", "content": "Found one synthetic result."}),
    ]

    async def chat_fn(payload: dict[str, Any]) -> dict[str, Any]:
        model_payloads.append(payload)
        return replies.pop(0)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_agent_loop(
            chat_fn,
            model="synthetic-model",
            user_input="Search documentation for privacy.",
            root=tmp_path,
            privacy_patterns=(),
            max_steps=3,
            max_file_bytes=200_000,
            outbound_tools=(_tool(),),
            http_client=client,
        )

    assert result.text == "Found one synthetic result."
    assert result.tools_used == {"docs_search": 1}
    assert len(requests) == 1
    assert requests[0].headers["authorization"] == f"Bearer {_SECRET}"
    assert all(_SECRET not in json.dumps(payload) for payload in model_payloads)
    assert "api.vendor.example" not in json.dumps(model_payloads[0]["tools"])
    tool_messages = [
        item
        for item in model_payloads[1]["messages"]
        if isinstance(item, dict) and item.get("role") == "tool"
    ]
    assert len(tool_messages) == 1
    assert json.loads(tool_messages[0]["content"]) == {"results": [{"title": "Synthetic result"}]}
