from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from frostgate.agent.loop import run_agent_loop
from frostgate.ingress.secret_redactor import SessionVault
from frostgate.routing.privacy_router import ProviderRequestError


def _completion(message: dict[str, Any]) -> dict[str, Any]:
    return {"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}


def _tool_call(name: str, arguments: str, call_id: str = "call_1") -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


@pytest.mark.asyncio
async def test_agent_loop_executes_read_only_tool_and_returns_answer(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("alpha needle\n", encoding="utf-8")
    payloads: list[dict[str, Any]] = []
    responses = [
        _completion(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [_tool_call("read_file", '{"path":"notes.txt"}')],
            }
        ),
        _completion({"role": "assistant", "content": "The file contains a needle."}),
    ]

    async def chat_fn(payload: dict[str, Any]) -> dict[str, Any]:
        payloads.append(payload)
        return responses.pop(0)

    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="What is in notes.txt?",
        root=tmp_path,
        privacy_patterns=(".env",),
        max_steps=4,
        max_file_bytes=200_000,
    )

    assert result.status == "completed"
    assert result.text == "The file contains a needle."
    assert result.steps == 2
    assert result.tool_calls == 1
    assert result.blocked_tools == 0
    assert result.tools_used == {"read_file": 1}
    assert payloads[0]["tools"]
    second_messages = payloads[1]["messages"]
    tool_messages = [message for message in second_messages if message["role"] == "tool"]
    assert len(tool_messages) == 1
    assert json.loads(tool_messages[0]["content"])["content"] == "alpha needle\n"


@pytest.mark.asyncio
async def test_agent_loop_redacts_tool_output_into_shared_run_vault(tmp_path: Path) -> None:
    secret = "api_key=abcdef0123456789SECRET"
    (tmp_path / "notes.txt").write_text(secret, encoding="utf-8")
    payloads: list[dict[str, Any]] = []

    async def chat_fn(payload: dict[str, Any]) -> dict[str, Any]:
        payloads.append(payload)
        if len(payloads) == 1:
            return _completion(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [_tool_call("read_file", '{"path":"notes.txt"}')],
                }
            )
        return _completion({"role": "assistant", "content": "Found a protected value."})

    vault = SessionVault()
    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="Read notes.txt",
        root=tmp_path,
        privacy_patterns=(),
        max_steps=2,
        max_file_bytes=200_000,
        shared_vault=vault,
    )

    tool_messages = [message for message in payloads[1]["messages"] if message["role"] == "tool"]
    tool_content = json.loads(tool_messages[0]["content"])["content"]
    assert secret not in tool_content
    assert "__FROSTGATE_SEC_001__" in tool_content
    assert vault.resolve("__FROSTGATE_SEC_001__").endswith("abcdef0123456789SECRET")
    assert result.status == "completed"


@pytest.mark.asyncio
async def test_agent_loop_stops_at_max_steps(tmp_path: Path) -> None:
    calls = 0

    async def chat_fn(_payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return _completion(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", '{"path":"."}', f"call_{calls}")],
            }
        )

    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="List files forever",
        root=tmp_path,
        privacy_patterns=(),
        max_steps=2,
        max_file_bytes=200_000,
    )

    assert result.status == "max_steps"
    assert result.steps == 2
    assert result.tool_calls == 2
    assert calls == 2


@pytest.mark.asyncio
async def test_agent_loop_surfaces_blocked_tool_to_model(tmp_path: Path) -> None:
    captured: list[dict[str, Any]] = []
    responses = [
        _completion(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [_tool_call("shell", '{"command":"id"}')],
            }
        ),
        _completion({"role": "assistant", "content": "I cannot run commands."}),
    ]

    async def chat_fn(payload: dict[str, Any]) -> dict[str, Any]:
        captured.append(payload)
        return responses.pop(0)

    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="Run id",
        root=tmp_path,
        privacy_patterns=(),
        max_steps=3,
        max_file_bytes=200_000,
    )

    assert result.blocked_tools == 1
    assert result.tool_calls == 1
    assert result.tools_used == {}
    tool_message = [m for m in captured[1]["messages"] if m["role"] == "tool"][0]
    assert "error" in json.loads(tool_message["content"])


@pytest.mark.asyncio
async def test_agent_loop_blocks_path_traversal(tmp_path: Path) -> None:
    responses = [
        _completion(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [_tool_call("read_file", '{"path":"../../etc/passwd"}')],
            }
        ),
        _completion({"role": "assistant", "content": "Refused."}),
    ]

    async def chat_fn(_payload: dict[str, Any]) -> dict[str, Any]:
        return responses.pop(0)

    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="Read passwd",
        root=tmp_path,
        privacy_patterns=(),
        max_steps=3,
        max_file_bytes=200_000,
    )

    assert result.blocked_tools == 1
    assert result.status == "completed"


@pytest.mark.asyncio
async def test_agent_loop_validates_bounds(tmp_path: Path) -> None:
    async def chat_fn(_payload: dict[str, Any]) -> dict[str, Any]:
        return _completion({"role": "assistant", "content": "unused"})

    with pytest.raises(ValueError):
        await run_agent_loop(
            chat_fn,
            model="m",
            user_input="",
            root=tmp_path,
            privacy_patterns=(),
            max_steps=2,
            max_file_bytes=200_000,
        )
    with pytest.raises(ValueError):
        await run_agent_loop(
            chat_fn,
            model="m",
            user_input="hello",
            root=tmp_path,
            privacy_patterns=(),
            max_steps=0,
            max_file_bytes=200_000,
        )


@pytest.mark.asyncio
async def test_agent_loop_respects_chat_message_budget(tmp_path: Path) -> None:
    payloads: list[dict[str, Any]] = []

    async def chat_fn(payload: dict[str, Any]) -> dict[str, Any]:
        payloads.append(payload)
        calls = [
            _tool_call("list_dir", '{"path":"."}', f"call_{len(payloads)}_{index}")
            for index in range(8)
        ]
        return _completion({"role": "assistant", "content": "", "tool_calls": calls})

    result = await run_agent_loop(
        chat_fn,
        model="test-model",
        user_input="List files",
        root=tmp_path,
        privacy_patterns=(),
        max_steps=32,
        max_file_bytes=200_000,
    )

    assert result.status == "context_budget"
    assert result.steps < 32
    assert all(len(payload["messages"]) <= 90 for payload in payloads)


@pytest.mark.asyncio
async def test_agent_loop_classifies_invalid_provider_response(tmp_path: Path) -> None:
    async def chat_fn(_payload: dict[str, Any]) -> dict[str, Any]:
        return {}

    with pytest.raises(ProviderRequestError):
        await run_agent_loop(
            chat_fn,
            model="m",
            user_input="hello",
            root=tmp_path,
            privacy_patterns=(),
            max_steps=2,
            max_file_bytes=200_000,
        )
