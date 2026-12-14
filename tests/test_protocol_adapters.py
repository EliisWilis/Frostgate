from __future__ import annotations

import pytest

from frostgate.protocol_adapters import (
    anthropic_to_chat,
    chat_to_anthropic,
    chat_to_anthropic_sse,
    chat_to_gemini,
    gemini_to_chat,
)


def test_anthropic_messages_translation_preserves_system_tools_and_results():
    payload = anthropic_to_chat(
        {
            "model": "claude-test",
            "system": "Be concise",
            "messages": [
                {"role": "user", "content": "Find it"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "tool_use", "id": "call_1", "name": "lookup", "input": {"q": "x"}}
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "call_1", "content": "done"}
                    ],
                },
            ],
            "tools": [
                {"name": "lookup", "description": "Look up", "input_schema": {"type": "object"}}
            ],
        }
    )
    assert payload["messages"][0] == {"role": "system", "content": "Be concise"}
    assert payload["messages"][2]["tool_calls"][0]["function"]["name"] == "lookup"
    assert payload["messages"][3]["role"] == "tool"
    assert payload["tools"][0]["type"] == "function"


def test_anthropic_messages_accepts_system_role_inside_messages():
    payload = anthropic_to_chat(
        {
            "model": "claude-test",
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
                {"role": "system", "content": [{"type": "text", "text": "Gateway preamble"}]},
            ],
        }
    )
    assert payload["messages"][1] == {"role": "system", "content": "Gateway preamble"}


def test_chat_to_anthropic_maps_text_and_tool_use():
    result = chat_to_anthropic(
        {
            "id": "chat_1",
            "choices": [
                {
                    "message": {
                        "content": "Done",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "function": {"name": "lookup", "arguments": '{"q":"x"}'},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4},
        },
        model="claude-test",
    )
    assert result["content"][0] == {"type": "text", "text": "Done"}
    assert result["content"][1]["type"] == "tool_use"
    assert result["content"][1]["input"] == {"q": "x"}
    assert result["stop_reason"] == "tool_use"


def test_gemini_translation_maps_system_and_generation_config():
    result = gemini_to_chat(
        {
            "systemInstruction": {"parts": [{"text": "Be safe"}]},
            "contents": [{"role": "user", "parts": [{"text": "Hello"}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 100},
        }
    )
    assert result["messages"] == [
        {"role": "system", "content": "Be safe"},
        {"role": "user", "content": "Hello"},
    ]
    assert result["max_tokens"] == 100
    assert chat_to_gemini({"choices": [{"message": {"content": "Hi"}}]})["candidates"][0][
        "content"
    ]["parts"] == [{"text": "Hi"}]


def test_gemini_function_call_and_response_round_trip():
    translated = gemini_to_chat(
        {
            "contents": [
                {
                    "role": "model",
                    "parts": [{"functionCall": {"name": "lookup", "args": {"q": "x"}}}],
                },
                {
                    "role": "user",
                    "parts": [{"functionResponse": {"name": "lookup", "response": {"ok": True}}}],
                },
            ]
        }
    )
    call_id = translated["messages"][0]["tool_calls"][0]["id"]
    assert translated["messages"][1] == {
        "role": "tool",
        "tool_call_id": call_id,
        "content": '{"ok":true}',
    }

    gemini = chat_to_gemini(
        {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {
                                "id": call_id,
                                "function": {"name": "lookup", "arguments": '{"q":"x"}'},
                            }
                        ]
                    },
                    "finish_reason": "tool_calls",
                }
            ]
        }
    )
    assert gemini["candidates"][0]["content"]["parts"] == [
        {"functionCall": {"name": "lookup", "args": {"q": "x"}}}
    ]
    assert gemini["candidates"][0]["finishReason"] == "STOP"


@pytest.mark.parametrize(
    ("finish_reason", "expected"), [("length", "MAX_TOKENS"), ("content_filter", "SAFETY")]
)
def test_chat_to_gemini_preserves_finish_reason(finish_reason, expected):
    response = chat_to_gemini(
        {"choices": [{"message": {"content": "partial"}, "finish_reason": finish_reason}]}
    )
    assert response["candidates"][0]["finishReason"] == expected


def test_gemini_adapter_rejects_unmapped_multimodal_parts():
    with pytest.raises(ValueError, match="not supported"):
        gemini_to_chat(
            {
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"inlineData": {"mimeType": "image/png", "data": "abc"}}],
                    }
                ]
            }
        )


def _sse_events(raw: bytes) -> list[tuple[str, dict]]:
    import json

    events: list[tuple[str, dict]] = []
    for chunk in raw.decode("utf-8").split("\n\n"):
        if not chunk.strip():
            continue
        name = ""
        data = ""
        for line in chunk.splitlines():
            if line.startswith("event: "):
                name = line[len("event: ") :]
            elif line.startswith("data: "):
                data = line[len("data: ") :]
        events.append((name, json.loads(data)))
    return events


def test_anthropic_sse_streams_tool_input_as_json_delta():
    # Anthropic clients rebuild tool arguments only from input_json_delta.
    # Sending the full input inside content_block_start leaves it empty.
    response = {
        "id": "chatcmpl-1",
        "model": "gpt-test",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "Read",
                                "arguments": '{"file_path":"/tmp/note.txt"}',
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }
    events = _sse_events(chat_to_anthropic_sse(response, model="claude-test"))
    start = next(data for name, data in events if name == "content_block_start")
    assert start["content_block"]["type"] == "tool_use"
    assert start["content_block"]["input"] == {}
    deltas = [
        data["delta"]
        for name, data in events
        if name == "content_block_delta" and data["delta"]["type"] == "input_json_delta"
    ]
    assert deltas == [{"type": "input_json_delta", "partial_json": '{"file_path":"/tmp/note.txt"}'}]


def test_anthropic_sse_text_block_starts_empty():
    response = {
        "id": "chatcmpl-2",
        "model": "gpt-test",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "hello"},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
    }
    events = _sse_events(chat_to_anthropic_sse(response, model="claude-test"))
    start = next(data for name, data in events if name == "content_block_start")
    assert start["content_block"] == {"type": "text", "text": ""}
    delta = next(data["delta"] for name, data in events if name == "content_block_delta")
    assert delta == {"type": "text_delta", "text": "hello"}


def test_gemini_function_declarations_are_forwarded_as_chat_tools():
    # Without this mapping the model never sees the tool schema and invents its
    # own text encoding instead of calling a function.
    schema = {
        "type": "object",
        "properties": {"file_path": {"type": "string"}},
        "required": ["file_path"],
    }
    payload = gemini_to_chat(
        {
            "contents": [{"role": "user", "parts": [{"text": "read the file"}]}],
            "tools": [
                {
                    "functionDeclarations": [
                        {
                            "name": "read_file",
                            "description": "Read a file",
                            # Gemini CLI sends standard JSON Schema under
                            # parametersJsonSchema, not Gemini's parameters field.
                            "parametersJsonSchema": schema,
                        }
                    ]
                }
            ],
        }
    )
    assert payload["tools"] == [
        {
            "type": "function",
            "function": {"name": "read_file", "description": "Read a file", "parameters": schema},
        }
    ]
