"""Regression tests for Module 13: optional loopback summarizer helper."""

from __future__ import annotations

from typing import Any

from frostgate.routing.hybrid_splitter import summarize_locally


class _Response:
    def __init__(self, status_code: int, body: dict[str, Any]) -> None:
        self.status_code = status_code
        self._body = body

    def json(self) -> dict[str, Any]:
        return self._body


class _Client:
    def __init__(self, response: _Response) -> None:
        self._response = response
        self.calls: list[str] = []

    async def post(self, url: str, **_kwargs: Any) -> _Response:
        self.calls.append(url)
        return self._response


async def test_disabled_returns_none() -> None:
    client = _Client(_Response(200, {"response": "summary"}))
    assert await summarize_locally("text", enabled=False, client=client) is None
    assert client.calls == []


async def test_empty_text_returns_none() -> None:
    client = _Client(_Response(200, {"response": "summary"}))
    assert await summarize_locally("   ", enabled=True, client=client) is None


async def test_successful_summary_is_returned() -> None:
    client = _Client(_Response(200, {"response": "short summary"}))
    assert await summarize_locally("some text", enabled=True, client=client) == "short summary"
    assert client.calls == ["http://127.0.0.1:11434/api/generate"]


async def test_non_2xx_returns_none() -> None:
    client = _Client(_Response(500, {"response": "ignored"}))
    assert await summarize_locally("some text", enabled=True, client=client) is None


async def test_empty_summary_returns_none() -> None:
    client = _Client(_Response(200, {"response": "   "}))
    assert await summarize_locally("some text", enabled=True, client=client) is None


async def test_oversized_input_returns_none() -> None:
    client = _Client(_Response(200, {"response": "summary"}))
    assert await summarize_locally("x" * 100_001, enabled=True, client=client) is None


async def test_invalid_model_returns_none() -> None:
    client = _Client(_Response(200, {"response": "summary"}))
    assert await summarize_locally("text", enabled=True, model="bad\nmodel", client=client) is None


class _CaptureClient:
    def __init__(self) -> None:
        self.payload: dict[str, Any] | None = None

    async def post(self, url: str, **kwargs: Any) -> _Response:
        payload = kwargs.get("json")
        assert isinstance(payload, dict)
        self.payload = payload
        return _Response(200, {"response": "summary"})


async def test_payload_bounds_context_and_output_for_small_memory() -> None:
    client = _CaptureClient()
    assert await summarize_locally("some text", enabled=True, client=client) == "summary"
    assert client.payload is not None
    assert client.payload["options"] == {"num_ctx": 2048, "num_predict": 256}
    assert client.payload["keep_alive"] == "30s"


async def test_num_ctx_is_configurable_within_range() -> None:
    client = _CaptureClient()
    assert (
        await summarize_locally("some text", enabled=True, num_ctx=8192, client=client) == "summary"
    )
    assert client.payload is not None
    assert client.payload["options"]["num_ctx"] == 8192


async def test_out_of_range_num_ctx_returns_none_without_request() -> None:
    client = _Client(_Response(200, {"response": "summary"}))
    assert await summarize_locally("some text", enabled=True, num_ctx=128, client=client) is None
    assert client.calls == []
