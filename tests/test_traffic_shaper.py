"""Regression tests for Module 12: bounded traffic jitter."""

from __future__ import annotations

import random

import pytest

from frostgate.routing.traffic_shaper import MAX_DELAY_MS, apply_jitter, jitter_delay_ms


def test_delay_is_within_inclusive_bounds() -> None:
    rng = random.Random(1234)
    for _ in range(100):
        delay = jitter_delay_ms(10, 50, rng=rng)
        assert 10 <= delay <= 50


def test_zero_bounds_yield_zero_delay() -> None:
    assert jitter_delay_ms(0, 0) == 0.0


@pytest.mark.parametrize(
    "min_ms,max_ms",
    [(-1, 10), (0, MAX_DELAY_MS + 1), (50, 10)],
)
def test_invalid_bounds_are_rejected(min_ms: int, max_ms: int) -> None:
    with pytest.raises(ValueError):
        jitter_delay_ms(min_ms, max_ms)


@pytest.mark.parametrize("value", [True, 1.5, "10", None])
def test_non_integer_bounds_are_rejected(value: object) -> None:
    with pytest.raises(TypeError):
        jitter_delay_ms(value, 10)  # type: ignore[arg-type]


async def test_apply_jitter_sleeps_and_returns_milliseconds() -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    delay = await apply_jitter(20, 20, sleep=fake_sleep)
    assert delay == 20.0
    assert slept == [0.02]


async def test_zero_delay_does_not_sleep() -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    assert await apply_jitter(0, 0, sleep=fake_sleep) == 0.0
    assert slept == []


class _FakeResponse:
    status_code = 200
    headers = {"content-length": "128"}
    content = b"{}"

    def json(self) -> dict[str, object]:
        return {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 1,
            "model": "test",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop",
                }
            ],
        }


class _FakeProvider:
    def __init__(self) -> None:
        self.calls = 0

    async def post(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls += 1
        return _FakeResponse()


async def test_app_applies_jitter_before_forward_when_enabled(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    import httpx

    from frostgate.app import create_app
    from frostgate.config import Settings

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    base = Settings(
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
        traffic_jitter_enabled=True,
        traffic_jitter_min_ms=10,
        traffic_jitter_max_ms=10,
    )
    calls: list[tuple[int, int]] = []

    async def fake_apply_jitter(min_ms: int, max_ms: int) -> float:
        calls.append((min_ms, max_ms))
        return float(min_ms)

    monkeypatch.setattr("frostgate.app.apply_jitter", fake_apply_jitter)
    provider = _FakeProvider()
    app = create_app(replace(base), http_client=provider)
    app.state.http_client = provider
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"model": "test", "messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 200
    assert provider.calls == 1
    assert calls == [(10, 10)]
