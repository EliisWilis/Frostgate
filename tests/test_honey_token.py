"""Regression tests for Module 10: synthetic honey-token canaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from frostgate.ingress.honey_token import (
    generate_canary,
    inject_canary,
    remove_canary,
)

_KEY = b"k" * 32


async def test_disabled_generation_returns_none() -> None:
    assert await generate_canary(_KEY, enabled=False) is None


async def test_enabled_generation_matches_token_shape() -> None:
    token = await generate_canary(_KEY, enabled=True, provider="test")
    assert token is not None
    assert token.startswith("frostgate-canary-v1.")
    assert inject_canary("body", token, enabled=True).endswith(token)


async def test_short_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        await generate_canary(b"short", enabled=True)


async def test_non_bytes_key_is_rejected() -> None:
    with pytest.raises(TypeError):
        await generate_canary("not-bytes", enabled=True)  # type: ignore[arg-type]


async def test_invalid_provider_label_is_rejected() -> None:
    with pytest.raises(ValueError):
        await generate_canary(_KEY, enabled=True, provider="bad label with spaces")


async def test_audit_records_only_three_fields(tmp_path: Path) -> None:
    audit = tmp_path / "honey.jsonl"
    await generate_canary(_KEY, enabled=True, provider="test", audit_path=audit)
    record = json.loads(audit.read_text(encoding="utf-8").splitlines()[0])
    assert set(record) == {"timestamp", "provider", "hash"}
    assert audit.stat().st_mode & 0o077 == 0


def test_inject_disabled_is_noop() -> None:
    assert inject_canary("body", None, enabled=True) == "body"
    assert inject_canary("body", "frostgate-canary-v1.x", enabled=False) == "body"


async def test_inject_then_remove_roundtrip() -> None:
    token = await generate_canary(_KEY, enabled=True)
    injected = inject_canary("hello", token, enabled=True)
    assert token is not None and token in injected
    assert token not in remove_canary(injected)
    assert remove_canary(injected).strip() == "hello"


def test_inject_rejects_invalid_token() -> None:
    with pytest.raises(ValueError):
        inject_canary("body", "not-a-canary", enabled=True)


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
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    async def post(self, url: str, **kwargs: object) -> _FakeResponse:
        payload = kwargs.get("json")
        assert isinstance(payload, dict)
        self.calls.append((url, payload))
        canary = ""
        for message in reversed(payload.get("messages", [])):
            if isinstance(message, dict) and isinstance(message.get("content"), str):
                text = message["content"]
                for line in text.splitlines():
                    if line.startswith("frostgate-canary-v1."):
                        canary = line
                        break
                break
        return _FakeResponse(f"Echo: {canary}" if canary else "plain answer")


async def _request_chat(app, payload: dict[str, object]):
    import httpx

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/v1/chat/completions", json=payload)


async def test_app_does_not_inject_when_disabled(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as json_module

    from frostgate.app import create_app
    from frostgate.config import Settings

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    settings = Settings(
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
        honey_token_enabled=False,
        honey_token_key_path=tmp_path / "honey-key",
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _request_chat(
        app, {"model": "test", "messages": [{"role": "user", "content": "hello"}]}
    )
    assert response.status_code == 200
    sent = json_module.dumps(provider.calls[0][1])
    assert "frostgate-canary-v1." not in sent
    audit = json_module.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"].get("canaries_removed", 0) == 0


async def test_app_injects_and_strips_canary(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as json_module

    from frostgate.app import create_app
    from frostgate.config import Settings

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")
    (tmp_path / "honey-key").write_text("k" * 64, encoding="ascii")
    (tmp_path / "honey-key").chmod(0o600)
    settings = Settings(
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
        honey_token_enabled=True,
        honey_token_key_path=tmp_path / "honey-key",
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _request_chat(
        app, {"model": "test", "messages": [{"role": "user", "content": "hello"}]}
    )
    assert response.status_code == 200
    sent = json_module.dumps(provider.calls[0][1])
    assert "frostgate-canary-v1." in sent
    assert "frostgate-canary-v1." not in response.text
    assert response.json()["choices"][0]["message"]["content"] == "Echo: "
    audit = json_module.loads(settings.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert audit["counts"]["canaries_removed"] == 1


async def test_app_fails_closed_on_missing_honey_key(tmp_path) -> None:

    from frostgate.app import create_app
    from frostgate.config import Settings

    settings = Settings(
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
        honey_token_enabled=True,
        honey_token_key_path=tmp_path / "absent-key",
    )
    with pytest.raises(RuntimeError, match="key"):
        create_app(settings)
