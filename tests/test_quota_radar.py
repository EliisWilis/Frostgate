"""Regression tests for Module 14: caller-observed provider availability helper."""

from __future__ import annotations

import httpx
import pytest

from frostgate.routing.quota_radar import (
    ProviderRadar,
    choose_available,
    observed_providers,
    record_result,
)


def test_unseen_provider_is_unavailable() -> None:
    assert choose_available(["never-seen-provider"]) is None


def test_lowest_latency_available_provider_is_chosen() -> None:
    record_result("radar-fast", 200, 10.0)
    record_result("radar-slow", 200, 100.0)
    assert choose_available(["radar-slow", "radar-fast"]) == "radar-fast"


def test_failed_provider_is_skipped() -> None:
    record_result("radar-ok", 200, 10.0)
    record_result("radar-down", 503, 5.0)
    assert choose_available(["radar-down", "radar-ok"]) == "radar-ok"


def test_recovery_after_success() -> None:
    record_result("radar-recovers", 500, 20.0)
    assert choose_available(["radar-recovers"]) is None
    record_result("radar-recovers", 200, 20.0)
    assert choose_available(["radar-recovers"]) == "radar-recovers"


def test_invalid_results_are_rejected() -> None:
    assert record_result("", 200, 1.0) is False
    assert record_result("radar-bad-status", 999, 1.0) is False
    assert record_result("radar-bad-latency", 200, float("nan")) is False
    assert record_result("radar-bool", True, 1.0) is False  # type: ignore[arg-type]


def test_string_sequence_is_rejected() -> None:
    assert choose_available("radar-fast") is None


def test_observed_providers_snapshot_is_read_only() -> None:
    record_result("radar-snap-ok", 200, 10.0)
    record_result("radar-snap-down", 503, 5.0)
    snapshot = observed_providers()
    assert ("radar-snap-ok", True, 10.0) in snapshot
    assert ("radar-snap-down", False, 5.0) in snapshot
    assert all(
        isinstance(name, str) and isinstance(available, bool) and isinstance(latency, float)
        for name, available, latency in snapshot
    )
    sorted_names = [name for name, _a, _l in snapshot]
    assert sorted_names == sorted(sorted_names)


def test_provider_radar_instances_are_isolated() -> None:
    first = ProviderRadar()
    second = ProviderRadar()
    assert first.record_result("app-one-provider", 200, 12.0)
    assert first.choose_available(["app-one-provider"]) == "app-one-provider"
    assert second.choose_available(["app-one-provider"]) is None
    assert second.observed_providers() == ()

    assert second.record_result("app-two-provider", 200, 7.0)
    first.clear()
    assert first.observed_providers() == ()
    assert second.choose_available(["app-two-provider"]) == "app-two-provider"


class _FakeResponse:
    status_code = 200
    headers = {"content-length": "128"}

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
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code
        self.calls = 0

    async def post(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls += 1
        if self.status_code != 200:
            raise RuntimeError("simulated provider failure")
        return _FakeResponse()


async def _chat(app, payload: dict[str, object]):
    import httpx

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/v1/chat/completions", json=payload)


async def test_capabilities_show_successful_provider_observation(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:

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
    )
    provider = _FakeProvider()
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app, {"model": "test", "messages": [{"role": "user", "content": "hello"}]}
    )
    assert response.status_code == 200
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cap = await client.get("/v1/frostgate/capabilities")
    body = cap.json()
    providers = body["security"]["quota_radar"]["providers"]
    assert {"provider": "groq", "available": True} in [
        {"provider": p["provider"], "available": p["available"]} for p in providers
    ]


async def test_capabilities_radar_isolated_between_apps(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from frostgate.app import create_app
    from frostgate.config import Settings

    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "groq-test-key")

    def settings_for(path):
        path.mkdir()
        return Settings(
            config_path=path / "config.yaml",
            project_root=path,
            provider="groq",
            model="test",
            allowed_domains=(),
            privacyignore_rules=(),
            max_request_bytes=16_384,
            max_response_bytes=1_000_000,
            audit_path=path / "audit.jsonl",
            token_path=path / "token",
            require_local_auth=False,
            key_source="env",
            registry_checks=False,
            local_scan_enabled=False,
            custom_provider_urls=(),
            custom_models_urls=(),
            custom_responses_urls=(),
        )

    first_app = create_app(settings_for(tmp_path / "first"), http_client=_FakeProvider())
    first_app.state.http_client = _FakeProvider()
    response = await _chat(
        first_app, {"model": "test", "messages": [{"role": "user", "content": "hello"}]}
    )
    assert response.status_code == 200

    second_app = create_app(settings_for(tmp_path / "second"), http_client=_FakeProvider())
    second_app.state.http_client = _FakeProvider()
    transport = httpx.ASGITransport(app=second_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cap = await client.get("/v1/frostgate/capabilities")
    assert cap.status_code == 200
    assert cap.json()["security"]["quota_radar"]["providers"] == []


async def test_capabilities_show_failed_provider_observation(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:

    import httpx as httpx_module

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
    )
    provider = _FakeProvider(status_code=500)
    app = create_app(settings, http_client=provider)
    app.state.http_client = provider
    response = await _chat(
        app, {"model": "test", "messages": [{"role": "user", "content": "hello"}]}
    )
    assert response.status_code == 502
    transport = httpx_module.ASGITransport(app=app)
    async with httpx_module.AsyncClient(transport=transport, base_url="http://test") as client:
        cap = await client.get("/v1/frostgate/capabilities")
    body = cap.json()
    providers = body["security"]["quota_radar"]["providers"]
    assert {"provider": "groq", "available": False} in [
        {"provider": p["provider"], "available": p["available"]} for p in providers
    ]
