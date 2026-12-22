from __future__ import annotations

import io
import json
import os
import sqlite3
from pathlib import Path

import httpx
import pytest

from frostgate.agent_catalog import (
    AGENT_LABELS,
    AgentCatalogError,
    AgentModelError,
    api_model_rows,
    build_snapshot,
    discover_agents,
    discover_kilo,
    discover_opencode,
    load_snapshot,
    parse_kilo_verbose_models,
    read_snapshot,
    resolve_agent_model,
    sync_pickers,
    write_snapshot,
)

SECRET = "sk-agent-test-secret-0123456789"


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _home(tmp_path: Path) -> Path:
    return tmp_path


def _opencode_home(tmp_path: Path, *, jsonc: bool = False) -> Path:
    home = _home(tmp_path)
    cfg = home / ".config" / "opencode"
    cfg.mkdir(parents=True, exist_ok=True)
    data = {
        "provider": {
            "coarena": {
                "name": "Coarena",
                "options": {"baseURL": "https://coarena.ai/api/v1", "apiKey": SECRET},
                "models": {"deepseek-v4-1-flash-1017": {"name": "DeepSeek"}},
            },
            "groq": {
                "name": "Groq",
                "options": {"apiKey": SECRET},
                "models": {},
            },
        },
        "providers": {
            "frostgate": {
                "name": "Frostgate",
                "settings": {"baseURL": "http://127.0.0.1:8080/v1", "apiKey": "local"},
                "models": {"deepseek-v4-1-flash-1017": {"name": "DeepSeek"}},
            }
        },
    }
    (cfg / ("opencode.jsonc" if jsonc else "opencode.json")).write_text(
        json.dumps(data), encoding="utf-8"
    )
    return home


def _kilo_home(tmp_path: Path) -> Path:
    home = _home(tmp_path)
    cfg = home / ".config" / "kilo"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "kilo.jsonc").write_text(
        json.dumps(
            {
                "$schema": "https://app.kilo.ai/config.json",
                "provider": {
                    "deepseek": {
                        "options": {"apiKey": SECRET},
                        "models": {"deepseek-chat": {"name": "DeepSeek Chat"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cache = home / ".cache" / "kilo"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "models.json").write_text(
        json.dumps(
            {
                "deepseek": {
                    "id": "deepseek",
                    "api": "https://api.deepseek.com",
                    "env": ["DEEPSEEK_API_KEY"],
                    "models": {
                        "deepseek-chat": {"cost": {"input": 0.27, "output": 1.1}},
                        "deepseek-free": {"cost": {"input": 0.0, "output": 0.0}},
                    },
                },
                "groq": {
                    "id": "groq",
                    "env": ["GROQ_API_KEY"],
                    "models": {"allam-2-7b": {"cost": {"input": 0.0, "output": 0.0}}},
                },
            }
        ),
        encoding="utf-8",
    )
    return home


def test_discover_opencode_prefers_cli_models_and_never_stores_secret(tmp_path: Path) -> None:
    home = _opencode_home(tmp_path)
    catalog = discover_opencode(
        home, list_models=lambda: ["coarena/deepseek-v4-1-flash-1017", "groq/allam-2-7b"]
    )

    assert catalog.agent == "opencode"
    assert catalog.label == "frostgate(opencode)"
    assert catalog.status == "ok"
    assert [m.id for m in catalog.models] == [
        "coarena/deepseek-v4-1-flash-1017",
        "groq/allam-2-7b",
    ]
    snapshot = build_snapshot([catalog])
    serialized = json.dumps(snapshot)
    assert SECRET not in serialized
    assert "apiKey" not in serialized


def test_discover_opencode_falls_back_to_jsonc_config_when_cli_missing(tmp_path: Path) -> None:
    home = _home(tmp_path)
    cfg = home / ".config" / "opencode"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "opencode.jsonc").write_text(
        """{
  // comment
  "provider": {
    "opencode-acc1": {
      "options": {"baseURL": "https://opencode.ai/inference/openai/v1", "apiKey": "%s"},
      "models": {"deepseek-v4.1-flash-free": {"name": "free"}},
    }
  }
}
"""
        % SECRET,
        encoding="utf-8",
    )

    catalog = discover_opencode(home, list_models=lambda: [])

    assert catalog.status == "ok"
    assert [m.id for m in catalog.models] == ["opencode-acc1/deepseek-v4.1-flash-free"]
    assert SECRET not in json.dumps(build_snapshot([catalog]))


def test_discover_opencode_unavailable_without_sources(tmp_path: Path) -> None:
    catalog = discover_opencode(tmp_path, list_models=lambda: [])

    assert catalog.status == "unavailable"
    assert catalog.models == ()
    assert catalog.reason
    assert SECRET not in (catalog.reason or "")


def test_discover_kilo_reads_connected_providers_and_marks_free_vs_paid(tmp_path: Path) -> None:
    home = _kilo_home(tmp_path)
    catalog = discover_kilo(home, list_models=lambda: [])

    assert catalog.agent == "kilo"
    assert catalog.label == "frostgate(kilo)"
    assert catalog.status == "ok"
    by_id = {m.id: m for m in catalog.models}
    assert by_id["deepseek/deepseek-chat"].free is False
    assert by_id["deepseek/deepseek-free"].free is True
    assert "groq/allam-2-7b" not in by_id
    assert SECRET not in json.dumps(build_snapshot([catalog]))


def test_discover_kilo_reads_sqlite_credential_integration_ids(tmp_path: Path) -> None:
    home = _home(tmp_path)
    cfg = home / ".config" / "kilo"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "kilo.jsonc").write_text('{"$schema": "https://app.kilo.ai/config.json"}')
    cache = home / ".cache" / "kilo"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "models.json").write_text(
        json.dumps(
            {
                "groq": {
                    "api": "https://api.groq.com/openai/v1",
                    "models": {"allam-2-7b": {"cost": {"input": 0.0, "output": 0.0}}},
                }
            }
        ),
        encoding="utf-8",
    )
    db_dir = home / ".local" / "share" / "kilo"
    db_dir.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_dir / "kilo.db")
    con.execute(
        "create table credential (id text, integration_id text, label text, value text, "
        "connector_id text, method_id text, active integer, time_created text, time_updated text)"
    )
    con.execute(
        "insert into credential values ('1', 'groq', 'Groq', ?, null, null, 1, '1', '1')",
        (json.dumps({"type": "api", "key": SECRET}),),
    )
    con.commit()
    con.close()

    catalog = discover_kilo(home, list_models=lambda: [])

    assert catalog.status == "ok"
    assert [m.id for m in catalog.models] == ["groq/allam-2-7b"]
    assert SECRET not in json.dumps(build_snapshot([catalog]))


def test_discover_kilo_unavailable_without_connected_providers(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "kilo"
    cfg.mkdir(parents=True)
    (cfg / "kilo.jsonc").write_text('{"$schema": "https://app.kilo.ai/config.json"}')

    catalog = discover_kilo(tmp_path, list_models=lambda: [])

    assert catalog.status == "unavailable"
    assert catalog.models == ()
    assert "provider" in (catalog.reason or "")


def test_parse_kilo_verbose_models_extracts_name_url_free_and_skips_self() -> None:
    raw = (
        "kilo/free/model\n"
        + json.dumps(
            {
                "id": "free/model",
                "providerID": "kilo",
                "name": "Free Model",
                "api": {"id": "free/model", "url": "https://ai-gateway.kilo.ai/api/v1"},
                "isFree": True,
                "cost": {"input": 0, "output": 0},
            },
            indent=2,
        )
        + "\nfrostgate-kilo/paid/model\n"
        + json.dumps(
            {
                "id": "paid/model",
                "providerID": "frostgate-kilo",
                "name": "Self",
                "isFree": False,
                "cost": {"input": 1, "output": 2},
            },
            indent=2,
        )
        + "\n"
    )

    parsed = parse_kilo_verbose_models(raw)

    assert parsed == [{"id": "kilo/free/model", "name": "Free Model", "free": True}]


def test_discover_kilo_uses_cli_models_and_marks_free_vs_paid(tmp_path: Path) -> None:
    catalog = discover_kilo(
        tmp_path,
        list_models=lambda: [
            {"id": "kilo/paid/model", "name": "Paid Model", "free": False},
            {"id": "kilo/free/model:free", "name": "Free Model", "free": True},
            {"id": "frostgate-kilo/loop", "name": "Self", "free": True},
        ],
    )

    assert catalog.status == "ok"
    assert [(m.id, m.name, m.free) for m in catalog.models] == [
        ("kilo/paid/model", "Paid Model", False),
        ("kilo/free/model:free", "Free Model", True),
    ]
    assert SECRET not in json.dumps(build_snapshot([catalog]))


def test_resolve_kilo_gateway_uses_auth_json_and_builtin_url(tmp_path: Path) -> None:
    home = _home(tmp_path)
    cfg = home / ".config" / "kilo"
    cfg.mkdir(parents=True)
    (cfg / "kilo.jsonc").write_text("{}", encoding="utf-8")
    share = home / ".local" / "share" / "kilo"
    share.mkdir(parents=True)
    (share / "auth.json").write_text(
        json.dumps({"kilo": {"type": "api", "key": SECRET}}), encoding="utf-8"
    )

    upstream = resolve_agent_model(home, "kilo/kilo/kilo-auto/free")

    assert upstream.provider == "kilo"
    assert upstream.chat_url == "https://ai-gateway.kilo.ai/api/v1/chat/completions"
    assert upstream.api_key == SECRET
    assert SECRET not in json.dumps(
        build_snapshot(discover_agents(home, list_kilo_models=lambda: []))
    )


def test_snapshot_roundtrip_is_private_and_refuses_symlinks(tmp_path: Path) -> None:
    home = _opencode_home(tmp_path)
    catalogs = discover_agents(
        home, list_opencode_models=lambda: ["groq/allam-2-7b"], list_kilo_models=lambda: []
    )
    snapshot = build_snapshot(catalogs)
    path = tmp_path / "state" / "agent-catalog.json"

    write_snapshot(path, snapshot)

    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    loaded = read_snapshot(path)
    assert loaded is not None
    assert loaded["agents"]["opencode"]["label"] == "frostgate(opencode)"

    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(AgentCatalogError):
        write_snapshot(link, snapshot)


def test_corrupt_snapshot_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    assert read_snapshot(path) is None


def test_load_snapshot_returns_none_for_wrong_shape(tmp_path: Path) -> None:
    path = tmp_path / "empty.json"
    path.write_text("{}", encoding="utf-8")
    assert load_snapshot(path) is None


def test_api_model_rows_use_agent_prefix_and_owned_by_label(tmp_path: Path) -> None:
    catalogs = discover_agents(
        _opencode_home(tmp_path),
        list_opencode_models=lambda: ["groq/allam-2-7b"],
        list_kilo_models=lambda: [],
    )
    snapshot = build_snapshot(catalogs)

    rows = api_model_rows(snapshot)

    assert rows == [
        {
            "id": "opencode/groq/allam-2-7b",
            "object": "model",
            "created": 0,
            "owned_by": AGENT_LABELS["opencode"],
        }
    ]


def test_resolve_opencode_literal_env_and_file_keys(tmp_path: Path, monkeypatch) -> None:
    home = _opencode_home(tmp_path)
    upstream = resolve_agent_model(home, "opencode/coarena/deepseek-v4-1-flash-1017")
    assert upstream.provider == "coarena"
    assert upstream.chat_url == "https://coarena.ai/api/v1/chat/completions"
    assert upstream.api_key == SECRET

    cfg_path = home / ".config" / "opencode" / "opencode.json"
    data = json.loads(cfg_path.read_text())
    data["provider"]["coarena"]["options"]["apiKey"] = "{env:MY_AGENT_KEY}"
    cfg_path.write_text(json.dumps(data))
    monkeypatch.setenv("MY_AGENT_KEY", SECRET)
    assert resolve_agent_model(home, "opencode/coarena/x").api_key == SECRET

    key_file = tmp_path / "key.txt"
    key_file.write_text(SECRET + "\n")
    data["provider"]["coarena"]["options"]["apiKey"] = f"{{file:{key_file}}}"
    cfg_path.write_text(json.dumps(data))
    assert resolve_agent_model(home, "opencode/coarena/x").api_key == SECRET


def test_resolve_opencode_uses_sqlite_credential_and_catalog_base_url(tmp_path: Path) -> None:
    home = _home(tmp_path)
    cfg = home / ".config" / "opencode"
    cfg.mkdir(parents=True)
    (cfg / "opencode.json").write_text(json.dumps({"provider": {}}))
    cache = home / ".cache" / "kilo"
    cache.mkdir(parents=True)
    (cache / "models.json").write_text(
        json.dumps({"orcarouter": {"api": "https://api.orcarouter.ai/v1", "models": {}}})
    )
    db_dir = home / ".local" / "share" / "opencode"
    db_dir.mkdir(parents=True)
    con = sqlite3.connect(db_dir / "opencode.db")
    con.execute(
        "create table credential (id text, integration_id text, label text, value text, "
        "connector_id text, method_id text, active integer, time_created text, time_updated text)"
    )
    con.execute(
        "insert into credential values ('1', 'orcarouter', 'acc', ?, null, null, 1, '1', '1')",
        (json.dumps({"type": "api", "key": SECRET}),),
    )
    con.commit()
    con.close()

    upstream = resolve_agent_model(home, "opencode/orcarouter/claude-x")

    assert upstream.provider == "orcarouter"
    assert upstream.chat_url == "https://api.orcarouter.ai/v1/chat/completions"
    assert upstream.api_key == SECRET


def test_resolve_agent_model_rejects_bad_inputs_without_echoing_secret(tmp_path: Path) -> None:
    home = _opencode_home(tmp_path)
    for model in (
        "other/coarena/model",
        "opencode/coarena",
        "opencode/frostgate/loop",
        "opencode/unknown/model",
        "opencode/../etc/passwd",
        "opencode/coarena/model\n",
    ):
        with pytest.raises(AgentModelError) as exc_info:
            resolve_agent_model(home, model)
        assert SECRET not in str(exc_info.value)

    cfg_path = home / ".config" / "opencode" / "opencode.json"
    data = json.loads(cfg_path.read_text())
    data["provider"]["coarena"]["options"]["baseURL"] = "http://127.0.0.1:9999/v1"
    cfg_path.write_text(json.dumps(data))
    with pytest.raises(AgentModelError):
        resolve_agent_model(home, "opencode/coarena/model")


def test_resolve_opencode_v2_providers_block(tmp_path: Path) -> None:
    home = _home(tmp_path)
    cfg = home / ".config" / "opencode"
    cfg.mkdir(parents=True)
    (cfg / "opencode.json").write_text(
        json.dumps(
            {
                "providers": {
                    "customv2": {
                        "name": "V2",
                        "settings": {
                            "baseURL": "https://api.example.com/v1",
                            "apiKey": SECRET,
                        },
                        "models": {"m1": {"name": "M1"}},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    upstream = resolve_agent_model(home, "opencode/customv2/m1")

    assert upstream.provider == "customv2"
    assert upstream.chat_url == "https://api.example.com/v1/chat/completions"
    assert upstream.api_key == SECRET
    catalog = discover_opencode(home, list_models=lambda: [])
    assert [m.id for m in catalog.models] == ["customv2/m1"]


def test_resolve_opencode_falls_back_to_configured_provider_key(tmp_path: Path) -> None:
    home = _opencode_home(tmp_path)
    cfg_path = home / ".config" / "opencode" / "opencode.json"
    data = json.loads(cfg_path.read_text())
    data["provider"]["coarena"]["options"]["apiKey"] = ""
    cfg_path.write_text(json.dumps(data))

    with pytest.raises(AgentModelError):
        resolve_agent_model(home, "opencode/coarena/deepseek-v4-1-flash-1017")

    upstream = resolve_agent_model(
        home,
        "opencode/coarena/deepseek-v4-1-flash-1017",
        fallback_api_key=lambda provider: SECRET if provider == "coarena" else None,
    )
    assert upstream.api_key == SECRET


def test_resolve_kilo_config_and_catalog(tmp_path: Path) -> None:
    home = _kilo_home(tmp_path)
    upstream = resolve_agent_model(home, "kilo/deepseek/deepseek-chat")
    assert upstream.provider == "deepseek"
    assert upstream.chat_url == "https://api.deepseek.com/chat/completions"
    assert upstream.api_key == SECRET

    cache = home / ".cache" / "kilo" / "models.json"
    cache.write_text(json.dumps({"groq": {"api": "https://api.groq.com/openai/v1", "models": {}}}))
    with pytest.raises(AgentModelError):
        resolve_agent_model(home, "kilo/groq/allam-2-7b")


def test_sync_pickers_updates_managed_entries_only(tmp_path: Path) -> None:
    home = _opencode_home(tmp_path)
    cfg_path = home / ".config" / "opencode" / "opencode.json"
    os.chmod(cfg_path, 0o600)
    original = json.loads(cfg_path.read_text())
    catalogs = discover_agents(
        home, list_opencode_models=lambda: ["groq/allam-2-7b"], list_kilo_models=lambda: []
    )
    token = tmp_path / "local-token"
    token.write_text("tok")

    statuses = sync_pickers(
        home,
        catalogs=catalogs,
        base_url="http://127.0.0.1:8080/v1",
        token_path=token,
    )

    assert statuses["opencode"] == "updated"
    updated = json.loads(cfg_path.read_text())
    assert updated["providers"]["frostgate"] == original["providers"]["frostgate"]
    entry = updated["providers"]["frostgate-opencode"]
    assert entry["name"] == "frostgate(opencode)"
    assert entry["settings"]["baseURL"] == "http://127.0.0.1:8080/v1"
    assert entry["settings"]["apiKey"] == f"{{file:{token}}}"
    assert list(entry["models"]) == ["opencode/groq/allam-2-7b"]
    assert cfg_path.stat().st_mode & 0o777 == 0o600
    backup = cfg_path.with_suffix(".json.frostgate-bak")
    assert backup.exists()
    assert json.loads(backup.read_text()) == original


def test_sync_pickers_kilo_writes_provider_and_skips_when_unavailable(tmp_path: Path) -> None:
    home = _kilo_home(tmp_path)
    cfg_path = home / ".config" / "kilo" / "kilo.jsonc"
    token = tmp_path / "local-token"
    token.write_text("tok")
    catalogs = discover_agents(home, list_opencode_models=lambda: [], list_kilo_models=lambda: [])
    statuses = sync_pickers(
        home,
        catalogs=catalogs,
        base_url="http://127.0.0.1:8080/v1",
        token_path=token,
    )
    assert statuses["kilo"] == "updated"
    updated = json.loads(cfg_path.read_text())
    kilo_entry = updated["provider"]["frostgate-kilo"]
    assert kilo_entry["name"] == "frostgate(kilo)"
    assert kilo_entry["options"] == {
        "baseURL": "http://127.0.0.1:8080/v1",
        "apiKey": f"{{file:{token}}}",
    }
    assert set(kilo_entry["models"]) == {
        "kilo/deepseek/deepseek-chat",
        "kilo/deepseek/deepseek-free",
    }

    empty_home = tmp_path / "empty"
    cfg = empty_home / ".config" / "kilo"
    cfg.mkdir(parents=True)
    (cfg / "kilo.jsonc").write_text('{"$schema": "https://app.kilo.ai/config.json"}')
    before = (cfg / "kilo.jsonc").read_text()
    catalogs = discover_agents(
        empty_home, list_opencode_models=lambda: [], list_kilo_models=lambda: []
    )
    statuses = sync_pickers(
        empty_home, catalogs=catalogs, base_url="http://127.0.0.1:8080/v1", token_path=token
    )
    assert statuses["kilo"].startswith("skipped")
    assert (cfg / "kilo.jsonc").read_text() == before


def test_app_models_endpoint_and_agent_chat_routing(tmp_path: Path, monkeypatch) -> None:
    from frostgate.app import create_app
    from frostgate.config import Settings

    home = _opencode_home(tmp_path)
    opencode_cfg_path = home / ".config" / "opencode" / "opencode.json"
    opencode_cfg = json.loads(opencode_cfg_path.read_text())
    opencode_cfg["provider"]["coarena"]["options"]["apiKey"] = ""
    opencode_cfg_path.write_text(json.dumps(opencode_cfg))
    monkeypatch.setenv("FROSTGATE_CUSTOM_COARENA_API_KEY", "env-fallback-key")
    catalogs = discover_agents(
        home, list_opencode_models=lambda: ["groq/allam-2-7b"], list_kilo_models=lambda: []
    )
    write_snapshot(home / ".frostgate" / "agent-catalog.json", build_snapshot(catalogs))
    monkeypatch.setenv("HOME", str(home))

    chat_body = {
        "id": "x",
        "object": "chat.completion",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}
        ],
    }
    models_body = {"data": [{"id": "base-model", "owned_by": "groq"}]}

    class StreamResponse:
        status_code = 200
        headers = {}

        def __init__(self, body: dict):
            self._raw = json.dumps(body).encode()

        async def aiter_bytes(self):
            yield self._raw

    class FakeClient:
        def __init__(self):
            self.posts = []
            self.gets = []

        def stream(self, method, url, **kwargs):
            if method == "GET":
                self.gets.append((url, kwargs))
                body = models_body
            else:
                self.posts.append((method, url, kwargs))
                body = chat_body

            class Ctx:
                async def __aenter__(self_inner):
                    return StreamResponse(body)

                async def __aexit__(self_inner, *args):
                    return False

            return Ctx()

    tmp_path_privacy = tmp_path / ".privacyignore"
    tmp_path_privacy.write_text(".env\n")
    settings = Settings(
        config_path=home / ".frostgate" / "config.yaml",
        project_root=tmp_path,
        provider="groq",
        model="base-model",
        allowed_domains=(),
        privacyignore_rules=(".env",),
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
    monkeypatch.setenv("FROSTGATE_GROQ_API_KEY", "env-base-key")
    client = FakeClient()
    app = create_app(settings, http_client=client)
    app.state.http_client = client
    monkeypatch.setenv("HOME", str(home))

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            models_resp = await http.get("/v1/models")
            chat_resp = await http.post(
                "/v1/chat/completions",
                json={
                    "model": "opencode/groq/allam-2-7b",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            bad_resp = await http.post(
                "/v1/chat/completions",
                json={
                    "model": "opencode/missing/nope",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            coarena_resp = await http.post(
                "/v1/chat/completions",
                json={
                    "model": "opencode/coarena/deepseek-v4-1-flash-1017",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            return models_resp, chat_resp, bad_resp, coarena_resp

    import asyncio

    models_resp, chat_resp, bad_resp, coarena_resp = asyncio.run(run())
    ids = {row["id"]: row for row in models_resp.json()["data"]}
    assert "opencode/groq/allam-2-7b" in ids
    assert ids["opencode/groq/allam-2-7b"]["owned_by"] == "frostgate(opencode)"
    assert chat_resp.status_code == 200
    agent_posts = [p for p in client.posts if "api.groq.com" in p[1]]
    assert agent_posts, client.posts
    assert agent_posts[0][2]["json"]["model"] == "allam-2-7b"
    assert bad_resp.status_code == 400
    assert bad_resp.json()["error"]["type"] == "agent_model_error"
    assert SECRET not in bad_resp.text
    assert coarena_resp.status_code == 200
    coarena_posts = [p for p in client.posts if "coarena.ai" in p[1]]
    assert coarena_posts, client.posts
    assert coarena_posts[0][2]["json"]["model"] == "deepseek-v4-1-flash-1017"


def test_cli_agents_sync_and_list(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from frostgate import cli

    home = _opencode_home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    cfg = home / ".frostgate" / "config.yaml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("{}\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(
        cli.app,
        ["agents", "sync", "--config", str(cfg), "--home", str(home)],
    )
    assert result.exit_code == 0, result.output
    assert "frostgate(opencode)" in result.output
    catalog_file = home / ".frostgate" / "agent-catalog.json"
    assert catalog_file.exists()
    assert catalog_file.stat().st_mode & 0o777 == 0o600

    listed = runner.invoke(
        cli.app,
        ["agents", "list", "--config", str(cfg), "--home", str(home), "--json"],
    )
    assert listed.exit_code == 0, listed.output
    payload = json.loads(listed.output)
    assert "opencode" in payload["agents"]
    assert payload["agents"]["opencode"]["label"] == "frostgate(opencode)"

    pickers_only = runner.invoke(
        cli.app,
        ["agents", "sync", "pickers", "--config", str(cfg), "--home", str(home)],
    )
    assert pickers_only.exit_code == 0, pickers_only.output
    assert "picker:" in pickers_only.output

    invalid = runner.invoke(
        cli.app,
        ["agents", "sync", "bogus", "--config", str(cfg), "--home", str(home)],
    )
    assert invalid.exit_code == 2


def test_tui_renders_agent_catalog_and_tracks_mtime(tmp_path: Path) -> None:
    pytest.importorskip("rich")
    from rich.console import Console

    from frostgate.security_console import ConsoleState, load_agent_snapshot, render_main_menu

    home = _opencode_home(tmp_path)
    catalogs = discover_agents(
        home, list_opencode_models=lambda: ["groq/allam-2-7b"], list_kilo_models=lambda: []
    )
    path = tmp_path / "agent-catalog.json"
    write_snapshot(path, build_snapshot(catalogs))
    state = ConsoleState()
    assert load_agent_snapshot(state, path) is True
    assert load_agent_snapshot(state, path) is False

    stream = io.StringIO()
    console = Console(file=stream, width=110, color_system=None, force_terminal=False)
    render_main_menu(console, state)
    output = stream.getvalue()
    assert "AGENT MODELS" in output
    assert "frostgate(opencode)" in output
    assert "frostgate(kilo)" in output
    assert "1 model" in output
