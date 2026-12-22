"""Secret-free agent model catalog, routing resolution, and picker sync.

Reads only local OpenCode/Kilo configs, caches, and credential stores. Model
metadata is written to ``~/.frostgate/agent-catalog.json`` (mode 0600) without
credentials; provider keys are resolved only when a request is routed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

AGENT_LABELS: dict[str, str] = {
    "opencode": "frostgate(opencode)",
    "kilo": "frostgate(kilo)",
}
_SELF_PROVIDERS = frozenset({"frostgate", "frostgate-opencode", "frostgate-kilo"})
_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_ENV_REF_RE = re.compile(r"^\{env:([A-Za-z_][A-Za-z0-9_]*)\}$")
_FILE_REF_RE = re.compile(r"^\{(?:file:)(.+)\}$")
_MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
_MAX_MODELS = 20_000
_BUILTIN_APIS: dict[str, str] = {
    "groq": "https://api.groq.com/openai/v1",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "deepseek": "https://api.deepseek.com",
    "kilo": "https://ai-gateway.kilo.ai/api/v1",
}


class AgentCatalogError(RuntimeError):
    """Raised for unsafe or failed catalog persistence."""


class AgentModelError(ValueError):
    """Sanitized routing error that never includes credential material."""


@dataclass(frozen=True, slots=True)
class AgentModel:
    id: str
    name: str
    free: bool | None = None


@dataclass(frozen=True, slots=True)
class AgentCatalog:
    agent: str
    label: str
    status: str
    models: tuple[AgentModel, ...]
    reason: str | None
    updated_at: str


@dataclass(frozen=True, slots=True)
class AgentUpstream:
    agent: str
    provider: str
    model: str
    chat_url: str
    api_key: str


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _load_jsonc(path: Path) -> dict | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            return None
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    cleaned = _strip_jsonc(text)
    try:
        data = json.loads(cleaned)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings."""
    out: list[str] = []
    i = 0
    in_string = False
    length = len(text)
    while i < length:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < length:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < length and text[i + 1] == "/":
            while i < length and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < length and text[i + 1] == "*":
            i += 2
            while i + 1 < length and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch == ",":
            j = i + 1
            while j < length and text[j].isspace():
                j += 1
            if j < length and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _clean_model_id(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 240 or any(ord(c) < 32 or c.isspace() for c in value):
        return None
    return value


def _open_config_paths(home: Path, agent: str) -> tuple[Path, ...]:
    if agent == "opencode":
        base = home / ".config" / "opencode"
        return (base / "opencode.json", base / "opencode.jsonc")
    base = home / ".config" / "kilo"
    return (base / "kilo.jsonc", base / "kilo.json")


def _agent_provider_config(home: Path, agent: str) -> dict[str, dict]:
    merged: dict[str, dict] = {}
    for path in _open_config_paths(home, agent):
        data = _load_jsonc(path)
        if not data:
            continue
        for section in ("providers", "provider"):
            providers = data.get(section)
            if isinstance(providers, dict):
                for name, entry in providers.items():
                    if isinstance(name, str) and isinstance(entry, dict):
                        merged[name] = entry
    return merged


def _default_list_opencode_models() -> list[str]:
    binary = shutil.which("opencode")
    if not binary:
        return []
    try:
        completed = subprocess.run(
            [binary, "models"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if completed.returncode != 0:
        return []
    models: list[str] = []
    for line in completed.stdout.splitlines()[: _MAX_MODELS * 2]:
        cleaned = _clean_model_id(line)
        if cleaned and "/" in cleaned:
            provider, _rest = cleaned.split("/", 1)
            if provider not in _SELF_PROVIDERS:
                models.append(cleaned)
    return models


def _empty_catalog(agent: str, reason: str) -> AgentCatalog:
    return AgentCatalog(
        agent=agent,
        label=AGENT_LABELS[agent],
        status="unavailable",
        models=(),
        reason=reason,
        updated_at=_now(),
    )


def discover_opencode(
    home: Path, *, list_models: Callable[[], list[str]] | None = None
) -> AgentCatalog:
    lister = list_models or _default_list_opencode_models
    try:
        listed = lister()
    except Exception:
        listed = []
    models: list[AgentModel] = []
    seen: set[str] = set()
    for raw in listed or []:
        cleaned = _clean_model_id(raw)
        if not cleaned or "/" not in cleaned:
            continue
        provider, _rest = cleaned.split("/", 1)
        if provider in _SELF_PROVIDERS or cleaned in seen:
            continue
        seen.add(cleaned)
        models.append(AgentModel(id=cleaned, name=cleaned, free=None))
        if len(models) >= _MAX_MODELS:
            break
    if not models:
        for provider, entry in sorted(_agent_provider_config(home, "opencode").items()):
            if provider in _SELF_PROVIDERS or not _PROVIDER_RE.fullmatch(provider):
                continue
            configured = entry.get("models")
            if not isinstance(configured, dict):
                continue
            for model_id in configured:
                cleaned = _clean_model_id(f"{provider}/{model_id}")
                if cleaned and cleaned not in seen:
                    seen.add(cleaned)
                    models.append(AgentModel(id=cleaned, name=cleaned, free=None))
                    if len(models) >= _MAX_MODELS:
                        break
            if len(models) >= _MAX_MODELS:
                break
    if not models:
        return _empty_catalog("opencode", "no OpenCode models found in CLI or config")
    return AgentCatalog(
        agent="opencode",
        label=AGENT_LABELS["opencode"],
        status="ok",
        models=tuple(models),
        reason=None,
        updated_at=_now(),
    )


def _sqlite_integration_ids(db_path: Path) -> set[str]:
    if db_path.is_symlink() or not db_path.is_file():
        return set()
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return set()
    try:
        rows = con.execute(
            "select distinct integration_id from credential where active = 1"
        ).fetchall()
    except sqlite3.Error:
        try:
            rows = con.execute("select distinct integration_id from credential").fetchall()
        except sqlite3.Error:
            rows = []
    finally:
        con.close()
    return {
        row[0]
        for row in rows
        if isinstance(row, tuple) and isinstance(row[0], str) and _PROVIDER_RE.fullmatch(row[0])
    }


def _sqlite_credential_key(db_path: Path, provider: str) -> str | None:
    if db_path.is_symlink() or not db_path.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return None
    try:
        try:
            row = con.execute(
                "select value from credential where integration_id = ? and active = 1 "
                "order by time_updated desc, id desc limit 1",
                (provider,),
            ).fetchone()
        except sqlite3.Error:
            row = con.execute(
                "select value from credential where integration_id = ? order by rowid desc limit 1",
                (provider,),
            ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        con.close()
    if not row or not isinstance(row[0], str):
        return None
    try:
        parsed = json.loads(row[0])
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    for field in ("key", "access"):
        value = parsed.get(field)
        if isinstance(value, str) and value.strip() and "\n" not in value:
            return value.strip()
    return None


def _kilo_catalog(home: Path) -> dict[str, dict]:
    data = _load_jsonc(home / ".cache" / "kilo" / "models.json")
    if not data:
        return {}
    catalog: dict[str, dict] = {}
    for name, entry in data.items():
        if isinstance(name, str) and isinstance(entry, dict):
            catalog[name] = entry
    return catalog


def _free_flag(cost: object) -> bool | None:
    if not isinstance(cost, dict):
        return None
    numbers = [value for value in cost.values() if isinstance(value, (int, float))]
    if not numbers:
        return None
    return all(value == 0 for value in numbers)


def parse_kilo_verbose_models(raw: str) -> list[dict[str, object]]:
    """Parse ``kilo models --verbose`` output into secret-free model records."""
    lines = raw[:_MAX_SOURCE_BYTES].splitlines()
    parsed: list[dict[str, object]] = []
    seen: set[str] = set()
    i = 0
    while i < len(lines):
        if lines[i] != "{":
            i += 1
            continue
        buffer = [lines[i]]
        i += 1
        while i < len(lines) and lines[i] != "}":
            buffer.append(lines[i])
            i += 1
        if i < len(lines):
            buffer.append(lines[i])
            i += 1
        try:
            data = json.loads("\n".join(buffer))
        except (ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        provider_id = data.get("providerID")
        model_id = data.get("id")
        if not isinstance(provider_id, str) or not isinstance(model_id, str):
            continue
        if provider_id in _SELF_PROVIDERS or not _PROVIDER_RE.fullmatch(provider_id):
            continue
        cleaned = _clean_model_id(f"{provider_id}/{model_id}")
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        raw_name = data.get("name")
        name = (
            raw_name.strip()[:200]
            if isinstance(raw_name, str) and raw_name.strip() and "\n" not in raw_name
            else cleaned
        )
        free = data.get("isFree")
        parsed.append(
            {
                "id": cleaned,
                "name": name,
                "free": free if isinstance(free, bool) else _free_flag(data.get("cost")),
            }
        )
        if len(parsed) >= _MAX_MODELS:
            break
    return parsed


def _default_list_kilo_models() -> list[dict[str, object]]:
    binary = shutil.which("kilo")
    if not binary:
        return []
    try:
        completed = subprocess.run(
            [binary, "models", "--verbose"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if completed.returncode != 0:
        return []
    return parse_kilo_verbose_models(completed.stdout)


def discover_kilo(
    home: Path, *, list_models: Callable[[], list[dict[str, object]]] | None = None
) -> AgentCatalog:
    lister = list_models if list_models is not None else _default_list_kilo_models
    try:
        listed = lister()
    except Exception:
        listed = []
    cli_models: list[AgentModel] = []
    seen: set[str] = set()
    for item in listed or []:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        if not isinstance(raw_id, str):
            continue
        cleaned = _clean_model_id(raw_id)
        if not cleaned or "/" not in cleaned or cleaned in seen:
            continue
        provider = cleaned.split("/", 1)[0]
        if provider in _SELF_PROVIDERS or not _PROVIDER_RE.fullmatch(provider):
            continue
        seen.add(cleaned)
        raw_name = item.get("name")
        name = (
            raw_name.strip()[:200]
            if isinstance(raw_name, str) and raw_name.strip() and "\n" not in raw_name
            else cleaned
        )
        free = item.get("free")
        cli_models.append(
            AgentModel(id=cleaned, name=name, free=free if isinstance(free, bool) else None)
        )
        if len(cli_models) >= _MAX_MODELS:
            break
    if cli_models:
        return AgentCatalog(
            agent="kilo",
            label=AGENT_LABELS["kilo"],
            status="ok",
            models=tuple(cli_models),
            reason=None,
            updated_at=_now(),
        )
    configured = _agent_provider_config(home, "kilo")
    connected = {name for name in configured if _PROVIDER_RE.fullmatch(name)}
    connected |= _sqlite_integration_ids(home / ".local" / "share" / "kilo" / "kilo.db")
    auth = _load_jsonc(_auth_json_path(home, "kilo"))
    if auth:
        connected |= {
            name
            for name, entry in auth.items()
            if _PROVIDER_RE.fullmatch(name) and isinstance(entry, dict)
        }
    connected -= _SELF_PROVIDERS
    if not connected:
        return _empty_catalog("kilo", "no connected Kilo providers found")
    catalog = _kilo_catalog(home)
    models: list[AgentModel] = []
    for provider in sorted(connected):
        cached = catalog.get(provider, {}).get("models")
        entries: dict[str, object] = {}
        if isinstance(cached, dict):
            entries.update(cached)
        configured_models = configured.get(provider, {}).get("models")
        if isinstance(configured_models, dict):
            for model_id in configured_models:
                entries.setdefault(model_id, {})
        for model_id, metadata in entries.items():
            cleaned = _clean_model_id(f"{provider}/{model_id}")
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            cost = metadata.get("cost") if isinstance(metadata, dict) else None
            models.append(AgentModel(id=cleaned, name=cleaned, free=_free_flag(cost)))
            if len(models) >= _MAX_MODELS:
                break
        if len(models) >= _MAX_MODELS:
            break
    if not models:
        return _empty_catalog("kilo", "no Kilo models found for connected providers")
    return AgentCatalog(
        agent="kilo",
        label=AGENT_LABELS["kilo"],
        status="ok",
        models=tuple(models),
        reason=None,
        updated_at=_now(),
    )


def discover_agents(
    home: Path,
    *,
    list_opencode_models: Callable[[], list[str]] | None = None,
    list_kilo_models: Callable[[], list[dict[str, object]]] | None = None,
) -> list[AgentCatalog]:
    return [
        discover_opencode(home, list_models=list_opencode_models),
        discover_kilo(home, list_models=list_kilo_models),
    ]


def build_snapshot(catalogs: Iterable[AgentCatalog]) -> dict:
    return {
        "version": 1,
        "updated_at": _now(),
        "agents": {
            catalog.agent: {
                "label": catalog.label,
                "status": catalog.status,
                "reason": catalog.reason,
                "updated_at": catalog.updated_at,
                "models": [
                    {"id": model.id, "name": model.name, "free": model.free}
                    for model in catalog.models
                ],
            }
            for catalog in catalogs
        },
    }


def write_snapshot(path: Path, snapshot: Mapping) -> None:
    target = Path(path).expanduser()
    try:
        if target.is_symlink():
            raise AgentCatalogError("catalog snapshot path must not be a symlink")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(target.parent, 0o700)
        payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(payload) > _MAX_SNAPSHOT_BYTES:
            raise AgentCatalogError("catalog snapshot is too large")
        fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=".agent-catalog-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            if target.is_symlink():
                raise AgentCatalogError("catalog snapshot path must not be a symlink")
            os.replace(temp_name, target)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
    except AgentCatalogError:
        raise
    except OSError:
        raise AgentCatalogError("could not write agent catalog snapshot") from None


def read_snapshot(path: Path) -> dict | None:
    source = Path(path).expanduser()
    try:
        if source.is_symlink() or not source.is_file():
            return None
        if source.stat().st_size > _MAX_SNAPSHOT_BYTES:
            return None
        decoded = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None


def load_snapshot(path: Path) -> dict | None:
    data = read_snapshot(path)
    if not data or data.get("version") != 1:
        return None
    agents = data.get("agents")
    if not isinstance(agents, dict):
        return None
    for name, entry in agents.items():
        if name not in AGENT_LABELS or not isinstance(entry, dict):
            return None
        if entry.get("label") != AGENT_LABELS[name] or entry.get("status") not in {
            "ok",
            "unavailable",
        }:
            return None
        models = entry.get("models")
        if not isinstance(models, list):
            return None
        for model in models[: _MAX_MODELS + 1]:
            if not isinstance(model, dict) or not isinstance(model.get("id"), str):
                return None
    return data


def api_model_rows(snapshot: Mapping) -> list[dict]:
    rows: list[dict] = []
    agents = snapshot.get("agents")
    if not isinstance(agents, Mapping):
        return rows
    for agent, entry in agents.items():
        if agent not in AGENT_LABELS or not isinstance(entry, Mapping):
            continue
        label = entry.get("label", AGENT_LABELS[agent])
        models = entry.get("models")
        if not isinstance(models, list):
            continue
        for model in models:
            if not isinstance(model, Mapping) or not isinstance(model.get("id"), str):
                continue
            rows.append(
                {
                    "id": f"{agent}/{model['id']}",
                    "object": "model",
                    "created": 0,
                    "owned_by": label,
                }
            )
    return rows


def agent_catalog_path(config_path: Path | None = None) -> Path:
    base = Path(config_path).expanduser() if config_path else Path.home() / ".frostgate"
    return base.parent / "agent-catalog.json"


def _resolve_key_reference(value: object, home: Path) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if stripped.startswith("{env:"):
        match = _ENV_REF_RE.fullmatch(stripped)
        if not match:
            return None
        resolved = os.environ.get(match.group(1))
        return resolved.strip() if isinstance(resolved, str) and resolved.strip() else None
    if stripped.startswith("{file:"):
        match = _FILE_REF_RE.fullmatch(stripped)
        if not match:
            return None
        path = Path(match.group(1)).expanduser()
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
                return None
            resolved = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            return None
        return resolved or None
    return stripped if "\n" not in stripped else None


def _validate_chat_url(base_url: object) -> str:
    if not isinstance(base_url, str):
        raise AgentModelError("agent provider base URL is invalid")
    base = base_url.strip()
    if not base or len(base) > 2048 or any(ord(c) < 32 or c.isspace() for c in base):
        raise AgentModelError("agent provider base URL is invalid")
    try:
        parsed = urlsplit(base)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise AgentModelError("agent provider base URL is invalid") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise AgentModelError("agent provider base URL must be public HTTPS without credentials")
    lowered = hostname.lower()
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith(
        (".localhost", ".local", ".internal", ".test")
    ):
        raise AgentModelError("agent provider base URL must be public HTTPS without credentials")
    try:
        literal = ipaddress.ip_address(lowered)
    except ValueError:
        literal = None
    if literal is not None and not literal.is_global:
        raise AgentModelError("agent provider base URL must be public HTTPS without credentials")
    base = base.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def _split_agent_model(full_model_id: object) -> tuple[str, str, str]:
    if not isinstance(full_model_id, str) or len(full_model_id) > 400:
        raise AgentModelError("agent model id is invalid")
    if any(ord(c) < 32 or c.isspace() for c in full_model_id):
        raise AgentModelError("agent model id is invalid")
    if full_model_id.count("/") < 2:
        raise AgentModelError("agent model id must be <agent>/<provider>/<model>")
    agent, rest = full_model_id.split("/", 1)
    provider, model = rest.split("/", 1)
    if agent not in AGENT_LABELS:
        raise AgentModelError("unknown agent namespace")
    if provider in _SELF_PROVIDERS or not _PROVIDER_RE.fullmatch(provider):
        raise AgentModelError("agent model provider is not routable")
    if not model or model.startswith("/") or model.endswith("/") or "/../" in f"/{model}/":
        raise AgentModelError("agent model id is invalid")
    return agent, provider, model


def _config_base_key(
    provider_config: Mapping[str, dict], provider: str, home: Path
) -> tuple[str | None, str | None]:
    entry = provider_config.get(provider)
    if not isinstance(entry, Mapping):
        return None, None
    options = entry.get("options")
    if not isinstance(options, Mapping):
        options = entry.get("settings")
    if not isinstance(options, Mapping):
        return None, None
    base_url = options.get("baseURL")
    key = _resolve_key_reference(options.get("apiKey"), home)
    return (base_url if isinstance(base_url, str) else None), key


def _catalog_api(home: Path, provider: str) -> str | None:
    builtin = _BUILTIN_APIS.get(provider)
    if builtin:
        return builtin
    catalog = _kilo_catalog(home)
    entry = catalog.get(provider)
    if isinstance(entry, Mapping):
        api = entry.get("api")
        if isinstance(api, str) and api.strip():
            return api.strip()
    return None


def _db_path(home: Path, agent: str) -> Path:
    if agent == "opencode":
        return home / ".local" / "share" / "opencode" / "opencode.db"
    return home / ".local" / "share" / "kilo" / "kilo.db"


def _auth_json_path(home: Path, agent: str) -> Path:
    return _db_path(home, agent).with_name("auth.json")


def _auth_json_key(home: Path, agent: str, provider: str) -> str | None:
    data = _load_jsonc(_auth_json_path(home, agent))
    if not data:
        return None
    entry = data.get(provider)
    if not isinstance(entry, dict):
        return None
    for field in ("key", "access"):
        value = entry.get(field)
        if (
            isinstance(value, str)
            and value.strip()
            and len(value) <= 8192
            and "\n" not in value
            and "\r" not in value
        ):
            return value.strip()
    return None


def resolve_agent_model(
    home: Path,
    full_model_id: str,
    *,
    fallback_api_key: Callable[[str], str | None] | None = None,
) -> AgentUpstream:
    agent, provider, model = _split_agent_model(full_model_id)
    provider_config = _agent_provider_config(home, agent)
    base_url, key = _config_base_key(provider_config, provider, home)
    if not key:
        key = _sqlite_credential_key(_db_path(home, agent), provider)
    if not key:
        key = _auth_json_key(home, agent, provider)
    if not key and fallback_api_key is not None:
        try:
            candidate = fallback_api_key(provider)
        except Exception:
            candidate = None
        if (
            isinstance(candidate, str)
            and candidate.strip()
            and len(candidate) <= 8192
            and "\n" not in candidate
            and "\r" not in candidate
        ):
            key = candidate.strip()
    if not key:
        raise AgentModelError("no credential found for the requested agent model")
    if not base_url:
        base_url = _catalog_api(home, provider)
    if not base_url:
        raise AgentModelError("no upstream URL found for the requested agent model")
    chat_url = _validate_chat_url(base_url)
    return AgentUpstream(
        agent=agent,
        provider=provider,
        model=model,
        chat_url=chat_url,
        api_key=key,
    )


def _sync_picker_file(
    path: Path,
    *,
    mutate: Callable[[dict], tuple[dict, bool]],
) -> str:
    data = _load_jsonc(path)
    if data is None:
        return "skipped: agent config not readable"
    updated, changed = mutate(data)
    if not changed:
        return "unchanged"
    backup = path.with_name(path.name + ".frostgate-bak")
    try:
        original_mode = path.stat().st_mode & 0o777
        if not backup.exists():
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, original_mode)
            try:
                os.fchmod(fd, original_mode)
                os.write(fd, path.read_bytes())
            finally:
                os.close(fd)
        payload = (json.dumps(updated, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".frostgate-picker-")
        try:
            os.fchmod(fd, original_mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
    except OSError:
        return "skipped: agent config not writable"
    return "updated"


def sync_pickers(
    home: Path,
    *,
    catalogs: Iterable[AgentCatalog],
    base_url: str,
    token_path: Path,
) -> dict[str, str]:
    by_agent = {catalog.agent: catalog for catalog in catalogs}
    token_ref = f"{{file:{Path(token_path).expanduser()}}}"
    statuses: dict[str, str] = {}

    opencode = by_agent.get("opencode")
    opencode_paths = _open_config_paths(home, "opencode")
    opencode_path = next((p for p in opencode_paths if p.is_file()), opencode_paths[0])

    def mutate_opencode(data: dict) -> tuple[dict, bool]:
        if opencode is None or opencode.status != "ok" or not opencode.models:
            return data, False
        providers = data.get("providers")
        if not isinstance(providers, dict):
            providers = {}
            data["providers"] = providers
        entry = {
            "name": AGENT_LABELS["opencode"],
            "package": "@opencode/ai/providers/openai-compatible",
            "settings": {"baseURL": base_url, "apiKey": token_ref},
            "models": {
                f"opencode/{model.id}": {"name": model.name}
                for model in opencode.models[:_MAX_MODELS]
            },
        }
        if providers.get("frostgate-opencode") == entry:
            return data, False
        providers["frostgate-opencode"] = entry
        return data, True

    if opencode is None or opencode.status != "ok" or not opencode.models:
        statuses["opencode"] = "skipped: no models"
    elif not opencode_path.is_file():
        statuses["opencode"] = "skipped: agent config not found"
    else:
        statuses["opencode"] = _sync_picker_file(opencode_path, mutate=mutate_opencode)

    kilo = by_agent.get("kilo")
    kilo_paths = _open_config_paths(home, "kilo")
    kilo_path = next((p for p in kilo_paths if p.is_file()), kilo_paths[0])

    def mutate_kilo(data: dict) -> tuple[dict, bool]:
        if kilo is None or kilo.status != "ok" or not kilo.models:
            return data, False
        providers = data.get("provider")
        if not isinstance(providers, dict):
            providers = {}
            data["provider"] = providers
        entry = {
            "npm": "@ai-sdk/openai-compatible",
            "name": AGENT_LABELS["kilo"],
            "options": {"baseURL": base_url, "apiKey": token_ref},
            "models": {
                f"kilo/{model.id}": {"name": model.name} for model in kilo.models[:_MAX_MODELS]
            },
        }
        if providers.get("frostgate-kilo") == entry:
            return data, False
        providers["frostgate-kilo"] = entry
        return data, True

    if kilo is None or kilo.status != "ok" or not kilo.models:
        statuses["kilo"] = "skipped: no models"
    elif not kilo_path.is_file():
        statuses["kilo"] = "skipped: agent config not found"
    else:
        statuses["kilo"] = _sync_picker_file(kilo_path, mutate=mutate_kilo)
    return statuses
