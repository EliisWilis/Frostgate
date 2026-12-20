"""Configuration loading with explicit credential and custom-provider boundaries.

Policy YAML may contain provider URLs but never API keys. Credentials are read
from an explicitly selected environment variable or the OS keyring.
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

_ALLOWED_PROVIDERS = {"openai", "openrouter", "groq", "google", "cerebras", "ollama", "litellm"}
_PROVIDER_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_TOOL_PARAMETER_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_TOOL_ENV_RE = re.compile(r"^FROSTGATE_TOOL_[A-Z0-9_]{1,64}$")
_AST_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,127}")
_DEFAULT_PRIVACY_RULES = (
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "*.pem",
    "**/*.pem",
    "*.key",
    "**/*.key",
    "id_rsa*",
    "**/id_rsa*",
    "*secret*",
    "**/*secret*",
    "*credential*",
    "**/*credential*",
    "*.p12",
    "**/*.p12",
    "*.pfx",
    "**/*.pfx",
)


class ConfigurationError(ValueError):
    """A generic configuration error that does not contain secret values."""


@dataclass(frozen=True, slots=True)
class CredentialedToolParameterConfig:
    """One model-supplied query parameter accepted by a fixed GET operation."""

    name: str
    value_type: str
    description: str
    required: bool
    max_length: int
    minimum: int | None
    maximum: int | None


@dataclass(frozen=True, slots=True)
class CredentialedToolConfig:
    """Trusted local configuration for one fixed read-only API operation."""

    name: str
    description: str
    endpoint: str
    credential_env: str
    parameters: tuple[CredentialedToolParameterConfig, ...]
    max_response_bytes: int


@dataclass(frozen=True, slots=True)
class Settings:
    config_path: Path
    project_root: Path
    provider: str
    model: str
    allowed_domains: tuple[str, ...]
    privacyignore_rules: tuple[str, ...]
    max_request_bytes: int
    max_response_bytes: int
    audit_path: Path
    token_path: Path
    require_local_auth: bool
    key_source: str
    registry_checks: bool
    local_scan_enabled: bool
    custom_provider_urls: tuple[tuple[str, str], ...]
    custom_models_urls: tuple[tuple[str, str], ...]
    custom_responses_urls: tuple[tuple[str, str], ...]
    native_anthropic_enabled: bool = False
    native_gemini_enabled: bool = False
    mcp_enabled: bool = False
    a2a_enabled: bool = False
    indonesian_pii_redaction_enabled: bool = False
    agentic_enabled: bool = False
    agentic_max_steps: int = 6
    agentic_max_file_bytes: int = 200_000
    agent_restore_secrets_mode: str = "block_unsafe"
    injection_guard_enabled: bool = True
    bare_sensitive_name_block: bool = True
    foreign_absolute_path_block: bool = True
    encoded_secret_check_enabled: bool = False
    provenance_signing_enabled: bool = False
    provenance_key_path: Path | None = None
    registry_cache_path: Path | None = None
    registry_recent_days: int = 30
    registry_allowlist: tuple[str, ...] = ()
    traffic_jitter_enabled: bool = False
    traffic_jitter_min_ms: int = 0
    traffic_jitter_max_ms: int = 0
    honey_token_enabled: bool = False
    honey_token_key_path: Path | None = None
    hybrid_summarize_enabled: bool = False
    hybrid_summarize_model: str = "llama3.2"
    hybrid_summarize_min_chars: int = 4000
    hybrid_summarize_fail_closed: bool = True
    hybrid_summarize_num_ctx: int = 2048
    ast_anonymize_enabled: bool = False
    ast_anonymize_identifiers: tuple[tuple[str, str], ...] = ()
    code_contract_only_enabled: bool = False
    credentialed_tools_enabled: bool = False
    credentialed_tools: tuple[CredentialedToolConfig, ...] = ()


def default_config(home: Path | None = None) -> dict[str, Any]:
    base = home or Path.home()
    return {
        "provider": "openrouter",
        "model": "openrouter/auto",
        "project_root": str(Path.cwd().resolve()),
        "allowed_domains": [],
        "max_request_bytes": 2_000_000,
        "max_response_bytes": 8_000_000,
        "require_local_auth": True,
        "key_source": "env",
        "registry_checks": False,
        "local_scan_enabled": False,
        "indonesian_pii_redaction_enabled": False,
        "native_anthropic_enabled": False,
        "native_gemini_enabled": False,
        "mcp_enabled": False,
        "a2a_enabled": False,
        "agentic_enabled": False,
        "agentic_max_steps": 6,
        "agentic_max_file_bytes": 200_000,
        "agent_restore_secrets_mode": "block_unsafe",
        "credentialed_tools_enabled": False,
        "credentialed_tools": [],
        "injection_guard_enabled": True,
        "bare_sensitive_name_block": True,
        "foreign_absolute_path_block": True,
        "encoded_secret_check_enabled": False,
        "provenance_signing_enabled": False,
        "traffic_jitter_enabled": False,
        "traffic_jitter_min_ms": 0,
        "traffic_jitter_max_ms": 0,
        "registry_recent_days": 30,
        "registry_allowlist": [],
        "honey_token_enabled": False,
        "hybrid_summarize_enabled": False,
        "hybrid_summarize_model": "llama3.2",
        "hybrid_summarize_min_chars": 4000,
        "hybrid_summarize_fail_closed": True,
        "hybrid_summarize_num_ctx": 2048,
        "ast_anonymize_enabled": False,
        "ast_anonymize_identifiers": {},
        "code_contract_only_enabled": False,
        "custom_providers": [],
        "audit_path": str(base / ".frostgate" / "audit.jsonl"),
        "token_path": str(base / ".frostgate" / "local-token"),
        "provenance_key_path": str(base / ".frostgate" / "provenance-key"),
        "honey_token_key_path": str(base / ".frostgate" / "honey-token-key"),
        "registry_cache_path": str(base / ".frostgate" / "registry-cache.sqlite"),
    }


def validate_custom_provider(name: str, url: str) -> tuple[str, str]:
    """Validate a configured custom OpenAI-compatible endpoint, never payload URLs."""
    if (
        not isinstance(name, str)
        or not _PROVIDER_NAME_RE.fullmatch(name)
        or name in _ALLOWED_PROVIDERS
    ):
        raise ConfigurationError("Custom provider name must be a unique lowercase identifier")
    if not isinstance(url, str) or len(url) > 2048 or any(ord(ch) < 32 for ch in url):
        raise ConfigurationError("Custom provider URL is invalid")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigurationError("Custom provider URL is invalid") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
        or not parsed.path.endswith("/chat/completions")
        or hostname.lower() in {"localhost", "localhost.localdomain"}
        or hostname.lower().endswith((".localhost", ".local", ".internal", ".test"))
    ):
        raise ConfigurationError(
            "Custom provider URL must be a public HTTPS chat-completions endpoint without credentials, query, or fragment"
        )
    try:
        hostname.encode("idna")
    except UnicodeError:
        raise ConfigurationError("Custom provider host is invalid") from None
    return name, url


def validate_custom_responses_provider(name: str, url: str) -> tuple[str, str]:
    """Validate an explicitly configured native Responses API endpoint."""
    if (
        not isinstance(name, str)
        or not _PROVIDER_NAME_RE.fullmatch(name)
        or name in _ALLOWED_PROVIDERS
    ):
        raise ConfigurationError("Custom provider name must be a unique lowercase identifier")
    if not isinstance(url, str) or len(url) > 2048 or any(ord(ch) < 32 for ch in url):
        raise ConfigurationError("Custom Responses URL is invalid")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigurationError("Custom Responses URL is invalid") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
        or not parsed.path.endswith("/responses")
        or hostname.lower() in {"localhost", "localhost.localdomain"}
        or hostname.lower().endswith((".localhost", ".local", ".internal", ".test"))
    ):
        raise ConfigurationError(
            "Custom Responses URL must be a public HTTPS /responses endpoint without credentials, query, or fragment"
        )
    try:
        hostname.encode("idna")
    except UnicodeError:
        raise ConfigurationError("Custom provider host is invalid") from None
    return name, url


def validate_custom_models_provider(name: str, url: str) -> tuple[str, str]:
    """Validate an explicitly configured OpenAI-compatible models-list endpoint."""
    if (
        not isinstance(name, str)
        or not _PROVIDER_NAME_RE.fullmatch(name)
        or name in _ALLOWED_PROVIDERS
    ):
        raise ConfigurationError("Custom provider name must be a unique lowercase identifier")
    if not isinstance(url, str) or len(url) > 2048 or any(ord(ch) < 32 for ch in url):
        raise ConfigurationError("Custom models URL is invalid")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigurationError("Custom models URL is invalid") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
        or not parsed.path.endswith("/models")
        or hostname.lower() in {"localhost", "localhost.localdomain"}
        or hostname.lower().endswith((".localhost", ".local", ".internal", ".test"))
    ):
        raise ConfigurationError(
            "Custom models URL must be a public HTTPS /models endpoint without credentials, query, or fragment"
        )
    try:
        hostname.encode("idna")
    except UnicodeError:
        raise ConfigurationError("Custom provider host is invalid") from None
    return name, url


def _read_privacyignore(root: Path) -> tuple[str, ...]:
    path = root / ".privacyignore"
    try:
        resolved = path.resolve(strict=False)
        resolved.relative_to(root)
        if path.is_symlink() or not path.exists():
            return ()
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 64_000:
            raise ConfigurationError(".privacyignore must be a regular file under 64 KB")
        content = path.read_text(encoding="utf-8")
    except ConfigurationError:
        raise
    except (OSError, UnicodeError, ValueError, RuntimeError):
        raise ConfigurationError("Could not safely read .privacyignore") from None
    return tuple(
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def load_settings(config_path: str | os.PathLike[str] | None = None) -> Settings:
    path = (
        Path(config_path or (Path.home() / ".frostgate" / "config.yaml"))
        .expanduser()
        .resolve(strict=False)
    )
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigurationError(
            "Frostgate is not initialized; run `frostgate init` first"
        ) from None
    except (OSError, UnicodeError, yaml.YAMLError):
        raise ConfigurationError("Configuration could not be read as valid YAML") from None
    if not isinstance(raw, dict):
        raise ConfigurationError("Configuration must be a YAML object")

    allowed_keys = set(default_config().keys())
    if set(raw) - allowed_keys:
        raise ConfigurationError("Configuration contains unsupported fields")
    merged = {**default_config(), **raw}
    custom_raw = merged["custom_providers"]
    if not isinstance(custom_raw, list) or len(custom_raw) > 32:
        raise ConfigurationError("custom_providers must be a list of at most 32 endpoints")
    custom: dict[str, str] = {}
    custom_models: dict[str, str] = {}
    custom_responses: dict[str, str] = {}
    for entry in custom_raw:
        if (
            not isinstance(entry, dict)
            or not {"name", "url"}.issubset(entry)
            or set(entry) - {"name", "url", "models_url", "responses_url"}
        ):
            raise ConfigurationError(
                "Each custom provider must contain name and url, with optional models_url and responses_url"
            )
        name, url = validate_custom_provider(entry["name"], entry["url"])
        if name in custom:
            raise ConfigurationError("Custom provider names must be unique")
        custom[name] = url
        if "models_url" in entry:
            _, models_url = validate_custom_models_provider(name, entry["models_url"])
            custom_models[name] = models_url
        if "responses_url" in entry:
            _, responses_url = validate_custom_responses_provider(name, entry["responses_url"])
            custom_responses[name] = responses_url

    tool_enabled = merged["credentialed_tools_enabled"]
    if type(tool_enabled) is not bool:
        raise ConfigurationError("credentialed_tools_enabled must be true or false")
    raw_tools = merged["credentialed_tools"]
    if not isinstance(raw_tools, list) or len(raw_tools) > 8:
        raise ConfigurationError("credentialed_tools must be a list of at most 8 operations")
    tool_names: set[str] = set()
    credentialed_tools: list[CredentialedToolConfig] = []
    for entry in raw_tools:
        allowed_tool_keys = {
            "name",
            "description",
            "endpoint",
            "credential_env",
            "parameters",
            "max_response_bytes",
        }
        if (
            not isinstance(entry, dict)
            or not {"name", "description", "endpoint", "credential_env"}.issubset(entry)
            or set(entry) - allowed_tool_keys
        ):
            raise ConfigurationError("Each credentialed tool operation has invalid fields")
        name = entry["name"]
        description = entry["description"]
        endpoint = entry["endpoint"]
        credential_env = entry["credential_env"]
        if (
            not isinstance(name, str)
            or not _TOOL_NAME_RE.fullmatch(name)
            or name in {"read_file", "list_dir", "search_text"}
            or name in tool_names
        ):
            raise ConfigurationError("Credentialed tool names must be unique safe identifiers")
        if (
            not isinstance(description, str)
            or not description.strip()
            or len(description) > 512
            or any(ord(char) < 32 for char in description)
        ):
            raise ConfigurationError("Credentialed tool description is invalid")
        if not isinstance(credential_env, str) or not _TOOL_ENV_RE.fullmatch(credential_env):
            raise ConfigurationError(
                "Credentialed tools may reference only FROSTGATE_TOOL_* environment variables"
            )
        if (
            not isinstance(endpoint, str)
            or len(endpoint) > 2048
            or any(ord(char) < 32 for char in endpoint)
        ):
            raise ConfigurationError("Credentialed tool endpoint is invalid")
        try:
            parsed_tool_url = urlsplit(endpoint)
            hostname = parsed_tool_url.hostname
            port = parsed_tool_url.port
        except ValueError:
            raise ConfigurationError("Credentialed tool endpoint is invalid") from None
        if (
            parsed_tool_url.scheme != "https"
            or not hostname
            or parsed_tool_url.username is not None
            or parsed_tool_url.password is not None
            or parsed_tool_url.query
            or parsed_tool_url.fragment
            or "?" in endpoint
            or "#" in endpoint
            or port not in (None, 443)
            or hostname.lower() in {"localhost", "localhost.localdomain"}
            or hostname.lower().endswith((".localhost", ".local", ".internal", ".test"))
        ):
            raise ConfigurationError(
                "Credentialed tool endpoint must be a fixed public HTTPS URL without query or credentials"
            )
        try:
            hostname.encode("idna")
        except UnicodeError:
            raise ConfigurationError("Credentialed tool endpoint host is invalid") from None
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None
        if literal_ip is not None and not literal_ip.is_global:
            raise ConfigurationError("Credentialed tool endpoint must not use a private IP address")

        raw_parameters = entry.get("parameters", [])
        if not isinstance(raw_parameters, list) or len(raw_parameters) > 12:
            raise ConfigurationError("Credentialed tool parameters must be a list of at most 12")
        parameters: list[CredentialedToolParameterConfig] = []
        parameter_names: set[str] = set()
        for raw_parameter in raw_parameters:
            parameter_keys = {
                "name",
                "type",
                "description",
                "required",
                "max_length",
                "minimum",
                "maximum",
            }
            if (
                not isinstance(raw_parameter, dict)
                or not {"name", "type"}.issubset(raw_parameter)
                or set(raw_parameter) - parameter_keys
            ):
                raise ConfigurationError("Credentialed tool parameter definition is invalid")
            parameter_name = raw_parameter["name"]
            value_type = raw_parameter["type"]
            parameter_description = raw_parameter.get("description", "")
            required = raw_parameter.get("required", False)
            if (
                not isinstance(parameter_name, str)
                or not _TOOL_PARAMETER_RE.fullmatch(parameter_name)
                or parameter_name in parameter_names
                or not isinstance(value_type, str)
                or value_type not in {"string", "integer"}
                or not isinstance(parameter_description, str)
                or len(parameter_description) > 256
                or any(ord(char) < 32 for char in parameter_description)
                or type(required) is not bool
            ):
                raise ConfigurationError("Credentialed tool parameter definition is invalid")
            max_length = raw_parameter.get("max_length", 256)
            minimum = raw_parameter.get("minimum")
            maximum = raw_parameter.get("maximum")
            if value_type == "string":
                if (
                    type(max_length) is not int
                    or not 1 <= max_length <= 2048
                    or minimum is not None
                    or maximum is not None
                ):
                    raise ConfigurationError("String tool parameters require a valid max_length")
            elif (
                "max_length" in raw_parameter
                or (minimum is not None and type(minimum) is not int)
                or (maximum is not None and type(maximum) is not int)
                or (minimum is not None and not -1_000_000_000 <= minimum <= 1_000_000_000)
                or (maximum is not None and not -1_000_000_000 <= maximum <= 1_000_000_000)
                or (minimum is not None and maximum is not None and minimum > maximum)
            ):
                raise ConfigurationError("Integer tool parameter bounds are invalid")
            parameter_names.add(parameter_name)
            parameters.append(
                CredentialedToolParameterConfig(
                    name=parameter_name,
                    value_type=value_type,
                    description=parameter_description,
                    required=required,
                    max_length=max_length,
                    minimum=minimum,
                    maximum=maximum,
                )
            )
        max_response_bytes = entry.get("max_response_bytes", 16_384)
        if type(max_response_bytes) is not int or not 1_024 <= max_response_bytes <= 16_384:
            raise ConfigurationError("Credentialed tool max_response_bytes must be 1024-16384")
        tool_names.add(name)
        credentialed_tools.append(
            CredentialedToolConfig(
                name=name,
                description=description.strip(),
                endpoint=endpoint,
                credential_env=credential_env,
                parameters=tuple(parameters),
                max_response_bytes=max_response_bytes,
            )
        )
    if tool_enabled and (not merged["agentic_enabled"] or not credentialed_tools):
        raise ConfigurationError(
            "credentialed_tools_enabled requires agentic_enabled and at least one configured operation"
        )

    provider = merged["provider"]
    model = merged["model"]
    if not isinstance(provider, str) or (
        provider not in _ALLOWED_PROVIDERS and provider not in custom
    ):
        raise ConfigurationError(
            "Provider must be a built-in provider or a registered custom provider"
        )
    if (
        not isinstance(model, str)
        or not model.strip()
        or len(model) > 200
        or any(ord(ch) < 32 for ch in model)
    ):
        raise ConfigurationError("Model must be a non-empty, bounded string")
    if not isinstance(merged["key_source"], str) or merged["key_source"] not in {
        "env",
        "keyring",
    }:
        raise ConfigurationError("key_source must be env or keyring")
    for key in (
        "require_local_auth",
        "registry_checks",
        "local_scan_enabled",
        "indonesian_pii_redaction_enabled",
        "native_anthropic_enabled",
        "native_gemini_enabled",
        "mcp_enabled",
        "a2a_enabled",
        "agentic_enabled",
        "credentialed_tools_enabled",
        "injection_guard_enabled",
        "bare_sensitive_name_block",
        "foreign_absolute_path_block",
        "encoded_secret_check_enabled",
        "provenance_signing_enabled",
        "traffic_jitter_enabled",
        "honey_token_enabled",
        "ast_anonymize_enabled",
        "code_contract_only_enabled",
        "hybrid_summarize_enabled",
        "hybrid_summarize_fail_closed",
    ):
        if type(merged[key]) is not bool:
            raise ConfigurationError(f"{key} must be true or false")
    if type(merged["agentic_max_steps"]) is not int or not 1 <= merged["agentic_max_steps"] <= 32:
        raise ConfigurationError("agentic_max_steps must be between 1 and 32")
    if (
        type(merged["agentic_max_file_bytes"]) is not int
        or not 1_024 <= merged["agentic_max_file_bytes"] <= 5_000_000
    ):
        raise ConfigurationError("agentic_max_file_bytes must be between 1024 and 5000000")
    agent_restore_secrets_mode = merged["agent_restore_secrets_mode"]
    if not isinstance(agent_restore_secrets_mode, str) or agent_restore_secrets_mode not in {
        "always",
        "block_unsafe",
        "placeholder_only",
    }:
        raise ConfigurationError(
            "agent_restore_secrets_mode must be always, block_unsafe, or placeholder_only"
        )
    if (
        not isinstance(merged["hybrid_summarize_model"], str)
        or not merged["hybrid_summarize_model"].strip()
        or len(merged["hybrid_summarize_model"]) > 128
    ):
        raise ConfigurationError("hybrid_summarize_model must be a non-empty bounded string")
    if (
        type(merged["hybrid_summarize_min_chars"]) is not int
        or not 256 <= merged["hybrid_summarize_min_chars"] <= 1_000_000
    ):
        raise ConfigurationError("hybrid_summarize_min_chars must be between 256 and 1000000")
    if (
        type(merged["hybrid_summarize_num_ctx"]) is not int
        or not 512 <= merged["hybrid_summarize_num_ctx"] <= 8192
    ):
        raise ConfigurationError("hybrid_summarize_num_ctx must be between 512 and 8192")
    raw_identifiers = merged["ast_anonymize_identifiers"]
    if not isinstance(raw_identifiers, dict) or len(raw_identifiers) > 512:
        raise ConfigurationError(
            "ast_anonymize_identifiers must be a mapping of at most 512 entries"
        )
    identifiers: list[tuple[str, str]] = []
    replacement_names: set[str] = set()
    for identifier_key, replacement in raw_identifiers.items():
        if (
            not isinstance(identifier_key, str)
            or not _AST_IDENTIFIER_RE.fullmatch(identifier_key)
            or not isinstance(replacement, str)
            or not _AST_IDENTIFIER_RE.fullmatch(replacement)
        ):
            raise ConfigurationError(
                "ast_anonymize_identifiers keys and values must be valid identifiers"
            )
        if replacement in replacement_names:
            raise ConfigurationError(
                "ast_anonymize_identifiers must not map multiple names to the same target"
            )
        replacement_names.add(replacement)
        identifiers.append((identifier_key, replacement))
    for key in ("max_request_bytes", "max_response_bytes"):
        if type(merged[key]) is not int or not 1024 <= merged[key] <= 64_000_000:
            raise ConfigurationError(f"{key} must be between 1024 and 64000000")
    for key in ("traffic_jitter_min_ms", "traffic_jitter_max_ms"):
        if type(merged[key]) is not int or not 0 <= merged[key] <= 2000:
            raise ConfigurationError(f"{key} must be between 0 and 2000")
    if merged["traffic_jitter_min_ms"] > merged["traffic_jitter_max_ms"]:
        raise ConfigurationError("traffic_jitter_min_ms must not exceed traffic_jitter_max_ms")

    root = Path(merged["project_root"]).expanduser().resolve(strict=False)
    if not root.is_dir():
        raise ConfigurationError("project_root must be an existing directory")
    domains = merged["allowed_domains"]
    if not isinstance(domains, list) or any(
        not isinstance(item, str) or len(item) > 253 for item in domains
    ):
        raise ConfigurationError("allowed_domains must be a list of domain strings")
    rules = _read_privacyignore(root)
    provenance_key_raw = merged["provenance_key_path"]
    if not isinstance(provenance_key_raw, str) or not provenance_key_raw.strip():
        raise ConfigurationError("provenance_key_path must be a non-empty path string")
    honey_token_key_raw = merged["honey_token_key_path"]
    if not isinstance(honey_token_key_raw, str) or not honey_token_key_raw.strip():
        raise ConfigurationError("honey_token_key_path must be a non-empty path string")
    registry_cache_raw = merged["registry_cache_path"]
    if registry_cache_raw is not None and (
        not isinstance(registry_cache_raw, str) or not registry_cache_raw.strip()
    ):
        raise ConfigurationError("registry_cache_path must be a non-empty path string or null")
    registry_recent_days = merged["registry_recent_days"]
    if type(registry_recent_days) is not int or not 0 <= registry_recent_days <= 365:
        raise ConfigurationError("registry_recent_days must be an integer between 0 and 365")
    raw_registry_allowlist = merged["registry_allowlist"]
    if not isinstance(raw_registry_allowlist, list) or len(raw_registry_allowlist) > 256:
        raise ConfigurationError("registry_allowlist must be a list of at most 256 entries")
    registry_allowlist: list[str] = []
    for entry in raw_registry_allowlist:
        if not isinstance(entry, str) or len(entry) > 256:
            raise ConfigurationError("registry_allowlist entries must be bounded strings")
        ecosystem, separator, package = entry.partition(":")
        normalized: str | None = None
        if (
            separator
            and ecosystem == "pypi"
            and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,213})", package)
        ):
            normalized = re.sub(r"[-_.]+", "-", package).lower()
        elif separator and ecosystem == "npm":
            candidate = package.lower()
            if len(candidate) <= 214 and re.fullmatch(
                r"(?:@[a-z0-9][a-z0-9._~-]{0,213}/)?[a-z0-9][a-z0-9._~-]{0,213}",
                candidate,
            ):
                normalized = candidate
        if normalized is None:
            raise ConfigurationError(
                "registry_allowlist entries must be valid pypi:name or npm:name identifiers"
            )
        registry_allowlist.append(f"{ecosystem}:{normalized}")
    return Settings(
        config_path=path,
        project_root=root,
        provider=provider,
        model=model.strip(),
        allowed_domains=tuple(domains),
        privacyignore_rules=(*_DEFAULT_PRIVACY_RULES, *rules),
        max_request_bytes=merged["max_request_bytes"],
        max_response_bytes=merged["max_response_bytes"],
        audit_path=Path(os.path.abspath(Path(merged["audit_path"]).expanduser())),
        token_path=Path(os.path.abspath(Path(merged["token_path"]).expanduser())),
        require_local_auth=merged["require_local_auth"],
        key_source=merged["key_source"],
        registry_checks=merged["registry_checks"],
        local_scan_enabled=merged["local_scan_enabled"],
        indonesian_pii_redaction_enabled=merged["indonesian_pii_redaction_enabled"],
        custom_provider_urls=tuple(custom.items()),
        custom_models_urls=tuple(custom_models.items()),
        custom_responses_urls=tuple(custom_responses.items()),
        native_anthropic_enabled=merged["native_anthropic_enabled"],
        native_gemini_enabled=merged["native_gemini_enabled"],
        mcp_enabled=merged["mcp_enabled"],
        a2a_enabled=merged["a2a_enabled"],
        agentic_enabled=merged["agentic_enabled"],
        agentic_max_steps=merged["agentic_max_steps"],
        agentic_max_file_bytes=merged["agentic_max_file_bytes"],
        agent_restore_secrets_mode=agent_restore_secrets_mode,
        injection_guard_enabled=merged["injection_guard_enabled"],
        bare_sensitive_name_block=merged["bare_sensitive_name_block"],
        foreign_absolute_path_block=merged["foreign_absolute_path_block"],
        encoded_secret_check_enabled=merged["encoded_secret_check_enabled"],
        provenance_signing_enabled=merged["provenance_signing_enabled"],
        provenance_key_path=Path(os.path.abspath(Path(provenance_key_raw).expanduser())),
        registry_cache_path=(
            None
            if registry_cache_raw is None
            else Path(os.path.abspath(Path(registry_cache_raw).expanduser()))
        ),
        registry_recent_days=registry_recent_days,
        registry_allowlist=tuple(dict.fromkeys(registry_allowlist)),
        traffic_jitter_enabled=merged["traffic_jitter_enabled"],
        traffic_jitter_min_ms=merged["traffic_jitter_min_ms"],
        traffic_jitter_max_ms=merged["traffic_jitter_max_ms"],
        honey_token_enabled=merged["honey_token_enabled"],
        honey_token_key_path=Path(os.path.abspath(Path(honey_token_key_raw).expanduser())),
        ast_anonymize_enabled=merged["ast_anonymize_enabled"],
        ast_anonymize_identifiers=tuple(identifiers),
        code_contract_only_enabled=merged["code_contract_only_enabled"],
        hybrid_summarize_enabled=merged["hybrid_summarize_enabled"],
        hybrid_summarize_model=merged["hybrid_summarize_model"].strip(),
        hybrid_summarize_min_chars=merged["hybrid_summarize_min_chars"],
        hybrid_summarize_fail_closed=merged["hybrid_summarize_fail_closed"],
        hybrid_summarize_num_ctx=merged["hybrid_summarize_num_ctx"],
        credentialed_tools_enabled=tool_enabled,
        credentialed_tools=tuple(credentialed_tools),
    )


def read_local_token(settings: Settings) -> str | None:
    """Read an owner-only token file; never return its contents in an error."""
    if not settings.require_local_auth:
        return None
    fd: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(settings.token_path, flags)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 512
        ):
            raise ConfigurationError(
                "Local auth token file must be a private regular file owned by this user"
            )
        with os.fdopen(fd, "r", encoding="ascii") as source:
            fd = None
            token = source.read(513).strip()
    except FileNotFoundError:
        raise ConfigurationError(
            "Local auth token file is missing; run `frostgate init` again"
        ) from None
    except ConfigurationError:
        raise
    except (OSError, UnicodeError):
        raise ConfigurationError("Local auth token file could not be read safely") from None
    finally:
        if fd is not None:
            os.close(fd)
    if len(token) < 32 or len(token) > 512:
        raise ConfigurationError("Local auth token file has an invalid format")
    return token


def resolve_provider_key(settings: Settings, provider: str | None = None) -> str | None:
    """Resolve a key only from the explicitly selected environment/keyring source."""
    selected_provider = provider or settings.provider
    if selected_provider == "ollama":
        return None
    if settings.key_source == "env":
        specific = {
            "openai": "FROSTGATE_OPENAI_API_KEY",
            "openrouter": "FROSTGATE_OPENROUTER_API_KEY",
            "groq": "FROSTGATE_GROQ_API_KEY",
            "google": "FROSTGATE_GOOGLE_API_KEY",
            "anthropic": "FROSTGATE_ANTHROPIC_API_KEY",
            "cerebras": "FROSTGATE_CEREBRAS_API_KEY",
            "litellm": "FROSTGATE_LITELLM_API_KEY",
        }.get(
            selected_provider,
            f"FROSTGATE_CUSTOM_{selected_provider.upper().replace('-', '_')}_API_KEY",
        )
        value = os.environ.get(specific)
        return value.strip() if isinstance(value, str) and value.strip() else None
    try:
        import keyring

        value = keyring.get_password("frostgate-proxy", selected_provider)
        return value if isinstance(value, str) and value.strip() else None
    except Exception:
        return None
