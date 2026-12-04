"""Host-side credential injection for explicitly configured read-only API tools.

This module never accepts a destination URL, HTTP method, header, or credential
from the model. Each operation is fixed in trusted local Frostgate config and
uses a named environment variable only inside the local tool executor. It is
not a general-purpose HTTP proxy or a guarantee against malicious endpoints.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
from typing import Any
from urllib.parse import urlsplit

from frostgate.agent.tools import ToolError
from frostgate.config import CredentialedToolConfig
from frostgate.egress.encoded_secret_guard import find_encoded_secrets

__all__ = [
    "CredentialedToolSecretBlocked",
    "credentialed_tool_specs",
    "execute_credentialed_tool",
]

_TIMEOUT_SECONDS = 10.0
_MAX_OUTBOUND_RESULT_BYTES = 16_384


class CredentialedToolSecretBlocked(ToolError):
    """An API response matched the locally injected credential or an encoding."""


def credentialed_tool_specs(
    configured: tuple[CredentialedToolConfig, ...],
) -> list[dict[str, Any]]:
    """Build model-visible schemas without exposing endpoints or credential names."""
    result: list[dict[str, Any]] = []
    for tool in configured:
        properties: dict[str, dict[str, Any]] = {}
        required: list[str] = []
        for parameter in tool.parameters:
            properties[parameter.name] = {
                "type": parameter.value_type,
                "description": parameter.description,
            }
            if parameter.value_type == "string":
                properties[parameter.name]["maxLength"] = parameter.max_length
            else:
                if parameter.minimum is not None:
                    properties[parameter.name]["minimum"] = parameter.minimum
                if parameter.maximum is not None:
                    properties[parameter.name]["maximum"] = parameter.maximum
            if parameter.required:
                required.append(parameter.name)
        result.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                        "additionalProperties": False,
                    },
                },
            }
        )
    return result


def _validated_query(
    tool: CredentialedToolConfig,
    arguments: dict[str, Any],
    credential: str,
) -> dict[str, str | int]:
    parameters = {item.name: item for item in tool.parameters}
    if set(arguments) - set(parameters):
        raise ToolError("tool arguments are invalid")
    query: dict[str, str | int] = {}
    for parameter in tool.parameters:
        if parameter.name not in arguments:
            if parameter.required:
                raise ToolError("tool arguments are incomplete")
            continue
        value = arguments[parameter.name]
        if parameter.value_type == "string":
            if (
                not isinstance(value, str)
                or len(value) > parameter.max_length
                or any(ord(char) < 32 for char in value)
                or credential in value
            ):
                raise ToolError("tool arguments are invalid")
        else:
            if (
                type(value) is not int
                or (parameter.minimum is not None and value < parameter.minimum)
                or (parameter.maximum is not None and value > parameter.maximum)
            ):
                raise ToolError("tool arguments are invalid")
        query[parameter.name] = value
    return query


async def _validate_public_endpoint(endpoint: str) -> None:
    """Recheck a configured endpoint and reject non-public DNS answers.

    DNS is checked immediately before the request. The HTTP client resolves the
    hostname again, so DNS rebinding/TOCTOU is a documented residual risk.
    """
    try:
        parsed = urlsplit(endpoint)
        hostname = parsed.hostname
        port = parsed.port or 443
    except (TypeError, ValueError):
        raise ToolError("configured tool destination is invalid") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port != 443
    ):
        raise ToolError("configured tool destination is invalid")
    try:
        records = await asyncio.to_thread(socket.getaddrinfo, hostname, port, 0, socket.SOCK_STREAM)
        addresses = {record[4][0] for record in records}
        if not addresses or any(
            not ipaddress.ip_address(address).is_global for address in addresses
        ):
            raise ToolError("configured tool destination is not public")
    except ToolError:
        raise
    except (OSError, ValueError, TypeError):
        raise ToolError("configured tool destination could not be verified") from None


async def _read_response(
    client: Any,
    endpoint: str,
    headers: dict[str, str],
    query: dict[str, Any],
    max_bytes: int,
) -> tuple[int, str, bytes]:
    """Fetch one fixed GET operation with redirects disabled and a response cap."""
    stream_method = getattr(client, "stream", None)
    if callable(stream_method):
        async with stream_method(
            "GET",
            endpoint,
            params=query,
            headers=headers,
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as response:
            status = getattr(response, "status_code", None)
            response_headers = getattr(response, "headers", {})
            content_type = str(response_headers.get("content-type", "")).lower()
            length = response_headers.get("content-length")
            if isinstance(length, str) and length.isdigit() and int(length) > max_bytes:
                raise ToolError("tool response exceeded its safety limit")
            chunks: list[bytes] = []
            received = 0
            async for chunk in response.aiter_bytes():
                received += len(chunk)
                if received > max_bytes:
                    raise ToolError("tool response exceeded its safety limit")
                chunks.append(chunk)
            return status if isinstance(status, int) else 0, content_type, b"".join(chunks)

    response = await client.get(
        endpoint,
        params=query,
        headers=headers,
        timeout=_TIMEOUT_SECONDS,
        follow_redirects=False,
    )
    status = getattr(response, "status_code", None)
    response_headers = getattr(response, "headers", {})
    content_type = str(response_headers.get("content-type", "")).lower()
    raw = getattr(response, "content", None)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > max_bytes:
        raise ToolError("tool response exceeded its safety limit")
    return status if isinstance(status, int) else 0, content_type, bytes(raw)


async def execute_credentialed_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    configured: tuple[CredentialedToolConfig, ...],
    client: Any,
    max_result_bytes: int = _MAX_OUTBOUND_RESULT_BYTES,
) -> dict[str, Any] | list[Any]:
    """Execute one configured read-only API operation at the local host boundary.

    The model selects only an operation name and schema-validated query values.
    The endpoint and Bearer credential are selected locally from trusted config
    and the process environment. The raw credential is never included in a tool
    result, model-visible schema, or error message.
    """
    if not isinstance(name, str) or not isinstance(arguments, dict):
        raise ToolError("tool call is invalid")
    tool = next((item for item in configured if item.name == name), None)
    if tool is None:
        raise ToolError("unknown outbound tool")
    credential = os.environ.get(tool.credential_env, "")
    if (
        not credential
        or not 8 <= len(credential) <= 4_096
        or not credential.isascii()
        or any(not 33 <= ord(char) <= 126 for char in credential)
    ):
        raise ToolError("outbound tool credential is unavailable")
    query = _validated_query(tool, arguments, credential)
    if type(max_result_bytes) is not int or not 1 <= max_result_bytes <= _MAX_OUTBOUND_RESULT_BYTES:
        raise ToolError("tool result budget is invalid")

    await _validate_public_endpoint(tool.endpoint)
    try:
        status, content_type, raw = await _read_response(
            client,
            tool.endpoint,
            {"Accept": "application/json", "Authorization": f"Bearer {credential}"},
            query,
            min(tool.max_response_bytes, max_result_bytes),
        )
    except ToolError:
        raise
    except Exception:
        raise ToolError("outbound tool failed safely") from None

    if status < 200 or status >= 300:
        raise ToolError("outbound tool returned an unsuccessful response")
    if "json" not in content_type:
        raise ToolError("outbound tool response was refused")
    try:
        payload = json.loads(raw)
        if not isinstance(payload, (dict, list)):
            raise ValueError("expected a JSON object or list")
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise ToolError("outbound tool returned an invalid response") from None
    if find_encoded_secrets(serialized, (credential,)):
        raise CredentialedToolSecretBlocked("outbound tool response was refused")
    if len(serialized.encode("utf-8")) > max_result_bytes:
        raise ToolError("outbound tool response was refused")
    return payload
