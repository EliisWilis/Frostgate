"""FastAPI application implementing Frostgate's buffered security pipeline."""

from __future__ import annotations

import asyncio
import copy
import hmac
import json
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from frostgate.agent import run_agent_loop
from frostgate.agent_catalog import (
    AGENT_LABELS,
    AgentModelError,
    agent_catalog_path,
    api_model_rows,
    load_snapshot,
    resolve_agent_model,
)
from frostgate.audit import append_event
from frostgate.config import Settings, read_local_token, resolve_provider_key
from frostgate.egress.egress_firewall import (
    inspect_final_output,
    inspect_output,
    inspect_sse_frames,
)
from frostgate.egress.encoded_secret_guard import find_encoded_secrets
from frostgate.egress.placeholder_context_guard import find_unsafe_placeholder_contexts
from frostgate.egress.provenance import (
    load_key,
    provenance_header,
    sign_bytes,
    sign_json,
)
from frostgate.egress.reconstructor import reconstruct
from frostgate.egress.slopsquat_guard import check_packages, extract_packages
from frostgate.ingress.ast_anonymizer import anonymize_code_blocks
from frostgate.ingress.blast_radius import inspect_messages
from frostgate.ingress.code_contract import contract_only_code_blocks
from frostgate.ingress.honey_token import generate_canary, inject_canary, remove_canary
from frostgate.ingress.injection_guard import sanitize_injection
from frostgate.ingress.secret_redactor import SessionVault, redact_text
from frostgate.local_scanner import (
    ScannerUnavailable,
    ScanRejected,
    build_default_scanners,
    scan_input,
    scan_output,
)
from frostgate.mcp_server import handle_request as handle_mcp_request
from frostgate.protocol_adapters import (
    anthropic_to_chat,
    chat_to_anthropic,
    chat_to_anthropic_sse,
    chat_to_gemini,
    chat_to_gemini_sse,
    gemini_to_chat,
)
from frostgate.routing.hybrid_splitter import summarize_locally
from frostgate.routing.native_protocols import (
    forward_anthropic_messages,
    forward_gemini_generate_content,
)
from frostgate.routing.privacy_router import (
    ProviderRequestError,
    forward_chat,
    forward_models,
    forward_responses,
)
from frostgate.routing.quota_radar import ProviderRadar
from frostgate.routing.traffic_shaper import apply_jitter

_SECRET_PLACEHOLDER_RE = re.compile(r"__FROSTGATE_SEC_\d{3,}__")
_ALLOWED_ROLES = {"system", "developer", "user", "assistant", "tool"}


class PolicyBlocked(Exception):
    def __init__(
        self,
        rules: list[str],
        *,
        public_message: str = "Request blocked by Frostgate policy",
    ) -> None:
        super().__init__(public_message)
        self.rules = rules[:32]


class AuditUnavailable(RuntimeError):
    """An event could not be recorded; callers must not receive a normal result."""


class RequestSizeLimitMiddleware:
    """Bound request buffering, including chunked bodies without Content-Length."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or not (
                scope.get("path")
                in {
                    "/mcp",
                    "/a2a",
                    "/a2a/",
                    "/v1/chat/completions",
                    "/v1/responses",
                    "/v1/messages",
                    "/v1/frostgate/agent",
                }
                or str(scope.get("path", "")).startswith("/v1beta/models/")
            )
        ):
            await self.app(scope, receive, send)
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        length = headers.get(b"content-length")
        if length is not None:
            try:
                if int(length) > self.max_bytes:
                    await self._too_large(send)
                    return
            except ValueError:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send(
                    {
                        "type": "http.response.body",
                        "body": b'{"error":{"type":"invalid_request","message":"Invalid Content-Length"}}',
                    }
                )
                return
        buffered: list[dict[str, Any]] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await self._too_large(send)
                return
            buffered.append(message)
            if not message.get("more_body", False):
                break
        index = 0

        async def replay_receive() -> dict[str, Any]:
            nonlocal index
            if index < len(buffered):
                item = buffered[index]
                index += 1
                return item
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _too_large(send: Any) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": b'{"error":{"type":"request_too_large","message":"Request body exceeds configured size limit"}}',
            }
        )


def _transform_strings(value: Any, transform: Any) -> Any:
    if isinstance(value, str):
        return transform(value)
    if isinstance(value, list):
        return [_transform_strings(item, transform) for item in value]
    if isinstance(value, dict):
        return {key: _transform_strings(item, transform) for key, item in value.items()}
    return value


def _all_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _all_strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _all_strings(item)]
    return []


def _sanitize_ingress(settings: Settings, value: Any) -> tuple[Any, int]:
    """Strip invisible control sequences from every string when enabled."""
    if not settings.injection_guard_enabled:
        return value, 0
    removed = 0

    def sanitize(item: str) -> str:
        nonlocal removed
        cleaned, counts = sanitize_injection(item)
        removed += sum(counts.values())
        return cleaned

    return _transform_strings(value, sanitize), removed


def _validate_chat_payload(payload: Any) -> tuple[list[dict[str, Any]], bool]:
    if not isinstance(payload, dict):
        raise ValueError("JSON request body must be an object")
    model = payload.get("model")
    messages = payload.get("messages")
    stream = payload.get("stream", False)
    if not isinstance(model, str) or not model.strip() or len(model) > 200:
        raise ValueError("model must be a non-empty string of at most 200 characters")
    if not isinstance(messages, list) or not 1 <= len(messages) <= 100:
        raise ValueError("messages must contain between 1 and 100 entries")
    if type(stream) is not bool:
        raise ValueError("stream must be true or false")
    for message in messages:
        if not isinstance(message, dict) or message.get("role") not in _ALLOWED_ROLES:
            raise ValueError("each message must have a supported role")
        if "content" not in message and message.get("role") != "assistant":
            raise ValueError("each non-assistant message must include content")
    return messages, stream


def _assistant_texts(response_body: dict[str, Any]) -> list[str]:
    choices = response_body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ProviderRequestError("provider returned no chat choices")
    found: list[str] = []
    for choice in choices:
        if not isinstance(choice, dict):
            raise ProviderRequestError("provider returned an invalid chat choice")
        message = choice.get("message")
        if not isinstance(message, dict):
            raise ProviderRequestError("provider returned an invalid chat message")
        found.extend(_all_strings(message))
    return found


def _collect_vault_mapping(redacted: Any, vault: SessionVault) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for text in _all_strings(redacted):
        for match in _SECRET_PLACEHOLDER_RE.finditer(text):
            secret = vault.resolve(match.group(0))
            if secret is not None:
                mapping[match.group(0)] = secret
    return mapping


def _inject_chat_canary(payload: dict[str, Any], canary: str) -> int:
    """Append a canary to the last string-content user message, if any.

    Returns the number of messages modified (0 or 1). A payload with no
    string-content user message receives no canary; injection never raises.
    """
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        return 0
    for message in reversed(messages):
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            message["content"] = inject_canary(message["content"], canary, enabled=True)
            return 1
    return 0


def _strip_canaries(value: str, canary: str | None) -> tuple[str, int]:
    """Remove a registered canary from text, returning the removed count."""
    if canary is None:
        return value, 0
    return remove_canary(value), value.count(canary)


def _anonymizer_maps(
    settings: Settings,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return ``(forward_map, reverse_map)`` for AST identifier masking.

    The forward map renames identifiers in fenced code; the reverse map restores
    them on output. An empty map pair means anonymization is disabled.
    """
    if not settings.ast_anonymize_enabled or not settings.ast_anonymize_identifiers:
        return {}, {}
    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    for original, replacement in settings.ast_anonymize_identifiers:
        if original and replacement and replacement not in reverse:
            forward[original] = replacement
            reverse[replacement] = original
    return forward, reverse


def _apply_code_contract(settings: Settings, payload: Any) -> tuple[Any, int]:
    """Reduce fenced code to public Python contracts when opted in."""
    if not settings.code_contract_only_enabled:
        return payload, 0
    count = 0

    def contract(value: str) -> str:
        nonlocal count
        cleaned, blocks = contract_only_code_blocks(value, enabled=True)
        count += blocks
        return cleaned

    return _transform_strings(payload, contract), count


def _replace_assistant_strings(response_body: dict[str, Any], transform: Any) -> dict[str, Any]:
    result = copy.deepcopy(response_body)
    for choice in result.get("choices", []):
        if isinstance(choice, dict) and isinstance(choice.get("message"), dict):
            choice["message"] = _transform_strings(choice["message"], transform)
    return result


def _chat_sse_bytes(body: dict[str, Any]) -> bytes:
    """Serialize one buffered chat response into the exact replayed SSE bytes."""
    try:
        choices = body["choices"]
        if not isinstance(choices, list) or not choices:
            raise ValueError("no choices")
        frames: list[str] = []
        for position, choice in enumerate(choices):
            if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
                raise ValueError("invalid choice")
            message = choice["message"]
            delta: dict[str, Any] = {"role": "assistant"}
            for key in ("content", "tool_calls", "refusal", "function_call"):
                if key in message:
                    delta[key] = message[key]
            chunk = {
                "id": body.get("id", "chatcmpl-frostgate"),
                "object": "chat.completion.chunk",
                "created": body.get("created", int(time.time())),
                "model": body.get("model", "frostgate"),
                "choices": [
                    {
                        "index": choice.get("index", position),
                        "delta": delta,
                        "finish_reason": choice.get("finish_reason", "stop"),
                    }
                ],
            }
            frames.append(
                "data: " + json.dumps(chunk, separators=(",", ":"), ensure_ascii=False) + "\n\n"
            )
    except Exception:
        raise ProviderRequestError("provider returned an invalid streamable response") from None
    return "".join(frames).encode("utf-8") + b"data: [DONE]\n\n"


def _stream_response(
    body: dict[str, Any], headers: dict[str, str] | None = None
) -> StreamingResponse:
    """Emit a complete inspected response as a small OpenAI-compatible SSE stream."""
    payload = _chat_sse_bytes(body)

    async def events() -> AsyncIterator[bytes]:
        yield payload

    response_headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    response_headers.update(headers or {})
    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers=response_headers,
    )


def _validate_responses_payload(payload: Any) -> bool:
    if not isinstance(payload, dict):
        raise ValueError("JSON request body must be an object")
    model = payload.get("model")
    input_value = payload.get("input")
    stream = payload.get("stream", False)
    if not isinstance(model, str) or not model.strip() or len(model) > 200:
        raise ValueError("model must be a non-empty string of at most 200 characters")
    if not isinstance(input_value, (str, list)) or (
        isinstance(input_value, list) and len(input_value) > 1000
    ):
        raise ValueError("input must be a string or an array with at most 1000 entries")
    if type(stream) is not bool:
        raise ValueError("stream must be true or false")
    if payload.get("background") is True:
        raise ValueError("background Responses are not supported by this gateway")
    return stream


def _parse_response_sse(raw: bytes) -> list[dict[str, Any]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ProviderRequestError("provider returned an invalid Responses stream") from None
    events: list[dict[str, Any]] = []
    for frame in re.split(r"\r?\n\r?\n", text):
        if not frame.strip():
            continue
        lines = frame.splitlines()
        event_name = next((line[6:] for line in lines if line.startswith("event:")), "")
        data_lines = [line[5:].lstrip(" ") for line in lines if line.startswith("data:")]
        if not data_lines:
            events.append({"lines": lines, "event": event_name, "data": None})
            continue
        try:
            data = json.loads("\n".join(data_lines))
        except (json.JSONDecodeError, UnicodeError):
            raise ProviderRequestError("provider returned an invalid Responses event") from None
        if not isinstance(data, dict):
            raise ProviderRequestError("provider returned an invalid Responses event")
        events.append({"lines": lines, "event": event_name, "data": data})
    return events


def _completed_response(events: list[dict[str, Any]]) -> dict[str, Any]:
    completed: dict[str, Any] | None = None
    for event in events:
        data = event.get("data")
        name = event.get("event")
        if completed is not None:
            raise ProviderRequestError("provider Responses stream continued after completion")
        if name == "error" or (
            isinstance(data, dict) and data.get("type") in {"error", "response.failed"}
        ):
            raise ProviderRequestError("provider Responses stream did not complete successfully")
        if name == "response.completed" or (
            isinstance(data, dict) and data.get("type") == "response.completed"
        ):
            response = data.get("response") if isinstance(data, dict) else None
            if not isinstance(response, dict) or not isinstance(response.get("output"), list):
                raise ProviderRequestError("provider returned an invalid completed response")
            completed = response
    if completed is None:
        raise ProviderRequestError("provider Responses stream ended without a completion event")
    return completed


def _responses_sse_strings(events: list[dict[str, Any]]) -> list[str]:
    """Collect every text value that will be exposed in a replayed SSE frame."""
    output: list[str] = []
    for event in events:
        output.extend(_all_strings(event.get("data")))
        event_name = event.get("event")
        if isinstance(event_name, str):
            output.append(event_name)
        lines = event.get("lines", [])
        if isinstance(lines, list):
            output.extend(
                line[1:].strip() for line in lines if isinstance(line, str) and line.startswith(":")
            )
    return output


def _responses_sse_inspection_text(events: list[dict[str, Any]]) -> list[str]:
    """Include parsed values, serialized objects, and replayed non-data SSE fields."""
    output = _responses_sse_strings(events)
    for event in events:
        data = event.get("data")
        if isinstance(data, dict):
            output.append(json.dumps(data, separators=(",", ":"), ensure_ascii=False))
        lines = event.get("lines", [])
        if isinstance(lines, list):
            output.extend(
                line for line in lines if isinstance(line, str) and not line.startswith("data:")
            )
    return output


def _serialize_response_sse(events: list[dict[str, Any]]) -> bytes:
    frames: list[str] = []
    for event in events:
        lines = list(event["lines"])
        data = event.get("data")
        if isinstance(data, dict):
            replaced = False
            output_lines: list[str] = []
            for line in lines:
                if line.startswith("data:"):
                    if not replaced:
                        output_lines.append(
                            "data: " + json.dumps(data, separators=(",", ":"), ensure_ascii=False)
                        )
                        replaced = True
                else:
                    output_lines.append(line)
            if not replaced:
                raise ProviderRequestError("provider returned an invalid Responses event")
            lines = output_lines
        frames.append("\n".join(lines))
    return ("\n\n".join(frames) + "\n\n").encode("utf-8")


def create_app(
    settings: Settings,
    *,
    http_client: Any | None = None,
    input_scanners: list[Any] | None = None,
    output_scanners: list[Any] | None = None,
    a2a_base_url: str | None = None,
) -> FastAPI:
    """Create the app. Inject dependencies in tests; production pools HTTPX."""
    local_token = read_local_token(settings)
    radar = ProviderRadar()
    provenance_key: bytes | None = None
    if settings.provenance_signing_enabled:
        if settings.provenance_key_path is None:
            raise RuntimeError("Provenance signing requires a configured key path")
        provenance_key = load_key(settings.provenance_key_path)
    honey_token_key: bytes | None = None
    if settings.honey_token_enabled:
        if settings.honey_token_key_path is None:
            raise RuntimeError("Honey token requires a configured key path")
        honey_token_key = load_key(settings.honey_token_key_path, purpose="Honey token")

    async def maybe_canary() -> str | None:
        if honey_token_key is None:
            return None
        return await generate_canary(honey_token_key, enabled=True, provider=settings.provider)

    def _record_observation(status_code: int, latency_ms: float) -> None:
        """Record one caller-observed provider result for radar observability.

        This only feeds the read-only quota-radar state; it never changes
        routing, retries, or provider selection.
        """
        radar.record_result(settings.provider, status_code, latency_ms)

    async def summarize_eligible_text(content: str) -> str | None:
        """Summarize one eligible prompt string, returning None when unchanged."""
        if not settings.hybrid_summarize_enabled:
            return None
        if len(content) < settings.hybrid_summarize_min_chars:
            return None
        summary = await summarize_locally(
            content,
            enabled=True,
            model=settings.hybrid_summarize_model,
            client=app.state.http_client,
            num_ctx=settings.hybrid_summarize_num_ctx,
        )
        if (
            isinstance(summary, str)
            and summary
            and summary != content
            and len(summary) <= len(content)
        ):
            return summary
        if settings.hybrid_summarize_fail_closed:
            raise PolicyBlocked(
                ["hybrid_summarizer_unavailable"],
                public_message=(
                    "Local prompt summarization failed; request blocked by "
                    "the configured fail-closed policy"
                ),
            )
        return None

    async def maybe_summarize_last_user(clean_payload: dict[str, Any]) -> int:
        """Replace the last string user message with a local loopback summary.

        Opt-in, loopback-only, and bounded. Short prompts are left untouched.
        If an eligible prompt cannot be summarized, the request is blocked when
        ``hybrid_summarize_fail_closed`` is enabled; otherwise it is forwarded
        unchanged. The local Ollama instance receives the prompt text, which is
        a disclosure and not a privacy guarantee.
        """
        if not settings.hybrid_summarize_enabled:
            return 0
        messages = clean_payload.get("messages")
        if not isinstance(messages, list) or not messages:
            return 0
        for message in reversed(messages):
            if (
                isinstance(message, dict)
                and message.get("role") == "user"
                and isinstance(message.get("content"), str)
            ):
                content = message["content"]
                summary = await summarize_eligible_text(content)
                if summary is not None:
                    message["content"] = summary
                    return 1
                break
        return 0

    async def maybe_summarize_protocol_input(payload: dict[str, Any], protocol: str) -> int:
        """Summarize the last user text without changing protocol payload structure."""
        if not settings.hybrid_summarize_enabled:
            return 0
        if protocol == "responses":
            items = payload.get("input")
            if isinstance(items, str):
                summary = await summarize_eligible_text(items)
                if summary is not None:
                    payload["input"] = summary
                    return 1
                return 0
            if isinstance(items, list):
                for item in reversed(items):
                    if not isinstance(item, dict) or item.get("role", "user") != "user":
                        continue
                    content = item.get("content")
                    if isinstance(content, str):
                        summary = await summarize_eligible_text(content)
                        if summary is not None:
                            item["content"] = summary
                            return 1
                        return 0
                    if isinstance(content, list):
                        for block in reversed(content):
                            if isinstance(block, dict) and isinstance(block.get("text"), str):
                                summary = await summarize_eligible_text(block["text"])
                                if summary is not None:
                                    block["text"] = summary
                                    return 1
                                return 0
                return 0
        elif protocol == "anthropic":
            messages = payload.get("messages")
            if isinstance(messages, list):
                for message in reversed(messages):
                    if not isinstance(message, dict) or message.get("role") != "user":
                        continue
                    content = message.get("content")
                    if isinstance(content, str):
                        summary = await summarize_eligible_text(content)
                        if summary is not None:
                            message["content"] = summary
                            return 1
                        return 0
                    if isinstance(content, list):
                        for block in reversed(content):
                            if isinstance(block, dict) and isinstance(block.get("text"), str):
                                summary = await summarize_eligible_text(block["text"])
                                if summary is not None:
                                    block["text"] = summary
                                    return 1
                                return 0
        elif protocol == "gemini":
            contents = payload.get("contents")
            if isinstance(contents, list):
                for content in reversed(contents):
                    if not isinstance(content, dict) or content.get("role") != "user":
                        continue
                    parts = content.get("parts")
                    if isinstance(parts, list):
                        for part in reversed(parts):
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                summary = await summarize_eligible_text(part["text"])
                                if summary is not None:
                                    part["text"] = summary
                                    return 1
                                return 0
        return 0

    def provenance_headers(
        body: dict[str, Any] | None = None, raw: bytes | None = None
    ) -> dict[str, str]:
        if provenance_key is None:
            return {}
        signature = (
            sign_bytes(raw, provenance_key) if raw is not None else sign_json(body, provenance_key)
        )
        return provenance_header(signature, provenance_key)

    async def apply_traffic_jitter() -> None:
        """Add bounded pre-forward jitter when enabled; never model-visible."""
        if settings.traffic_jitter_enabled:
            await apply_jitter(
                settings.traffic_jitter_min_ms,
                settings.traffic_jitter_max_ms,
            )

    if settings.local_scan_enabled:
        if input_scanners is None or output_scanners is None:
            defaults_in, defaults_out = build_default_scanners()
            input_scanners = defaults_in if input_scanners is None else input_scanners
            output_scanners = defaults_out if output_scanners is None else output_scanners

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owned = None
        if http_client is None:
            try:
                import httpx
            except ImportError:
                raise RuntimeError("HTTPX is required to start Frostgate") from None
            owned = httpx.AsyncClient(
                timeout=30.0,
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                follow_redirects=False,
            )
        app.state.http_client = http_client or owned
        try:
            yield
        finally:
            if owned is not None:
                await owned.aclose()

    app = FastAPI(
        title="Frostgate LLM Proxy",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.exception_handler(AuditUnavailable)
    async def audit_unavailable_handler(_request: Request, _exc: AuditUnavailable) -> JSONResponse:
        return _audit_unavailable_response()

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=settings.max_request_bytes)

    async def require_local_auth(
        request: Request, header_names: tuple[str, ...] = ("authorization",)
    ) -> Response | None:
        if not settings.require_local_auth:
            return None
        header = request.headers.get("authorization", "")
        supplied = header[7:].strip() if header.lower().startswith("bearer ") else ""
        for header_name in header_names:
            candidate = request.headers.get(header_name, "").strip()
            if candidate and header_name != "authorization":
                supplied = candidate
                break
        if not local_token or not supplied or not hmac.compare_digest(supplied, local_token):
            return JSONResponse(
                status_code=401,
                content={
                    "error": {
                        "message": "Valid local Frostgate bearer token required",
                        "type": "authentication_error",
                    }
                },
                headers={"WWW-Authenticate": "Bearer"},
            )
        return None

    def missing_credential(provider: str | None = None) -> Response | None:
        selected = provider or settings.provider
        if selected == "ollama" or resolve_provider_key(settings, provider=selected):
            return None
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "message": "No API credential is configured for the selected provider",
                    "type": "configuration_error",
                }
            },
        )

    async def read_json_object(request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
        except Exception:
            raise ValueError("Request body must be valid JSON") from None
        if not isinstance(payload, dict):
            raise ValueError("JSON request body must be an object")
        return payload

    async def enforce_registry_policy(output: str) -> None:
        if not settings.registry_checks:
            return
        packages = extract_packages(output)
        findings = await check_packages(
            output,
            client=app.state.http_client,
            cache=settings.registry_cache_path,
            recent_days=settings.registry_recent_days,
            allowlist=settings.registry_allowlist,
        )
        suspicious = [
            item
            for item in findings
            if item.get("reason") in {"not_found", "recently_created", "verification_unavailable"}
        ]
        unknown = [item for item in packages if item["ecosystem"] not in {"pypi", "npm"}]
        if suspicious or unknown:
            raise PolicyBlocked(
                ["package_registry_risk" if suspicious else "package_registry_unverified"],
                public_message="Provider response blocked by package safety policy",
            )

    async def adapter_failure(
        exc: Exception, *, event: str, provider: str, started: float
    ) -> Response:
        if isinstance(exc, PolicyBlocked):
            outcome, status, rules = "blocked", 403, exc.rules
            error = {"type": "frostgate_policy_block", "message": str(exc), "rules": rules}
        elif isinstance(exc, (ValueError, ScanRejected)):
            blocked = isinstance(exc, ScanRejected)
            outcome, status = ("blocked", 403) if blocked else ("blocked", 400)
            rules = ["scanner_rejected" if blocked else "invalid_request"]
            error = {"type": rules[0], "message": str(exc)}
        elif isinstance(exc, ScannerUnavailable):
            outcome, status, rules = "blocked", 503, ["scanner_unavailable"]
            error = {
                "type": "scanner_unavailable",
                "message": "Configured scanner is unavailable; request blocked",
            }
        elif isinstance(exc, ProviderRequestError):
            outcome, status, rules = "error", 502, ["provider_error"]
            error = {"type": "provider_error", "message": str(exc)}
        else:
            outcome, status, rules = "error", 503, ["internal_error"]
            error = {
                "type": "frostgate_error",
                "message": "Frostgate could not safely complete this request",
            }
        await _safe_audit(
            settings,
            event=f"{event}_{outcome}",
            outcome=outcome,
            provider=provider,
            counts={},
            rules=rules,
            latency_ms=int((time.monotonic() - started) * 1000),
        )
        return JSONResponse(status_code=status, content={"error": error})

    @app.get("/.well-known/agent-card.json")
    async def a2a_agent_card() -> Response:
        if not settings.a2a_enabled:
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        interface_url = a2a_base_url or "http://127.0.0.1:8080/a2a"
        if not interface_url.rstrip("/").endswith("/a2a"):
            interface_url = interface_url.rstrip("/") + "/a2a"
        return JSONResponse(
            content={
                "name": "Frostgate",
                "description": "Privacy gateway for delegated text requests",
                "supportedInterfaces": [{"url": interface_url, "protocolBinding": "JSONRPC"}],
                "capabilities": {"streaming": False, "pushNotifications": False},
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
            }
        )

    async def a2a_rpc(request: Request) -> Response:
        if not settings.a2a_enabled:
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        denied = await require_local_auth(request)
        if denied:
            return denied
        started = time.monotonic()
        try:
            payload = await read_json_object(request)
            params = payload.get("params", {})
            message = params.get("message", {}) if isinstance(params, dict) else {}
            parts = message.get("parts", []) if isinstance(message, dict) else []
            text = "\n".join(
                str(part["text"])
                for part in parts
                if isinstance(part, dict) and isinstance(part.get("text"), str)
            ).strip()
            if not text:
                return JSONResponse(
                    status_code=400, content={"detail": "A text message is required"}
                )
            missing = missing_credential()
            if missing is not None:
                return missing
            result = await _adapter_chat(
                {"model": settings.model, "messages": [{"role": "user", "content": text}]},
                event="a2a",
            )
            answer = "\n".join(_assistant_texts(result))
            return JSONResponse(
                content={
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {"message": {"role": "ROLE_AGENT", "parts": [{"text": answer}]}},
                }
            )
        except AuditUnavailable:
            raise
        except Exception as exc:
            return await adapter_failure(
                exc, event="a2a", provider=settings.provider, started=started
            )

    app.add_api_route("/a2a", a2a_rpc, methods=["POST"])
    app.add_api_route("/a2a/", a2a_rpc, methods=["POST"])

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/mcp")
    async def mcp(request: Request) -> Response:
        """Serve the read-only MCP surface over authenticated Streamable HTTP."""
        if not settings.mcp_enabled:
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        denied = await require_local_auth(request)
        if denied:
            return denied
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                },
            )
        if isinstance(payload, list):
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Batch requests are not supported"},
                },
            )

        async def list_models_for_mcp() -> list[dict[str, Any]]:
            key = resolve_provider_key(settings)
            fallback = [{"id": settings.model, "object": "model", "owned_by": "frostgate"}]
            if settings.provider != "ollama" and not key:
                return fallback
            try:
                return await forward_models(
                    provider=settings.provider,
                    api_key=key,
                    client=request.app.state.http_client,
                    endpoint_url=dict(settings.custom_provider_urls).get(settings.provider),
                    models_url=dict(settings.custom_models_urls).get(settings.provider),
                    max_response_bytes=settings.max_response_bytes,
                )
            except (ProviderRequestError, TypeError, ValueError):
                return fallback

        result = await handle_mcp_request(settings, payload, model_lister=list_models_for_mcp)
        if result is None:
            return Response(status_code=202)
        return JSONResponse(content=result)

    @app.get("/v1/frostgate/capabilities")
    async def capabilities(request: Request) -> Response:
        denied = await require_local_auth(request)
        if denied:
            return denied
        responses_url = dict(settings.custom_responses_urls).get(settings.provider)
        responses_supported = settings.provider == "openai" or responses_url is not None
        return JSONResponse(
            content={
                "object": "frostgate.capabilities",
                "version": "1",
                "provider": settings.provider,
                "model": settings.model,
                "apis": {
                    "models": {"method": "GET", "path": "/v1/models"},
                    "chat_completions": {
                        "method": "POST",
                        "path": "/v1/chat/completions",
                        "streaming": "buffered_replay",
                        "tool_calls": "pass_through_with_egress_inspection",
                    },
                    "responses": {
                        "method": "POST",
                        "path": "/v1/responses",
                        "supported": responses_supported,
                        "streaming": "buffered_replay" if responses_supported else "unsupported",
                    },
                    "anthropic_messages": {
                        "method": "POST",
                        "path": "/v1/messages",
                        "supported": True,
                        "mode": (
                            "native_pass_through"
                            if settings.native_anthropic_enabled
                            else "translated_via_selected_provider"
                        ),
                        "translation": (
                            None
                            if settings.native_anthropic_enabled
                            else "anthropic_to_chat_completions"
                        ),
                        "streaming": "buffered_replay",
                    },
                    "gemini_generate_content": {
                        "method": "POST",
                        "path": "/v1beta/models/{model}:generateContent",
                        "stream_path": "/v1beta/models/{model}:streamGenerateContent",
                        "supported": True,
                        "mode": (
                            "native_pass_through"
                            if settings.native_gemini_enabled
                            else "translated_via_selected_provider"
                        ),
                        "translation": (
                            None if settings.native_gemini_enabled else "gemini_to_chat_completions"
                        ),
                        "streaming": "buffered_replay",
                    },
                },
                "security": {
                    "local_bearer_auth": settings.require_local_auth,
                    "pid_bound_proof": False,
                    "healthz_unauthenticated": True,
                    "local_scanner": {
                        "enabled": settings.local_scan_enabled,
                        "failure_mode": "fail_closed",
                    },
                    "secret_redaction": True,
                    "injection_guard": settings.injection_guard_enabled,
                    "encoded_secret_check": settings.encoded_secret_check_enabled,
                    "provenance_signing": settings.provenance_signing_enabled,
                    "traffic_jitter": {
                        "enabled": settings.traffic_jitter_enabled,
                        "max_ms": settings.traffic_jitter_max_ms,
                        "model_visible_padding": False,
                    },
                    "honey_token": {
                        "enabled": settings.honey_token_enabled,
                        "observation_only": True,
                    },
                    "ast_anonymizer": {
                        "enabled": settings.ast_anonymize_enabled,
                        "fenced_code_only": True,
                    },
                    "code_contract_only": {
                        "enabled": settings.code_contract_only_enabled,
                        "languages": ["python"],
                        "fenced_code_only": True,
                        "unsupported_blocks": "omit",
                    },
                    "agentic": {
                        "enabled": settings.agentic_enabled,
                        "mode": "read_only",
                        "tools": [
                            "read_file",
                            "list_dir",
                            "search_text",
                            *(
                                tool.name
                                for tool in settings.credentialed_tools
                                if settings.credentialed_tools_enabled
                            ),
                        ],
                        "credentialed_api_tools_enabled": settings.credentialed_tools_enabled,
                        "credentialed_api_tool_count": (
                            len(settings.credentialed_tools)
                            if settings.credentialed_tools_enabled
                            else 0
                        ),
                        "restore_secrets_mode": settings.agent_restore_secrets_mode,
                        "max_steps": settings.agentic_max_steps,
                        "max_file_bytes": settings.agentic_max_file_bytes,
                        "write_access": False,
                        "command_execution": False,
                        "network_access": (
                            "fixed_allowlisted_api_get"
                            if settings.credentialed_tools_enabled
                            else False
                        ),
                    },
                    "hybrid_summarizer": {
                        "enabled": settings.hybrid_summarize_enabled,
                        "loopback_only": True,
                        "model": settings.hybrid_summarize_model,
                        "min_chars": settings.hybrid_summarize_min_chars,
                        "num_ctx": settings.hybrid_summarize_num_ctx,
                        "fail_closed": settings.hybrid_summarize_fail_closed,
                    },
                    "indonesian_pii_redaction": {
                        "enabled": settings.indonesian_pii_redaction_enabled,
                        "candidates": [
                            "16-digit numeric strings",
                            "Indonesian mobile-number-shaped strings",
                        ],
                        "identity_validation": False,
                    },
                    "quota_radar": {
                        "observability_only": True,
                        "failover": False,
                        "providers": [
                            {"provider": name, "available": available, "latency_ewma_ms": latency}
                            for name, available, latency in radar.observed_providers()
                        ],
                    },
                    "egress_inspection": True,
                    "sse_frame_inspection": True,
                    "metadata_only_audit": True,
                },
            }
        )

    @app.post("/v1/frostgate/agent")
    async def agent(request: Request) -> Response:
        """Run the opt-in, bounded, read-only agent loop."""
        if not settings.agentic_enabled:
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        denied = await require_local_auth(request)
        if denied:
            return denied
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"error": {"type": "invalid_request", "message": "Invalid JSON body"}},
            )
        if not isinstance(payload, dict) or not isinstance(payload.get("input"), str):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request",
                        "message": "Body must be an object with a string 'input' field",
                    }
                },
            )
        run_vault = SessionVault(ttl_seconds=180.0)
        secrets_restored = 0
        try:
            result = await run_agent_loop(
                _adapter_chat,
                model=settings.model,
                user_input=payload["input"],
                root=settings.project_root,
                privacy_patterns=settings.privacyignore_rules,
                max_steps=settings.agentic_max_steps,
                max_file_bytes=settings.agentic_max_file_bytes,
                outbound_tools=(
                    settings.credentialed_tools if settings.credentialed_tools_enabled else ()
                ),
                http_client=request.app.state.http_client,
                shared_vault=run_vault,
                include_indonesian_pii=settings.indonesian_pii_redaction_enabled,
            )
            if settings.agent_restore_secrets_mode != "placeholder_only":
                unsafe_contexts = find_unsafe_placeholder_contexts(result.text)
                if unsafe_contexts and settings.agent_restore_secrets_mode == "block_unsafe":
                    raise PolicyBlocked(
                        [f"agent_restore_unsafe:{rule}" for rule in unsafe_contexts],
                        public_message=(
                            "The agent answer places a redacted secret in an unsafe "
                            "command, URL, header, or environment setting."
                        ),
                    )
            if settings.encoded_secret_check_enabled:
                encoded_findings = find_encoded_secrets(result.text, run_vault.secret_values())
                if encoded_findings:
                    raise PolicyBlocked(
                        sorted(
                            {
                                str(item.get("rule", "encoded_secret_output"))
                                for item in encoded_findings
                            }
                        )
                    )
            if settings.agent_restore_secrets_mode != "placeholder_only":
                mapping = {
                    match.group(0): secret
                    for match in _SECRET_PLACEHOLDER_RE.finditer(result.text)
                    if (secret := run_vault.resolve(match.group(0))) is not None
                }
                restored_text, restore_counts = reconstruct(result.text, vault=mapping, canaries=())
                secrets_restored = restore_counts["vault_restored"]
            else:
                restored_text = result.text
            findings = inspect_final_output(
                restored_text,
                settings.allowed_domains,
                reconstructed=settings.agent_restore_secrets_mode != "placeholder_only",
            )
            if findings:
                raise PolicyBlocked(
                    sorted({str(item.get("rule", "egress_policy_block")) for item in findings})
                )
            result.text = restored_text
        except PolicyBlocked as exc:
            await _safe_audit(
                settings,
                event="agent_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={},
                rules=list(exc.rules),
                latency_ms=0,
            )
            return JSONResponse(
                status_code=403,
                content={"error": {"type": "frostgate_policy_block", "message": str(exc)}},
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"error": {"type": "invalid_request", "message": str(exc)}},
            )
        except ProviderRequestError as exc:
            return JSONResponse(
                status_code=502,
                content={"error": {"type": "provider_error", "message": str(exc)}},
            )
        except Exception:
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "type": "frostgate_error",
                        "message": "Frostgate could not safely complete this request",
                    }
                },
            )
        finally:
            run_vault.clear()
        await _safe_audit(
            settings,
            event="agent_request",
            outcome="allowed",
            provider=settings.provider,
            counts={
                "agent_steps": result.steps,
                "agent_tool_calls": result.tool_calls,
                "agent_blocked_tools": result.blocked_tools,
                "credentialed_tool_calls": result.credentialed_tool_calls,
                "credentialed_tool_blocked": result.credentialed_tool_blocked,
                "credentialed_tool_secret_blocks": result.credentialed_tool_secret_blocks,
                "secrets_restored": secrets_restored,
                "input_chars": len(payload["input"]),
                "output_chars": len(result.text),
            },
            rules=[],
            latency_ms=0,
        )
        return JSONResponse(
            content={
                "object": "frostgate.agent",
                "status": result.status,
                "output": result.text,
                "steps": result.steps,
                "tool_calls": result.tool_calls,
                "blocked_tools": result.blocked_tools,
                "tools_used": result.tools_used,
            }
        )

    @app.get("/v1/models")
    async def models(request: Request) -> Response:
        denied = await require_local_auth(request)
        if denied:
            return denied
        key = resolve_provider_key(settings)
        if settings.provider != "ollama" and not key:
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "No API credential is configured for the selected provider",
                        "type": "configuration_error",
                    }
                },
            )
        try:
            model_rows = await forward_models(
                provider=settings.provider,
                api_key=key,
                client=request.app.state.http_client,
                endpoint_url=dict(settings.custom_provider_urls).get(settings.provider),
                models_url=dict(settings.custom_models_urls).get(settings.provider),
                max_response_bytes=settings.max_response_bytes,
            )
            headers: dict[str, str] = {}
        except ProviderRequestError as exc:
            if exc.status_code not in {404, 405, 501}:
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": {
                            "message": "Could not retrieve models from the selected provider",
                            "type": "provider_error",
                        }
                    },
                )
            model_rows = [
                {
                    "id": settings.model,
                    "object": "model",
                    "created": 0,
                    "owned_by": "frostgate",
                }
            ]
            headers = {"X-Frostgate-Models-Source": "configured-fallback"}
        except (ValueError, TypeError):
            return JSONResponse(
                status_code=502,
                content={
                    "error": {
                        "message": "Could not retrieve models from the selected provider",
                        "type": "provider_error",
                    }
                },
            )
        snapshot = load_snapshot(agent_catalog_path(settings.config_path)) or {}
        agent_rows = api_model_rows(snapshot)
        if agent_rows:
            seen_ids = {row.get("id") for row in model_rows if isinstance(row.get("id"), str)}
            for row in agent_rows:
                if row["id"] not in seen_ids:
                    seen_ids.add(row["id"])
                    model_rows.append(row)
        return JSONResponse(content={"object": "list", "data": model_rows}, headers=headers)

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        denied = await require_local_auth(request)
        if denied:
            return denied
        started = time.monotonic()
        vault = SessionVault(ttl_seconds=180.0)
        redacted_count = 0
        injection_removed = 0
        encoded_secret_count = 0
        audit_rules: list[str] = []
        key: str | None = None
        try:
            try:
                payload = await request.json()
            except Exception:
                raise ValueError("Request body must be valid JSON") from None
            payload, injection_removed = _sanitize_ingress(settings, payload)
            messages, stream = _validate_chat_payload(payload)
            path_findings = inspect_messages(
                messages,
                settings.project_root,
                settings.privacyignore_rules,
                bare_sensitive_names=settings.bare_sensitive_name_block,
                foreign_absolute_paths=settings.foreign_absolute_path_block,
            )
            if path_findings:
                audit_rules = sorted(
                    {str(finding.get("code", "path_policy_block")) for finding in path_findings}
                )
                raise PolicyBlocked(
                    audit_rules,
                    public_message="Message references a path outside the permitted project context",
                )

            clean_payload = copy.deepcopy(payload)

            def redact(value: str) -> str:
                nonlocal redacted_count
                value, count = redact_text(
                    value,
                    vault,
                    include_indonesian_pii=settings.indonesian_pii_redaction_enabled,
                )
                redacted_count += count
                if settings.local_scan_enabled:
                    value, changed = scan_input(value, input_scanners or [])
                    redacted_count += changed
                return value

            clean_payload = _transform_strings(clean_payload, redact)
            ast_forward, identifier_map = _anonymizer_maps(settings)
            anonymized_count = 0
            if ast_forward:

                def anonymize(value: str) -> str:
                    nonlocal anonymized_count
                    cleaned, count = anonymize_code_blocks(value, ast_forward, enabled=True)
                    anonymized_count += count
                    return cleaned

                clean_payload = _transform_strings(clean_payload, anonymize)
            clean_payload, contracted_count = _apply_code_contract(settings, clean_payload)
            summarized_count = await maybe_summarize_last_user(clean_payload)
            canary = await maybe_canary()
            canary_removed = 0
            if canary is not None:
                _inject_chat_canary(clean_payload, canary)
            # The upstream is always called in buffered mode so no uninspected
            # provider chunk can reach the coding client. SSE is recreated below.
            upstream_payload = dict(clean_payload)
            upstream_payload["stream"] = False
            if settings.provider == "openrouter":
                upstream_payload.pop("stream_options", None)
            agent_upstream = None
            forward_provider: str
            forward_endpoint: str | None
            requested_model = upstream_payload.get("model")
            if (
                isinstance(requested_model, str)
                and requested_model.split("/", 1)[0] in AGENT_LABELS
            ):
                agent_upstream = resolve_agent_model(
                    Path.home(),
                    requested_model,
                    fallback_api_key=lambda provider: resolve_provider_key(settings, provider),
                )
                upstream_payload["model"] = agent_upstream.model
                key = agent_upstream.api_key
                forward_provider = agent_upstream.provider
                forward_endpoint = agent_upstream.chat_url
            else:
                key = resolve_provider_key(settings)
                if settings.provider != "ollama" and not key:
                    raise ProviderRequestError(
                        "No API credential is configured for the selected provider"
                    )
                forward_provider = settings.provider
                forward_endpoint = dict(settings.custom_provider_urls).get(settings.provider)

            await apply_traffic_jitter()
            raw_response = await forward_chat(
                upstream_payload,
                provider=forward_provider,
                api_key=key,
                client=request.app.state.http_client,
                endpoint_url=forward_endpoint,
                max_response_bytes=settings.max_response_bytes,
            )
            if not isinstance(raw_response, dict):
                raise ProviderRequestError("provider returned a non-object response")
            response_body = raw_response
            assistant_strings = _assistant_texts(response_body)
            reconstructed_prompt = "\n".join(_all_strings(clean_payload.get("messages", [])))
            if settings.local_scan_enabled:
                output_texts: list[str] = []
                for text in assistant_strings:
                    scanned, _changed = scan_output(
                        text, reconstructed_prompt, output_scanners or []
                    )
                    output_texts.append(scanned)
                iterator = iter(output_texts)

                def replace_scanned(value: str) -> str:
                    # The same string can occur more than once; preserve traversal order.
                    return next(iterator, value)

                response_body = _replace_assistant_strings(response_body, replace_scanned)
                assistant_strings = _assistant_texts(response_body)

            if canary is not None:

                def strip_canary(value: str) -> str:
                    nonlocal canary_removed
                    cleaned, count = _strip_canaries(value, canary)
                    canary_removed += count
                    return cleaned

                response_body = _replace_assistant_strings(response_body, strip_canary)
                assistant_strings = _assistant_texts(response_body)

            combined_output = "\n".join(assistant_strings)
            firewall_findings = inspect_output(
                combined_output, allowed_domains=settings.allowed_domains
            )
            if firewall_findings:
                audit_rules = sorted({str(item["rule"]) for item in firewall_findings})
                raise PolicyBlocked(
                    audit_rules,
                    public_message="Provider response blocked by Frostgate egress policy",
                )

            if settings.registry_checks:
                # Registry queries are explicit opt-in because package names are
                # sent to public registries. Unknown/unsafe package results block.
                found_packages = extract_packages(combined_output)
                package_findings = await check_packages(
                    combined_output,
                    client=request.app.state.http_client,
                    cache=settings.registry_cache_path,
                    recent_days=settings.registry_recent_days,
                    allowlist=settings.registry_allowlist,
                )
                suspicious = [
                    item
                    for item in package_findings
                    if item.get("reason")
                    in {"not_found", "recently_created", "verification_unavailable"}
                ]
                supported = {"pypi", "npm"}
                unknown = [item for item in found_packages if item["ecosystem"] not in supported]
                if suspicious or unknown:
                    audit_rules = [
                        "package_registry_risk" if suspicious else "package_registry_unverified"
                    ]
                    raise PolicyBlocked(
                        audit_rules,
                        public_message="Provider response blocked by package safety policy",
                    )

            vault_mapping = _collect_vault_mapping(clean_payload, vault)

            restore_count = 0
            identifiers_restored = 0

            def restore_and_count(value: str) -> str:
                nonlocal restore_count, identifiers_restored
                restore_count += sum(value.count(placeholder) for placeholder in vault_mapping)
                restored, counts = reconstruct(
                    value,
                    vault=vault_mapping,
                    identifier_map=identifier_map or None,
                )
                identifiers_restored += counts["identifiers_restored"]
                return restored

            response_body = _replace_assistant_strings(response_body, restore_and_count)
            final_output = "\n".join(_assistant_texts(response_body))
            final_findings = inspect_final_output(
                final_output, allowed_domains=settings.allowed_domains, reconstructed=True
            )
            if settings.encoded_secret_check_enabled:
                encoded_findings = find_encoded_secrets(final_output, vault.secret_values())
                encoded_secret_count = len(encoded_findings)
                final_findings.extend(encoded_findings)
            if final_findings:
                audit_rules = sorted({str(item["rule"]) for item in final_findings})
                raise PolicyBlocked(
                    audit_rules,
                    public_message="Reconstructed provider response blocked by Frostgate egress policy",
                )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            _record_observation(200, elapsed_ms)
            try:
                await asyncio.to_thread(
                    append_event,
                    settings.audit_path,
                    event="chat_request",
                    outcome="allowed",
                    provider=settings.provider,
                    counts={
                        "secrets_redacted": redacted_count,
                        "secrets_restored": restore_count,
                        "identifiers_anonymized": anonymized_count,
                        "identifiers_restored": identifiers_restored,
                        "code_blocks_contracted": contracted_count,
                        "injection_removed": injection_removed,
                        "encoded_secret_findings": encoded_secret_count,
                        "canaries_removed": canary_removed,
                        "messages_summarized": summarized_count,
                    },
                    latency_ms=elapsed_ms,
                )
            except OSError:
                # The provider call has completed, but Frostgate withholds the result
                # if its local audit cannot be written.
                raise RuntimeError("Local audit write failed; response withheld") from None
            if stream:
                payload_bytes = _chat_sse_bytes(response_body)
                return _stream_response(
                    response_body, headers=provenance_headers(raw=payload_bytes)
                )
            return JSONResponse(
                content=response_body, headers=provenance_headers(body=response_body)
            )
        except PolicyBlocked as exc:
            audit_rules = exc.rules
            await _safe_audit(
                settings,
                event="chat_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=audit_rules,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": str(exc),
                        "type": "frostgate_policy_block",
                        "rules": audit_rules,
                    }
                },
            )
        except AgentModelError as exc:
            await _safe_audit(
                settings,
                event="chat_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["agent_model_error"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=400,
                content={"error": {"message": str(exc), "type": "agent_model_error"}},
            )
        except (ValueError, ScanRejected) as exc:
            code = "scanner_rejected" if isinstance(exc, ScanRejected) else "invalid_request"
            await _safe_audit(
                settings,
                event="chat_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=[code],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=400 if code == "invalid_request" else 403,
                content={"error": {"message": str(exc), "type": code}},
            )
        except ScannerUnavailable:
            await _safe_audit(
                settings,
                event="chat_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["scanner_unavailable"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "Configured scanner is unavailable; request blocked",
                        "type": "scanner_unavailable",
                    }
                },
            )
        except ProviderRequestError as exc:
            _record_observation(
                exc.status_code if isinstance(exc.status_code, int) else 502,
                (time.monotonic() - started) * 1000,
            )
            await _safe_audit(
                settings,
                event="chat_error",
                outcome="error",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["provider_error"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            status = exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else 502
            return JSONResponse(
                status_code=status,
                content={"error": {"message": str(exc), "type": "provider_error"}},
            )
        except Exception:
            await _safe_audit(
                settings,
                event="chat_error",
                outcome="error",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["internal_error"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "Frostgate could not safely complete this request",
                        "type": "frostgate_error",
                    }
                },
            )
        finally:
            key = None
            vault.clear()

    async def _adapter_chat(payload: dict[str, Any], *, event: str = "chat") -> dict[str, Any]:
        """Run a translated native-agent request through the chat security path."""
        started = time.monotonic()
        payload, _injection_removed = _sanitize_ingress(settings, payload)
        messages, _stream = _validate_chat_payload(payload)
        findings = inspect_messages(
            messages,
            settings.project_root,
            settings.privacyignore_rules,
            bare_sensitive_names=settings.bare_sensitive_name_block,
            foreign_absolute_paths=settings.foreign_absolute_path_block,
        )
        if findings:
            raise PolicyBlocked(
                sorted({str(item.get("code", "path_policy_block")) for item in findings})
            )
        vault = SessionVault(ttl_seconds=180.0)
        redacted_count = 0
        try:

            def redact(value: str) -> str:
                nonlocal redacted_count
                value, count = redact_text(
                    value,
                    vault,
                    include_indonesian_pii=settings.indonesian_pii_redaction_enabled,
                )
                redacted_count += count
                if settings.local_scan_enabled:
                    value, changed = scan_input(value, input_scanners or [])
                    redacted_count += changed
                return value

            clean_payload = _transform_strings(copy.deepcopy(payload), redact)
            clean_payload["stream"] = False
            ast_forward, identifier_map = _anonymizer_maps(settings)
            anonymized_count = 0
            if ast_forward:

                def anonymize(value: str) -> str:
                    nonlocal anonymized_count
                    cleaned, count = anonymize_code_blocks(value, ast_forward, enabled=True)
                    anonymized_count += count
                    return cleaned

                clean_payload = _transform_strings(clean_payload, anonymize)
            clean_payload, contracted_count = _apply_code_contract(settings, clean_payload)
            summarized_count = await maybe_summarize_last_user(clean_payload)
            canary = await maybe_canary()
            canary_removed = 0
            if canary is not None:
                _inject_chat_canary(clean_payload, canary)
            key = resolve_provider_key(settings)
            if settings.provider != "ollama" and not key:
                raise ProviderRequestError(
                    "No API credential is configured for the selected provider"
                )
            await apply_traffic_jitter()
            response = await forward_chat(
                clean_payload,
                provider=settings.provider,
                api_key=key,
                client=app.state.http_client,
                endpoint_url=dict(settings.custom_provider_urls).get(settings.provider),
                max_response_bytes=settings.max_response_bytes,
            )
            if not isinstance(response, dict):
                raise ProviderRequestError("provider returned a non-object response")
            texts = _assistant_texts(response)
            prompt = "\n".join(_all_strings(clean_payload.get("messages", [])))
            if settings.local_scan_enabled:
                scanned = [scan_output(text, prompt, output_scanners or [])[0] for text in texts]
                iterator = iter(scanned)
                response = _replace_assistant_strings(response, lambda value: next(iterator, value))
            if canary is not None:

                def strip_canary(value: str) -> str:
                    nonlocal canary_removed
                    cleaned, count = _strip_canaries(value, canary)
                    canary_removed += count
                    return cleaned

                response = _replace_assistant_strings(response, strip_canary)
            output = "\n".join(_assistant_texts(response))
            output_findings = inspect_output(output, allowed_domains=settings.allowed_domains)
            if output_findings:
                raise PolicyBlocked(sorted({str(item["rule"]) for item in output_findings}))
            await enforce_registry_policy(output)
            mapping = _collect_vault_mapping(clean_payload, vault)
            identifiers_restored = 0
            secrets_restored = 0

            def restore_identifiers(value: str) -> str:
                nonlocal identifiers_restored, secrets_restored
                secrets_restored += sum(value.count(placeholder) for placeholder in mapping)
                restored, counts = reconstruct(
                    value,
                    vault=mapping,
                    identifier_map=identifier_map or None,
                )
                identifiers_restored += counts["identifiers_restored"]
                return restored

            response = _replace_assistant_strings(response, restore_identifiers)
            final_output = "\n".join(_assistant_texts(response))
            final_findings = inspect_final_output(
                final_output, allowed_domains=settings.allowed_domains, reconstructed=True
            )
            if settings.encoded_secret_check_enabled:
                final_findings.extend(find_encoded_secrets(final_output, vault.secret_values()))
            if final_findings:
                raise PolicyBlocked(sorted({str(item["rule"]) for item in final_findings}))
            await asyncio.to_thread(
                append_event,
                settings.audit_path,
                event=f"{event}_request",
                outcome="allowed",
                provider=settings.provider,
                counts={
                    "secrets_redacted": redacted_count,
                    "secrets_restored": secrets_restored,
                    "identifiers_anonymized": anonymized_count,
                    "identifiers_restored": identifiers_restored,
                    "code_blocks_contracted": contracted_count,
                    "canaries_removed": canary_removed,
                    "messages_summarized": summarized_count,
                    "input_chars": sum(len(text) for text in _all_strings(payload)),
                    "output_chars": len(final_output),
                },
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return response
        finally:
            vault.clear()

    def _secure_native_ingress(
        payload: Any,
    ) -> tuple[dict[str, Any], SessionVault, int, int, int]:
        """Apply path policy, injection stripping, redaction, scanners, and contract reduction."""
        if not isinstance(payload, dict):
            raise ValueError("JSON request body must be an object")
        sanitized, injection_removed = _sanitize_ingress(settings, payload)
        findings = inspect_messages(
            [sanitized],
            settings.project_root,
            settings.privacyignore_rules,
            bare_sensitive_names=settings.bare_sensitive_name_block,
            foreign_absolute_paths=settings.foreign_absolute_path_block,
        )
        if findings:
            raise PolicyBlocked(
                sorted({str(item.get("code", "path_policy_block")) for item in findings}),
                public_message="Message references a path outside the permitted project context",
            )
        vault = SessionVault(ttl_seconds=180.0)
        redacted_count = 0

        def redact_and_scan(value: str) -> str:
            nonlocal redacted_count
            cleaned, count = redact_text(
                value,
                vault,
                include_indonesian_pii=settings.indonesian_pii_redaction_enabled,
            )
            redacted_count += count
            if settings.local_scan_enabled:
                cleaned, changed = scan_input(cleaned, input_scanners or [])
                redacted_count += changed
            return cleaned

        try:
            cleaned_payload = _transform_strings(copy.deepcopy(sanitized), redact_and_scan)
            cleaned_payload, contracted_count = _apply_code_contract(settings, cleaned_payload)
        except Exception:
            vault.clear()
            raise
        return cleaned_payload, vault, redacted_count, injection_removed, contracted_count

    def _secure_native_output(
        value: dict[str, Any] | bytes,
        prompt: str,
        secrets: tuple[str, ...] = (),
    ) -> dict[str, Any] | bytes:
        """Scan native JSON/SSE output, then apply the egress firewall before replay."""

        def scan_text(text: str) -> str:
            if settings.local_scan_enabled:
                return scan_output(text, prompt, output_scanners or [])[0]
            return text

        if isinstance(value, bytes):
            try:
                source = value.decode("utf-8")
            except UnicodeError:
                raise ProviderRequestError("provider returned an invalid native response") from None
            output_lines: list[str] = []
            inspect_values: list[str] = []
            for line in source.splitlines():
                if line.startswith("data:"):
                    prefix, data = line[:5], line[5:].lstrip()
                    if data != "[DONE]":
                        try:
                            parsed = json.loads(data)
                        except json.JSONDecodeError:
                            inspect_values.append(data)
                        else:
                            if isinstance(parsed, dict):
                                parsed = _transform_strings(parsed, scan_text)
                                inspect_values.extend(_all_strings(parsed))
                                data = json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
                            else:
                                inspect_values.extend(_all_strings(parsed))
                    output_lines.append(f"{prefix} {data}" if data else prefix)
                else:
                    output_lines.append(line)
            replay = ("\n".join(output_lines) + "\n\n").encode("utf-8")
            inspect_text = "\n".join(inspect_values)
            findings = inspect_output(inspect_text, allowed_domains=settings.allowed_domains)
            if settings.encoded_secret_check_enabled and secrets:
                findings.extend(find_encoded_secrets(inspect_text, secrets))
            if findings:
                raise PolicyBlocked(
                    sorted({str(item.get("rule", "egress_policy_block")) for item in findings})
                )
            return replay

        scanned = _transform_strings(value, scan_text)
        inspect_text = "\n".join(_all_strings(scanned))
        findings = inspect_output(inspect_text, allowed_domains=settings.allowed_domains)
        if settings.encoded_secret_check_enabled and secrets:
            findings.extend(find_encoded_secrets(inspect_text, secrets))
        if findings:
            raise PolicyBlocked(
                sorted({str(item.get("rule", "egress_policy_block")) for item in findings})
            )
        return scanned

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> Response:
        if not settings.native_anthropic_enabled:
            denied = await require_local_auth(request, ("authorization", "x-api-key"))
            if denied:
                return denied
            started = time.monotonic()
            try:
                payload = await read_json_object(request)
                translated_payload = anthropic_to_chat(payload)
                if settings.provider != "ollama" and not resolve_provider_key(settings):
                    return JSONResponse(
                        status_code=501,
                        content={
                            "error": {
                                "type": "not_implemented",
                                "message": "Translated Anthropic route requires a configured provider",
                            }
                        },
                    )
                translated = await _adapter_chat(translated_payload, event="anthropic")
                if payload.get("stream") is True:
                    return Response(
                        content=chat_to_anthropic_sse(translated, model=payload["model"]),
                        media_type="text/event-stream",
                    )
                return JSONResponse(content=chat_to_anthropic(translated, model=payload["model"]))
            except AuditUnavailable:
                raise
            except Exception as exc:
                return await adapter_failure(
                    exc, event="anthropic", provider=settings.provider, started=started
                )
        denied = await require_local_auth(request, ("authorization", "x-api-key"))
        if denied:
            return denied
        started = time.monotonic()
        vault: SessionVault | None = None
        try:
            payload = await read_json_object(request)
            missing = missing_credential("anthropic")
            if missing is not None:
                return missing
            clean_payload, vault, _redacted_count, _injection_removed, contracted_count = (
                _secure_native_ingress(payload)
            )
            summarized_count = await maybe_summarize_protocol_input(clean_payload, "anthropic")
            prompt = "\n".join(_all_strings(clean_payload))
            await apply_traffic_jitter()
            result = await forward_anthropic_messages(
                clean_payload,
                api_key=resolve_provider_key(settings, provider="anthropic") or "",
                client=app.state.http_client,
                max_response_bytes=settings.max_response_bytes,
                client_headers=request.headers,
            )
            result = _secure_native_output(result, prompt, vault.secret_values())
            mapping = _collect_vault_mapping(clean_payload, vault)
            if isinstance(result, bytes):
                text = result.decode("utf-8", errors="replace")
                findings = inspect_output(text, allowed_domains=settings.allowed_domains)
                if findings:
                    raise PolicyBlocked(
                        [str(item.get("rule", "egress_policy_block")) for item in findings]
                    )
                replay = reconstruct(text, vault=mapping)[0].encode("utf-8")
                replay_text = replay.decode("utf-8", errors="replace")
                final_findings = inspect_final_output(
                    replay_text,
                    allowed_domains=settings.allowed_domains,
                    reconstructed=True,
                )
                if settings.encoded_secret_check_enabled:
                    final_findings.extend(find_encoded_secrets(replay_text, vault.secret_values()))
                if final_findings:
                    raise PolicyBlocked(
                        sorted(
                            {
                                str(item.get("rule", "egress_policy_block"))
                                for item in final_findings
                            }
                        )
                    )
                await enforce_registry_policy(replay_text)
                await asyncio.to_thread(
                    append_event,
                    settings.audit_path,
                    event="anthropic_request",
                    outcome="allowed",
                    provider="anthropic",
                    counts={
                        "secrets_redacted": _redacted_count,
                        "code_blocks_contracted": contracted_count,
                        "messages_summarized": summarized_count,
                    },
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
                return Response(
                    content=replay,
                    media_type="text/event-stream",
                    headers=provenance_headers(raw=replay),
                )
            output = "\n".join(_all_strings(result))
            findings = inspect_output(output, allowed_domains=settings.allowed_domains)
            if findings:
                raise PolicyBlocked(
                    [str(item.get("rule", "egress_policy_block")) for item in findings]
                )
            replay = _transform_strings(result, lambda value: reconstruct(value, vault=mapping)[0])
            final_output = "\n".join(_all_strings(replay))
            final_findings = inspect_final_output(
                final_output,
                allowed_domains=settings.allowed_domains,
                reconstructed=True,
            )
            if settings.encoded_secret_check_enabled:
                final_findings.extend(find_encoded_secrets(final_output, vault.secret_values()))
            if final_findings:
                raise PolicyBlocked(
                    sorted(
                        {str(item.get("rule", "egress_policy_block")) for item in final_findings}
                    )
                )
            await enforce_registry_policy(final_output)
            await asyncio.to_thread(
                append_event,
                settings.audit_path,
                event="anthropic_request",
                outcome="allowed",
                provider="anthropic",
                counts={
                    "secrets_redacted": _redacted_count,
                    "code_blocks_contracted": contracted_count,
                    "messages_summarized": summarized_count,
                },
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(content=replay, headers=provenance_headers(body=replay))
        except AuditUnavailable:
            raise
        except Exception as exc:
            return await adapter_failure(
                exc, event="anthropic", provider="anthropic", started=started
            )
        finally:
            if vault is not None:
                vault.clear()

    @app.post("/v1beta/models/{model:path}:generateContent")
    @app.post("/v1beta/models/{model:path}:streamGenerateContent")
    async def gemini_generate_content(model: str, request: Request) -> Response:
        if not settings.native_gemini_enabled:
            denied = await require_local_auth(request, ("authorization", "x-goog-api-key"))
            if denied:
                return denied
            started = time.monotonic()
            try:
                payload = await read_json_object(request)
                payload["model"] = model
                is_stream = request.url.path.endswith(":streamGenerateContent")
                payload["stream"] = is_stream or payload.get("stream") is True
                translated_payload = gemini_to_chat(payload)
                if settings.provider != "ollama" and not resolve_provider_key(settings):
                    return JSONResponse(
                        status_code=501,
                        content={
                            "error": {
                                "type": "not_implemented",
                                "message": "Translated Gemini route requires a configured provider",
                            }
                        },
                    )
                translated = await _adapter_chat(translated_payload, event="gemini")
                if payload.get("stream") is True:
                    return Response(
                        content=chat_to_gemini_sse(translated), media_type="text/event-stream"
                    )
                return JSONResponse(content=chat_to_gemini(translated))
            except AuditUnavailable:
                raise
            except Exception as exc:
                return await adapter_failure(
                    exc, event="gemini", provider=settings.provider, started=started
                )
        denied = await require_local_auth(request, ("authorization", "x-goog-api-key"))
        if denied:
            return denied
        started = time.monotonic()
        vault: SessionVault | None = None
        try:
            payload = await read_json_object(request)
            missing = missing_credential("google")
            if missing is not None:
                return missing
            clean_payload, vault, redacted_count, _injection_removed, contracted_count = (
                _secure_native_ingress(payload)
            )
            summarized_count = await maybe_summarize_protocol_input(clean_payload, "gemini")
            prompt = "\n".join(_all_strings(clean_payload))
            stream = request.url.path.endswith(":streamGenerateContent")
            await apply_traffic_jitter()
            result = await forward_gemini_generate_content(
                model,
                clean_payload,
                api_key=resolve_provider_key(settings, provider="google") or "",
                client=app.state.http_client,
                max_response_bytes=settings.max_response_bytes,
                stream=stream,
            )
            result = _secure_native_output(result, prompt, vault.secret_values())
            mapping = _collect_vault_mapping(clean_payload, vault)
            if isinstance(result, bytes):
                text = reconstruct(result.decode("utf-8"), vault=mapping)[0]
                if settings.encoded_secret_check_enabled:
                    findings = find_encoded_secrets(text, vault.secret_values())
                    if findings:
                        raise PolicyBlocked(sorted({str(item["rule"]) for item in findings}))
                findings = inspect_final_output(
                    text, allowed_domains=settings.allowed_domains, reconstructed=True
                )
                if findings:
                    raise PolicyBlocked(sorted({str(item["rule"]) for item in findings}))
                await enforce_registry_policy(text)
                normalized: list[str] = []
                for line in text.splitlines():
                    if line.startswith("data: "):
                        try:
                            line = "data: " + json.dumps(
                                json.loads(line[6:]), separators=(",", ":")
                            )
                        except json.JSONDecodeError:
                            pass
                    normalized.append(line)
                replay_bytes = ("\n".join(normalized) + "\n\n").encode()
                await asyncio.to_thread(
                    append_event,
                    settings.audit_path,
                    event="gemini_request",
                    outcome="allowed",
                    provider="google",
                    counts={
                        "secrets_redacted": redacted_count,
                        "code_blocks_contracted": contracted_count,
                        "messages_summarized": summarized_count,
                    },
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
                return Response(
                    content=replay_bytes,
                    media_type="text/event-stream",
                    headers=provenance_headers(raw=replay_bytes),
                )
            restored = _transform_strings(
                result, lambda value: reconstruct(value, vault=mapping)[0]
            )
            final_output = "\n".join(_all_strings(restored))
            if settings.encoded_secret_check_enabled:
                findings = find_encoded_secrets(final_output, vault.secret_values())
                if findings:
                    raise PolicyBlocked(sorted({str(item["rule"]) for item in findings}))
            findings = inspect_final_output(
                final_output, allowed_domains=settings.allowed_domains, reconstructed=True
            )
            if findings:
                raise PolicyBlocked(sorted({str(item["rule"]) for item in findings}))
            await enforce_registry_policy(final_output)
            await asyncio.to_thread(
                append_event,
                settings.audit_path,
                event="gemini_request",
                outcome="allowed",
                provider="google",
                counts={
                    "secrets_redacted": redacted_count,
                    "code_blocks_contracted": contracted_count,
                    "messages_summarized": summarized_count,
                },
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(content=restored, headers=provenance_headers(body=restored))
        except AuditUnavailable:
            raise
        except Exception as exc:
            return await adapter_failure(exc, event="gemini", provider="google", started=started)
        finally:
            if vault is not None:
                vault.clear()

    @app.post("/v1/responses")
    async def responses(request: Request) -> Response:
        denied = await require_local_auth(request)
        if denied:
            return denied
        responses_endpoint = dict(settings.custom_responses_urls).get(settings.provider)
        if settings.provider not in {"openai", "litellm"} and responses_endpoint is None:
            return JSONResponse(
                status_code=501,
                content={
                    "error": {
                        "message": "The selected provider has no configured native Responses API",
                        "type": "responses_api_unsupported",
                    }
                },
            )
        started = time.monotonic()
        vault = SessionVault(ttl_seconds=180.0)
        redacted_count = 0
        injection_removed = 0
        encoded_secret_count = 0
        audit_rules: list[str] = []
        key: str | None = None
        try:
            try:
                payload = await request.json()
            except Exception:
                raise ValueError("Request body must be valid JSON") from None
            payload, injection_removed = _sanitize_ingress(settings, payload)
            stream = _validate_responses_payload(payload)
            # client_metadata is client bookkeeping (Codex CLI puts its agent
            # path in it), not model input, so it is not inspected.
            inspected = {key: value for key, value in payload.items() if key != "client_metadata"}
            path_findings = inspect_messages(
                [{"role": "user", "content": "\n".join(_all_strings(inspected))}],
                settings.project_root,
                settings.privacyignore_rules,
                bare_sensitive_names=settings.bare_sensitive_name_block,
                foreign_absolute_paths=settings.foreign_absolute_path_block,
            )
            if path_findings:
                audit_rules = sorted(
                    {str(finding.get("code", "path_policy_block")) for finding in path_findings}
                )
                raise PolicyBlocked(
                    audit_rules,
                    public_message="Request references a path outside the permitted project context",
                )

            def redact(value: str) -> str:
                nonlocal redacted_count
                value, count = redact_text(
                    value,
                    vault,
                    include_indonesian_pii=settings.indonesian_pii_redaction_enabled,
                )
                redacted_count += count
                if settings.local_scan_enabled:
                    value, changed = scan_input(value, input_scanners or [])
                    redacted_count += changed
                return value

            clean_payload = _transform_strings(copy.deepcopy(payload), redact)
            clean_payload, contracted_count = _apply_code_contract(settings, clean_payload)
            summarized_count = await maybe_summarize_protocol_input(clean_payload, "responses")
            key = resolve_provider_key(settings)
            if not key:
                raise ProviderRequestError(
                    "No API credential is configured for the selected provider"
                )
            await apply_traffic_jitter()
            raw_response = await forward_responses(
                settings.provider,
                clean_payload,
                api_key=key,
                client=request.app.state.http_client,
                max_response_bytes=settings.max_response_bytes,
                endpoint_url=responses_endpoint,
            )
            reconstructed_prompt = "\n".join(_all_strings(clean_payload.get("input")))
            vault_mapping = _collect_vault_mapping(clean_payload, vault)
            restore_count = 0

            if stream:
                if not isinstance(raw_response, bytes):
                    raise ProviderRequestError("provider returned an invalid Responses stream")
                frame_findings = inspect_sse_frames(
                    raw_response, allowed_domains=settings.allowed_domains
                )
                if frame_findings:
                    audit_rules = sorted({str(item["rule"]) for item in frame_findings})
                    raise PolicyBlocked(
                        audit_rules,
                        public_message="Provider response blocked by Frostgate egress policy",
                    )
                events = _parse_response_sse(raw_response)
                _completed_response(events)
                output_strings = _responses_sse_strings(events)
                if settings.local_scan_enabled:
                    for text in output_strings:
                        _scanned, changed = scan_output(
                            text, reconstructed_prompt, output_scanners or []
                        )
                        if changed:
                            raise PolicyBlocked(
                                ["llm_guard_stream_rewrite_unsupported"],
                                public_message="Responses stream withheld because the configured scanner requires output rewriting",
                            )
                restore_count = sum(
                    text.count(placeholder)
                    for text in output_strings
                    for placeholder in vault_mapping
                )

                def restore_event(value: str) -> str:
                    restored, _counts = reconstruct(value, vault=vault_mapping)
                    return restored

                for event in events:
                    if isinstance(event.get("data"), dict):
                        event["data"] = _transform_strings(event["data"], restore_event)
                _completed_response(events)
                output_texts = _responses_sse_inspection_text(events)
                combined_output = "\n".join(output_texts)
                sse_body = _serialize_response_sse(events)
            else:
                if not isinstance(raw_response, dict):
                    raise ProviderRequestError("provider returned a non-object response")
                response_body = raw_response
                output = response_body.get("output")
                if not isinstance(output, list):
                    raise ProviderRequestError("provider returned an invalid Responses output")
                output_strings = _all_strings(output)
                if settings.local_scan_enabled:
                    scanned_strings = [
                        scan_output(text, reconstructed_prompt, output_scanners or [])[0]
                        for text in output_strings
                    ]
                    iterator = iter(scanned_strings)

                    def replace_scanned(value: str) -> str:
                        return next(iterator, value)

                    output = _transform_strings(output, replace_scanned)
                restore_count = sum(
                    text.count(placeholder)
                    for text in _all_strings(output)
                    for placeholder in vault_mapping
                )

                def restore_output(value: str) -> str:
                    restored, _counts = reconstruct(value, vault=vault_mapping)
                    return restored

                response_body["output"] = _transform_strings(output, restore_output)
                output_texts = _all_strings(response_body["output"])
                combined_output = "\n".join(output_texts)

            firewall_findings = inspect_final_output(
                combined_output, allowed_domains=settings.allowed_domains, reconstructed=True
            )
            if settings.encoded_secret_check_enabled:
                encoded_findings = find_encoded_secrets(combined_output, vault.secret_values())
                encoded_secret_count = len(encoded_findings)
                firewall_findings.extend(encoded_findings)
            if firewall_findings:
                audit_rules = sorted({str(item["rule"]) for item in firewall_findings})
                raise PolicyBlocked(
                    audit_rules,
                    public_message="Provider response blocked by Frostgate egress policy",
                )
            if settings.registry_checks:
                found_packages = extract_packages(combined_output)
                package_findings = await check_packages(
                    combined_output,
                    client=request.app.state.http_client,
                    cache=settings.registry_cache_path,
                    recent_days=settings.registry_recent_days,
                    allowlist=settings.registry_allowlist,
                )
                suspicious = [
                    item
                    for item in package_findings
                    if item.get("reason")
                    in {"not_found", "recently_created", "verification_unavailable"}
                ]
                unknown = [
                    item for item in found_packages if item["ecosystem"] not in {"pypi", "npm"}
                ]
                if suspicious or unknown:
                    audit_rules = [
                        "package_registry_risk" if suspicious else "package_registry_unverified"
                    ]
                    raise PolicyBlocked(
                        audit_rules,
                        public_message="Provider response blocked by package safety policy",
                    )

            try:
                await asyncio.to_thread(
                    append_event,
                    settings.audit_path,
                    event="response_request",
                    outcome="allowed",
                    provider=settings.provider,
                    counts={
                        "secrets_redacted": redacted_count,
                        "secrets_restored": restore_count,
                        "code_blocks_contracted": contracted_count,
                        "injection_removed": injection_removed,
                        "encoded_secret_findings": encoded_secret_count,
                        "messages_summarized": summarized_count,
                    },
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            except OSError:
                raise RuntimeError("Local audit write failed; response withheld") from None
            _record_observation(200, (time.monotonic() - started) * 1000)
            if stream:
                headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
                headers.update(provenance_headers(raw=sse_body))
                return Response(
                    content=sse_body,
                    media_type="text/event-stream",
                    headers=headers,
                )
            return JSONResponse(
                content=response_body, headers=provenance_headers(body=response_body)
            )
        except PolicyBlocked as exc:
            audit_rules = exc.rules
            await _safe_audit(
                settings,
                event="response_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=audit_rules,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": str(exc),
                        "type": "frostgate_policy_block",
                        "rules": audit_rules,
                    }
                },
            )
        except (ValueError, ScanRejected) as exc:
            code = "scanner_rejected" if isinstance(exc, ScanRejected) else "invalid_request"
            await _safe_audit(
                settings,
                event="response_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=[code],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=400 if code == "invalid_request" else 403,
                content={"error": {"message": str(exc), "type": code}},
            )
        except ScannerUnavailable:
            await _safe_audit(
                settings,
                event="response_blocked",
                outcome="blocked",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["scanner_unavailable"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "Configured scanner is unavailable; request blocked",
                        "type": "scanner_unavailable",
                    }
                },
            )
        except ProviderRequestError as exc:
            _record_observation(
                exc.status_code if isinstance(exc.status_code, int) else 502,
                (time.monotonic() - started) * 1000,
            )
            await _safe_audit(
                settings,
                event="response_error",
                outcome="error",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["provider_error"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            status = exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else 502
            return JSONResponse(
                status_code=status,
                content={"error": {"message": str(exc), "type": "provider_error"}},
            )
        except Exception:
            await _safe_audit(
                settings,
                event="response_error",
                outcome="error",
                provider=settings.provider,
                counts={"secrets_redacted": redacted_count},
                rules=["internal_error"],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "Frostgate could not safely complete this request",
                        "type": "frostgate_error",
                    }
                },
            )
        finally:
            key = None
            vault.clear()

    return app


async def _safe_audit(
    settings: Settings,
    *,
    event: str,
    outcome: str,
    provider: str,
    counts: dict[str, int],
    rules: list[str],
    latency_ms: int,
) -> None:
    try:
        await asyncio.to_thread(
            append_event,
            settings.audit_path,
            event=event,
            outcome=outcome,
            provider=provider,
            counts=counts,
            rules=rules,
            latency_ms=latency_ms,
        )
    except Exception:
        raise AuditUnavailable("Local audit write failed") from None


def _audit_unavailable_response() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "message": "Frostgate could not record this event",
                "type": "audit_unavailable",
            }
        },
    )
