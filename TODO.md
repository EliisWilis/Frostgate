# TODO

## Capability discovery for all coding agents
- [x] Authenticated `GET /v1/frostgate/capabilities` endpoint is available.
- [x] The response documents `GET /v1/models`, Chat Completions, and Responses without exposing API keys, prompts, outputs, audit records, or filesystem paths.
- [x] The response states that streaming is buffered before inspection, tool calls are passed through while outputs still undergo egress checks, and the local scanner fails closed when enabled.

## Debugging and validation
- [x] All existing tests still pass: 50 passed.
- [x] Ruff check, Ruff format check, compileall, and git diff --check pass.
- [x] Real typing errors in the egress firewall and custom routing were fixed without changing runtime behavior; mypy passes for the source.
- [x] New tests cover authentication and the capability-response shape.

## Skill repository
- [x] All third-party skills (71 `agency-*` from `WebWakaHub/manus-agency-skills`, `reverse-engineer-anything`, and the duplicated external skills under `.agents/skills/`) were removed; only the project's own `frostgate-proxy` skill remains.
- [x] The optional external scanner was replaced with the project's own dependency-free `local_scanner` module (`local_scan_enabled`), keeping the same fail-closed behavior.

## Native agent protocol adapters
- [x] An Anthropic Messages adapter is available at `POST /v1/messages` for text, system, tool-use, tool-result, redaction, egress inspection, audit, and buffered SSE replay.
- [x] A Gemini GenerateContent adapter is available at `POST /v1beta/models/{model}:generateContent` for mapped content/system/generation fields, redaction, egress inspection, audit, and buffered SSE replay.
- [x] Contract tests for converters and native endpoints pass; live binary-agent tests remain open and are not claimed as certification.

## MCP integration for Codex
- [x] A read-only MCP JSON-RPC server is available through the `frostgate mcp` command over STDIO and the authenticated `POST /mcp` endpoint on the loopback listener.
- [x] Initial MCP tools cover capabilities, model discovery, metadata-only audit, installed-skill listing/reading, project-path policy checks, and deterministic security checks without arbitrary shell execution.
- [x] MCP request-size limits, local bearer authentication, project-root boundaries, privacyignore checks, bounded skill/audit reads, and sanitized errors are tested.
- [x] The README and agent compatibility guide document the separation between MCP tools and Codex model traffic through `/v1/responses`.
- [x] MCP contract tests pass; end-to-end verification with a specific Codex binary/version remains open and is not claimed as certified compatibility.
- [x] An opt-in A2A JSON-RPC facade (`a2a_enabled: true`) is available at `POST /a2a` and `/.well-known/agent-card.json`. It delegates text through the standard chat security path, is size-limited and authenticated, and does not require the `a2a-sdk` runtime dependency.
- [ ] End-to-end verification with a specific A2A client remains open and is not claimed as certified compatibility.

## Opt-in read-only agent mode
- [x] `agentic_enabled` is disabled by default; `agentic_max_steps` (1-32) and `agentic_max_file_bytes` (1,024-5,000,000) are validated.
- [x] `POST /v1/frostgate/agent` uses local bearer auth and returns `404` when disabled.
- [x] Tools are limited to `read_file`, `list_dir`, and `search_text`; no shell, write, delete, network, or package install.
- [x] Paths are confined to `project_root`; `.git`, sensitive globs, symlinks, and binary files are refused; reads and searches are bounded.
- [x] Agent requests and blocked tool calls produce metadata-only audit events.
- [x] Capabilities and `frostgate doctor` report the agentic mode state.
- [x] Unit, loop, and API tests cover traversal, sensitive files, binary files, tool errors, max steps, and audit metadata.
- [ ] Real-provider tool-calling behavior remains unverified; do not claim model-specific compatibility.
- [ ] GitHub issue templates and local backlog are ready, but no remote/`gh` is configured, so no issue has been filed.
