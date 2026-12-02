# Opt-in read-only agent mode

Frostgate can run a small agent loop on top of its existing chat security path.
It is **disabled by default**, **read-only**, and deliberately narrow. It is not
an OS sandbox and it is not a general autonomous coding agent.

## What it can do

The model may call exactly three tools:

| Tool | Behavior | Bounds |
|---|---|---|
| `read_file` | Read a UTF-8 text file inside `project_root`. | 200 KB per file by default; binary and sensitive paths refused. |
| `list_dir` | List direct directory entries. | 500 entries; `.git`, `.venv`, `node_modules`, caches, credential directories, and symlinks skipped. |
| `search_text` | Literal substring search in text files. | 2,000 files scanned, 50 matches, 240 chars per match line. |

There is no shell, file write, delete, rename, network, package install, or
arbitrary process execution tool. The loop stops after `agentic_max_steps`
(default 6, maximum 32). Tool results are bounded and passed back to the model
through the normal Frostgate redaction and egress-inspection path.

## What it does not guarantee

- This is **not** a sandbox. The tools are bounded by path checks and privacy
  globs, not by an OS-level capability boundary.
- File contents are **untrusted input**. A malicious file can still contain
  prompt injection. The system prompt tells the model to treat file contents as
  data, but that is a mitigation, not a guarantee.
- Tool output may disclose file text to the configured model provider after the
  normal redaction/scanner path. Do not enable this mode on a project whose
  readable files you would not send to that provider.
- `search_text` is literal, not regex, and does not index Git history.
- Sensitive-path matching is glob-based and heuristic; it is not a complete
  data-loss-prevention system.
- Audit records are metadata-only (`agent_steps`, `agent_tool_calls`,
  `agent_blocked_tools`, character counts). They never store prompts or file
  contents.

## Configuration

```yaml
agentic_enabled: false
agentic_max_steps: 6
agentic_max_file_bytes: 200000
```

`agentic_max_steps` must be between 1 and 32. `agentic_max_file_bytes` must be
between 1,024 and 5,000,000.

## API

`POST /v1/frostgate/agent` is authenticated with the same local bearer token as
the rest of the gateway. It returns `404` when the mode is disabled.

```sh
curl -sS http://127.0.0.1:8000/v1/frostgate/agent \
  -H "Authorization: Bearer $(cat ~/.frostgate/local-token)" \
  -H 'Content-Type: application/json' \
  -d '{"input":"Read pyproject.toml and summarize the test command."}'
```

Example response shape:

```json
{
  "object": "frostgate.agent",
  "status": "completed",
  "output": "The test command is ...",
  "steps": 2,
  "tool_calls": 1,
  "blocked_tools": 0,
  "tools_used": {"read_file": 1}
}
```

`status` is `completed` when the model stops calling tools, `max_steps` when the
step budget is exhausted, or `context_budget` when the bounded chat-message
budget is reached. Blocked tool calls are reported to the model as
`{"error": "..."}` and counted in `blocked_tools`; they do not bypass the tool
policy.

## Security checklist before enabling

- Keep `require_local_auth: true`.
- Point `project_root` at the narrowest directory the agent needs.
- Keep `.privacyignore` current. Credential stores such as `.ssh`, `.aws`,
  `.gnupg`, `.kube`, `.docker`, `.config/gcloud`, `.netrc`, `.npmrc`, `.pypirc`,
  `.git-credentials`, and private key names are denied even when no ignore file
  matches them.
- Prefer a provider/account whose data handling you accept.
- Review the audit log after the first runs.
- Do not expose the gateway to an untrusted network just to use this mode.
