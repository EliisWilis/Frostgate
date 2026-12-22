<div align="center">
  <img src="assets/frostgate-logo.png" alt="Frostgate logo" width="176" />
  <h1>Frostgate</h1>
  <p>A local privacy gateway for AI coding agents</p>
  <p>
    <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white" alt="Python 3.12 or newer" />
    <img src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=nodedotjs&logoColor=white" alt="Node.js 20 or newer for the TypeScript CLI" />
    <a href="https://github.com/EliisWilis/Frostgate/actions/workflows/ci.yml"><img src="https://github.com/EliisWilis/Frostgate/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status" /></a>
    <a href="https://github.com/EliisWilis/Frostgate/actions/workflows/codeql.yml"><img src="https://github.com/EliisWilis/Frostgate/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL status" /></a>
    <a href="https://github.com/EliisWilis/Frostgate/actions/workflows/codacy.yml"><img src="https://github.com/EliisWilis/Frostgate/actions/workflows/codacy.yml/badge.svg?branch=main" alt="Codacy Security Scan status" /></a>
    <img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache-2.0 License" />
    <a href="#offline-demo"><img src="https://img.shields.io/badge/Demo-offline%20run-blue" alt="Run the offline demo" /></a>
    <a href="https://github.com/EliisWilis/Frostgate/stargazers"><img src="https://img.shields.io/github/stars/EliisWilis/Frostgate?style=flat&amp;cacheSeconds=300" alt="GitHub stars" /></a>
  </p>
  <p>
    <a href="https://m8ven.ai/mcp/eliiswilis/blue-ice-project?s=readme"><img src="https://m8ven.ai/badge/mcp/eliiswilis/blue-ice-project" alt="M8ven Score" /></a>
  </p>
</div>

Frostgate is an early-stage local gateway for AI coding agents, designed to help reduce accidental user-data exposure through bounded, configurable checks on supported requests and responses. It routes traffic to one explicitly selected AI provider. It is defense in depth, not a complete security boundary, sandbox, certified gateway, or guarantee of confidentiality or zero data retention.

## Highlights

- Route OpenAI Chat Completions requests through one explicitly selected provider or trusted custom OpenAI-compatible endpoint.
- Keep the upstream provider key in the gateway environment or OS keyring, separate from the local bearer token used by an agent.
- Discover model IDs through authenticated `/v1/models` when the selected upstream supports a compatible catalog.
- Apply configurable, bounded request/response checks and metadata-only local audit events; these controls are heuristics, not a sandbox.
- Optionally enable Anthropic Messages and Gemini GenerateContent adapters; both are disabled by default and cover only a mapped subset.
- Use the optional interactive, plain-text TypeScript/Node terminal client for chat, read-only agent calls, model discovery, and delegating supported Python commands.
- Generate bounded local JSONL test fixtures from an explicit schema with `frostgate synthetic-data`; it reads no source dataset and is not an anonymizer or Differential Privacy mechanism.
- Apply limited k-anonymity and optional distinct l-diversity to a local scalar JSONL table with `frostgate k-anonymize`, an explicit quasi-identifier policy, output allowlist, and suppression of classes that fail the declared thresholds; these are not universal anonymization or Differential Privacy mechanisms.

The repository includes a real offline demonstration rather than a hosted AI playground: it uses synthetic provider responses to exercise authentication, model listing, and chat completion without a real key or external network call.

## Contents

- [What it does](#what-it-does)
- [Tech stack](#tech-stack)
- [Supported APIs and providers](#supported-apis-and-providers)
- [Opt-in read-only agent mode](#opt-in-read-only-agent-mode)
- [Offline demo](#offline-demo)
- [Quick start](#quick-start)
- [Protecting your data](#protecting-your-data)
- [Install on Linux, macOS, and Windows](#install-on-linux-macos-and-windows)
- [Configure providers and credentials](#configure-providers-and-credentials)
- [Model discovery for agents](#model-discovery-for-agents)
- [Use the TypeScript/Node terminal client](#use-the-typescriptnode-terminal-client)
- [Interactive security console](#interactive-security-console)
- [Connect an agent or OpenAI-compatible client](#connect-an-agent-or-openai-compatible-client)
- [Agent connection matrix](#agent-connection-matrix)
- [Troubleshooting](#troubleshooting)
- [Agent installation and compatibility guide](docs/agent-integrations.md)
- [Commands](#commands)
- [Security-module maturity](#security-module-maturity)
- [Security, privacy, and operational limits](#security-privacy-and-operational-limits)
- [Development and checks](#development-and-checks)
- [Project documentation](#project-documentation)

## What it does

The service binds to a loopback IP address only (default `127.0.0.1:8080`). It requires a private local bearer token by default, applies request/response byte limits, and routes to one configured provider. Provider destinations are selected in local policy; request payloads cannot choose an outbound URL. The proxy does not rotate provider keys or silently fail over to another provider.

For requests that pass policy, the main path can:

- Check recognizable file-path references against the configured project root and `.privacyignore` patterns. This is a text-reference filter, not filesystem confinement. Bare sensitive filenames (`.env`, `id_rsa`, `*.pem`) are blocked by default; set `bare_sensitive_name_block: false` to allow mentioning them while still blocking absolute paths, project-root escapes, and `.privacyignore` matches. Instruction-heavy agents such as Gemini CLI need that setting because their own system prompt names those files. Windows-style absolute paths are blocked by default; set `foreign_absolute_path_block: false` when a client's own instructions contain Windows path examples (Codex CLI does).
- Replace recognized secrets with request-scoped placeholders before forwarding, then restore only exact placeholders after response checks. Detection is heuristic and does not guarantee secure erasure.
- Optionally reduce fenced Python, JavaScript/TypeScript, Go, and C code blocks to public contracts with `code_contract_only_enabled: true`. Bodies, defaults, comments, imports, decorators, initializers, and private/unexported declarations are removed according to each language; unsupported or malformed fenced blocks are replaced by an omission marker. Only fenced blocks are recognized, so prose, inline code, unfenced files, and encoded payloads still pass through. See [contract-only code reduction](docs/code-contract-only.md).
- Optionally scan 16-digit numeric strings and Indonesian mobile-number-shaped strings with `indonesian_pii_redaction_enabled: true`. These are candidate patterns only, may match unrelated values, and do not validate a NIK or phone subscription.
- Run the optional local scanner when explicitly enabled. It is disabled by default and is a dependency-free, in-process scanner; when enabled, any scan failure blocks the request.
- Inspect buffered model output for a limited set of risky shell-command patterns and unapproved Markdown links. This is a heuristic content check, not command-execution control.
- Optionally query public PyPI/npm registries about package names suggested in response text. This is not an install interceptor and discloses queried package names to those registries.
- Write bounded, owner-only, metadata-only audit events. Prompts, provider responses, API keys, and reversible secret mappings are not intended to be logged. If an audit write fails, the response is withheld and the API returns an audit error rather than silently treating the event as recorded.
- Retrieve the selected provider's model catalog through the authenticated local `/v1/models` route when the upstream supports OpenAI-compatible model listing; the API key remains on the proxy side.

Both Chat Completions and Responses payloads are buffered for inspection before delivery. Chat Completions SSE is recreated after checks. Responses SSE is parsed and inspected in full before replay; a terminal completion event is required and events after completion are rejected. This is not incremental streaming and adds latency and memory use.

## Tech stack

| Layer | Technologies | Role |
|---|---|---|
| Proxy service | Python 3.12+, FastAPI, Uvicorn/ASGI, asyncio | Local HTTP API and asynchronous request handling |
| Provider transport | HTTPX | Bounded upstream HTTP requests; redirects are disabled |
| Configuration and CLI | PyYAML, Typer | Local YAML policy and the `frostgate` control command |
| Credential storage | Environment variables, Python `keyring` | Provider credentials are kept out of YAML and command-line arguments |
| Optional scanning | Local scanner | Opt-in in-process scanner, disabled by default |
| TypeScript terminal client | TypeScript 5.6+, Node.js 20+ | Interactive plain-text front end; Node built-ins at runtime, no extra runtime package dependencies |
| Build and test tools | setuptools, wheel, pytest, pytest-asyncio, Ruff, mypy | Packaging, tests, lint/format, and optional development checks |

Versions and optional dependencies are declared in [`pyproject.toml`](pyproject.toml) and [`cli-node/package.json`](cli-node/package.json).

## Supported APIs and providers

| API | Availability | Notes |
|---|---|---|
| `GET /healthz` | Local service | Health endpoint; it is unauthenticated and does not disclose a provider key. |
| `GET /v1/frostgate/capabilities` | Authenticated local service | Non-secret discovery document for agent API paths, buffered streaming, tool-call pass-through, and enabled guard controls. |
| `POST /v1/frostgate/agent` | Opt-in local service | Bounded read-only agent loop. Disabled by default; enable with `agentic_enabled: true`. No shell, file write, or network tools. |
| `POST /mcp` | Authenticated local service | Read-only MCP JSON-RPC tools over Streamable HTTP; supports capability, model, audit, skill, and project-policy inspection. |
| `GET /v1/models` | Configured local service | Requires the local bearer token by default; fetches the selected provider's OpenAI-compatible model catalog. If the provider returns `404`, `405`, or `501`, Frostgate returns the configured model only and marks the response with `X-Frostgate-Models-Source: configured-fallback`. |
| `POST /v1/chat/completions` | Supported provider routes | OpenAI Chat Completions-compatible requests; provider and model must be configured. |
| `POST /v1/responses` | Native Responses only | Available for built-in `openai` or `litellm`, and for a custom provider with an explicitly registered native `responses_url`. Other providers return `501`; no lossy Chat Completions-to-Responses translation is attempted. |
| `POST /v1/messages` | Opt-in native-agent adapter | Enable with `native_anthropic_enabled: true`. Applies ingress path checks, secret redaction, optional local scanner and egress checks; buffered JSON/SSE is replayed after inspection. |
| `POST /v1beta/models/{model}:generateContent` and `:streamGenerateContent` | Opt-in native-agent adapter | Enable with `native_gemini_enabled: true`. Translates the supported text/function-call subset through Chat Completions and returns Gemini-shaped JSON or buffered SSE; unsupported part types are rejected. |

Built-in Chat Completions destinations are **OpenAI, OpenRouter, Groq, Google, Cerebras, loopback-only Ollama, and a loopback-only LiteLLM proxy**. Frostgate is not limited to that list: add any trusted provider or gateway that implements OpenAI Chat Completions with Bearer authentication. Custom providers may supply an explicit `models_url`; otherwise Frostgate derives `/models` from the configured `/chat/completions` endpoint. Ollama model names are discovered from its local tags API. A custom Responses URL is optional and must be explicitly supplied for an upstream that implements the native Responses API.

This is a broad compatibility path, not support for every proprietary protocol. The opt-in Anthropic Messages and Gemini GenerateContent adapters cover only the mapped text/tool subset; Gemini multimodal parts are not translated. They must still be verified with each installed client version. Other provider-specific APIs still need dedicated adapters. See the [agent compatibility guide](docs/agent-integrations.md) for client-specific limits.

Having an OpenAI-compatible base URL does not prove that a client uses a supported route, authentication header, streaming format, tool-call format, or model feature. Client examples are not certification or end-to-end test results. See [agent integration status](docs/agent-integrations.md).

## Opt-in read-only agent mode

Frostgate can run a small agent loop with exactly three read-only tools:
`read_file`, `list_dir`, and `search_text`. It is disabled by default and adds no
shell, file-write, delete, network, or package-install tool. Paths are confined
to `project_root`, sensitive globs and `.git` are refused, and file reads are
bounded.

```yaml
agentic_enabled: false
agentic_max_steps: 6
agentic_max_file_bytes: 200000
```

When enabled, `POST /v1/frostgate/agent` accepts `{"input": "..."}` and uses the
same local bearer token as the rest of the gateway. This is a narrow capability
boundary, not an OS sandbox: file contents are untrusted and may contain prompt
injection, and readable file text can still reach the configured provider after
normal redaction. See [the agentic mode guide](docs/agentic-mode.md) for limits,
API details, and the enabling checklist.

## Offline demo

Try the local request path without creating an AI-provider account or entering an API key. The fake provider is injected into the app; the demo makes no external network connection and uses only temporary synthetic credentials and responses.

From the repository root:

```sh
python -m pip install .
python examples/offline_demo.py
```

The demo verifies that unauthenticated model-list requests are rejected, an authenticated `GET /v1/models` returns two synthetic IDs, and an authenticated `POST /v1/chat/completions` returns a synthetic completion. It removes its temporary token and audit files when it finishes. This is a runnable local demo, not a live model response or hosted notebook.

[Watch the 5-second Frostgate demo video](docs/assets/frostgate-launch-demo.mp4) (MP4, 16:9). The moving background is AI-generated; the terminal panel shows output from the actual offline demo run. Provider responses are synthetic, and the video is not a live-provider or security guarantee demonstration.

## Quick start

Requirements: Python 3.12 or newer. The optional TypeScript terminal client requires Node.js 20 or newer.

From the repository root:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
frostgate init --project-root /absolute/path/to/your/project --provider openrouter
```

`--project-root` must be an existing directory. `init` creates local policy and a local bearer-token file under `~/.frostgate/`, plus a `.privacyignore` in the selected project unless one already exists. The `.frostgate` directory is a legacy storage namespace retained for compatibility. Review the generated policy and ignore rules before connecting an agent. Do not commit local config, token, or audit files.

In the same shell, set the upstream provider key without placing it in command history, then start the proxy:

```sh
read -r -s -p "OpenRouter API key: " FROSTGATE_OPENROUTER_API_KEY
printf '\n'
export FROSTGATE_OPENROUTER_API_KEY
frostgate start
```

Keep this process running. The service listens at `http://127.0.0.1:8080` by default. In a separate terminal, configure your client to use `http://127.0.0.1:8080/v1` and the local token in `~/.frostgate/local-token`. The local token authenticates to Frostgate; it is not the provider's API key.

The `init` command can offer to store a provider key in an available OS keyring. Use that option only if the selected system keyring has a secure, working backend. The Python CLI also supports `frostgate start --port 8081` and `frostgate start --config /path/to/private-config.yaml`. It refuses non-loopback bind addresses.

Locale-specific numeric redaction is disabled by default. It can be enabled in the private YAML configuration with `indonesian_pii_redaction_enabled: true`; it replaces number-shaped candidates reversibly for the current request, not as anonymization or identity verification.

Inspect the effective policy without printing provider credentials with `frostgate config list`. Read or change one setting with `frostgate config get KEY` and `frostgate config set KEY VALUE`; `frostgate config unset KEY` restores the default. Values are parsed as YAML and validated before the private config file is replaced.

## Protecting your data

Frostgate reduces accidental disclosure; it does not make provider-bound prompts confidential. Use it as one layer alongside least-privilege agent permissions, a private workspace, and an OS sandbox.

- **Keep the two credentials separate.** The upstream provider key stays in the Frostgate service environment or OS keyring. Agents receive only the local Frostgate bearer token from `~/.frostgate/local-token`, which is created as an owner-only file.
- **Filter before forwarding.** Recognized file-path references are checked against the configured project root and `.privacyignore`. Recognized secrets are replaced with request-scoped placeholders before the request leaves the machine, then exact placeholders are restored only after response checks.
- **Optional Indonesian numeric candidates.** `indonesian_pii_redaction_enabled` applies narrow regexes to 16-digit values and Indonesian mobile-number-shaped strings across supported request paths. It may have false positives and does not detect names, addresses, bank accounts, or all forms of NIK/phone numbers.
- **Bound the request and response.** Request and response byte limits, buffered inspection, optional local scanning, and heuristic egress checks are applied before delivery. The local scanner is disabled by default; when enabled, a scan failure blocks the request.
- **Opt in to encoded-secret checking.** `encoded_secret_check_enabled` defaults to `false`; when enabled it blocks buffered output matching request-scoped plaintext or supported Base64/Base64URL, hex, and percent-encoded forms, including after native Anthropic/Gemini placeholder reconstruction. The matcher has explicit candidate and value-size limits, so it can miss transformed, segmented, or over-limit values and is not proof of exfiltration.
- **Optional contract-only code reduction.** `code_contract_only_enabled` replaces fenced Python, JavaScript/TypeScript (including JSX/TSX), Go, and C code blocks with public contracts, removing bodies, defaults, comments, imports, decorators, initializers, and private/unexported declarations. Unsupported or unparseable fenced blocks are omitted instead of forwarded. This is fenced-code-only data minimization, not a repository sanitizer or confidentiality guarantee; see [contract-only code reduction](docs/code-contract-only.md).
- **Keep local state local.** Audit records are bounded, owner-only, and metadata-only by design: prompts, provider responses, API keys, and reversible secret mappings are not intended to be logged. A failed audit write withholds the response instead of silently dropping the event.
- **Know what still leaves.** Redaction is heuristic and incomplete. Remaining prompt and response content is sent to the selected provider and is subject to that provider's retention policy. Local metadata-only audit does not mean zero upstream retention. Loopback HTTP is not a boundary against a same-user process that can read the local token.
- **Do not commit private files.** Keep the generated policy, local token, audit log, and `.privacyignore` decisions out of version control. If the local token is exposed, stop the service and generate a new one.

See [Security, privacy, and operational limits](#security-privacy-and-operational-limits) for the full list of residual risks.

## Install on Linux, macOS, and Windows

Frostgate is a local Python application. The gateway itself works on Linux, macOS, Windows, and Windows Subsystem for Linux (WSL) as long as Python 3.12 or newer is available. Use a virtual environment so the gateway and its dependencies remain isolated from the operating system.

### Linux

Install Python and the repository with your distribution's package manager, then create the virtual environment:

```sh
# Debian/Ubuntu example; use the equivalent packages for your distribution.
sudo apt update
sudo apt install -y python3.12 python3.12-venv python3-pip git
git clone https://github.com/EliisWilis/frostgate.git
cd frostgate
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

### macOS

Install Python with [Homebrew](https://brew.sh/) or use the official Python installer. Homebrew users can run:

```sh
brew install python@3.12 git
git clone https://github.com/EliisWilis/frostgate.git
cd frostgate
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

### Windows PowerShell

Install Python 3.12+ from [python.org](https://www.python.org/downloads/windows/) or the Microsoft Store, and install Git from [git-scm.com](https://git-scm.com/download/win). In PowerShell:

```powershell
git clone https://github.com/EliisWilis/frostgate.git
Set-Location frostgate
py -3.12 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
```

If PowerShell activation is restricted by local policy, invoke the environment directly instead of changing a permanent policy:

```powershell
.\.venv\Scripts\frostgate.exe --help
```

Windows stores the local token and policy under the current user's home directory. Keep the default loopback binding; do not use `--host 0.0.0.0` or expose the service through a public firewall rule. WSL users should follow the Linux commands inside WSL and run the coding agent in the same WSL/network namespace when using `127.0.0.1`.

### Initialize and start on any OS

After installation, use an absolute project path. The project directory is the policy boundary used by path checks; it does not grant Frostgate filesystem sandboxing:

```sh
frostgate init --project-root /absolute/path/to/your/project --provider openrouter
frostgate provider use openrouter --model openrouter/auto
frostgate start
```

On Windows PowerShell, use a Windows path:

```powershell
frostgate init --project-root 'C:\Users\you\src\my-project' --provider openrouter
frostgate provider use openrouter --model openrouter/auto
frostgate start
```

Keep the terminal running. The local service is available at `http://127.0.0.1:8080`; health can be checked at `http://127.0.0.1:8080/healthz`. The default local token is at `~/.frostgate/local-token` on Unix-like systems and under the equivalent user home directory on Windows. Do not commit that token, generated policy, or audit files.

### Upgrade or uninstall

From an activated virtual environment, update the existing checkout in place:

```sh
frostgate update
```

The command refuses tracked local changes, runs `git pull --ff-only`, and reinstalls the package into the current interpreter. It does not clone again and does not touch local state under `~/.frostgate/`. Restart a running `frostgate start` process afterward. If you run it from another directory, pass the checkout explicitly:

```sh
frostgate update --repo /path/to/Frostgate
```

Git uses your existing credentials. If the remote needs a specific SSH key, set `GIT_SSH_COMMAND` for the update:

```sh
GIT_SSH_COMMAND='ssh -i ~/.ssh/id_ed25519_frostgate' frostgate update
```

If the checkout has diverged or you installed from a release archive without `.git`, update manually:

```sh
git pull --ff-only
python -m pip install --upgrade .
```

To remove the application, delete the checkout and `.venv`. Remove `~/.frostgate/` only after backing up or intentionally deleting its local token, policy, and audit files. Python package uninstall is optional because the virtual environment can be deleted as a unit:

```sh
python -m pip uninstall frostgate
```

## Configure providers and credentials

Provider keys are loaded from provider-specific environment variables or the OS keyring. Keys are not accepted as CLI arguments and are not supported as YAML fields. Keep key values out of source code, shell history, issue reports, and logs.

| Provider | Environment variable |
|---|---|
| OpenAI | `FROSTGATE_OPENAI_API_KEY` |
| OpenRouter | `FROSTGATE_OPENROUTER_API_KEY` |
| Groq | `FROSTGATE_GROQ_API_KEY` |
| Google | `FROSTGATE_GOOGLE_API_KEY` |
| Cerebras | `FROSTGATE_CEREBRAS_API_KEY` |
| Custom provider named `vendorx` | `FROSTGATE_CUSTOM_VENDORX_API_KEY` |
| Ollama | No cloud API key; loopback endpoint only |
| LiteLLM proxy | `FROSTGATE_LITELLM_API_KEY` (LiteLLM master or virtual key) |

For a different built-in provider, initialize or select it and set its corresponding key variable in the service shell. For example:

```sh
frostgate provider use openai --model '<model-id-supported-by-your-account>'
read -r -s -p "OpenAI API key: " FROSTGATE_OPENAI_API_KEY
printf '\n'
export FROSTGATE_OPENAI_API_KEY
frostgate start
```

Register a custom endpoint only if you control or trust it:

```sh
frostgate provider add vendorx \
  --url https://api.vendor.example/v1/chat/completions \
  --models-url https://api.vendor.example/v1/models \
  --model vendor-model
```

If, and only if, the upstream implements the native Responses API, register its separate native endpoint:

```sh
frostgate provider add vendorx \
  --url https://api.vendor.example/v1/chat/completions \
  --responses-url https://api.vendor.example/v1/responses \
  --model vendor-model
```

`--models-url` is optional when the provider uses the matching OpenAI-compatible `/models` route. `provider add` selects the new provider in local policy. Its HTTPS endpoint URLs are stored in the private policy file; the API key remains in the environment or keyring and is never accepted as a command-line argument. Frostgate sends that upstream key to both configured provider endpoints, so an explicit `--models-url` must be operated by the same provider you trust. Custom hosts are checked for public DNS answers, but the address is not pinned to the HTTP connection, so DNS rebinding/TOCTOU remains a residual risk. Use only trusted endpoints.

### Use a local LiteLLM proxy

Frostgate can forward to a LiteLLM proxy running on the same host. The destination is fixed at `http://127.0.0.1:4000`; it is not read from a request or a YAML URL field.

```sh
frostgate provider use litellm --model '<model_name from your LiteLLM config>'
read -r -s -p "LiteLLM master or virtual key: " FROSTGATE_LITELLM_API_KEY
printf '\n'
export FROSTGATE_LITELLM_API_KEY
frostgate start
```

Frostgate uses LiteLLM's OpenAI-compatible `POST /v1/chat/completions`, `GET /v1/models`, and `POST /v1/responses` routes. Configure LiteLLM's own `model_list` with the real providers and models; the model you select in Frostgate must match a LiteLLM `model_name`. The key in `FROSTGATE_LITELLM_API_KEY` is LiteLLM's credential, not an upstream provider key.

Do not configure LiteLLM to point back at Frostgate, which creates a loop. Agents must connect to Frostgate, not directly to LiteLLM, or their prompts bypass Frostgate's checks. Routing through LiteLLM expands the set of available models; it does not by itself certify any agent client or its streaming, tools, or authentication behavior.

### How the gateway router selects a provider

Select the active upstream on the Frostgate service, not separately in each agent. For example, `frostgate provider use openrouter --model openrouter/auto` routes requests from every local agent through that configured OpenRouter destination. The agent's model ID must be accepted by the active provider. The current router uses one selected upstream at a time; it does not provide per-agent upstream routing, key rotation, cross-provider fallback, or automatic failover. After changing providers, set that provider's key in the service environment or keyring and restart `frostgate start`.

The example policy [`config.example.yaml`](config.example.yaml) contains no API keys. Defaults include a 2,000,000-byte request limit, an 8,000,000-byte response limit, local auth enabled, registry checks disabled, the local scanner disabled, and the encoded-secret output check disabled. Optional fields include `allowed_domains`, custom providers, audit/token paths, and the project root. Use a private config file; never add credentials to YAML.

`encoded_secret_check_enabled` is an opt-in, fail-closed check on buffered output. When true, Frostgate compares request-scoped secret values against plaintext and Base64/Base64URL, hex, and percent-encoded forms, including after placeholder reconstruction on Chat, Responses, and native Anthropic/Gemini JSON/SSE paths. It caps the request-scoped secret set at 64 values of at most 4,096 UTF-8 bytes each; decoded candidate tokens are at most 8,192 characters for Base64/hex and 4,096 percent-encoded bytes (12,288 characters). Secret values shorter than 8 characters and over-limit tokens/values are not checked, so false negatives remain possible. A match withholds the response; it is a heuristic signal, not proof of provider exfiltration. The capability endpoint reports whether this control is enabled.

When `hybrid_summarize_enabled` is true, an eligible last user message is sent to loopback Ollama for summarization. The local Ollama process receives that message. A failed, empty, unchanged, or longer-than-input summary blocks the request by default (`hybrid_summarize_fail_closed: true`); setting this to `false` explicitly permits forwarding the original text. Short messages are not summarized and pass through unchanged. This is a local-recipient disclosure, not a privacy guarantee or semantic-preservation guarantee.

The summarizer keeps a small memory footprint: the request caps `num_ctx` at 2048 by default (configurable 512-8192 via `hybrid_summarize_num_ctx`), caps generated output at 256 tokens, and asks Ollama to unload the model after 30 seconds. With a quantized small model this fits roughly 1-2 GB of RAM: `llama3.2:1b` (about 1 GB) or `qwen2.5:1.5b` (about 1.5 GB) at the default context. Frostgate does not install Ollama or download models; the memory figure depends on the chosen model file and Ollama's own overhead.

### Model discovery for agents

`GET http://127.0.0.1:8080/v1/models` asks the selected upstream for its model catalog using the provider credential held by the Frostgate service. The local agent only needs the separate Frostgate token. The `frostgate-node models` command displays the same result. The list contains model IDs, not capability guarantees; a provider can expose models that do not support every tool, streaming mode, or API route.

An agent that queries the OpenAI-compatible `/v1/models` route may display the upstream model IDs. Some clients—including configurations that require an explicit model list—do not automatically query that route; add the returned model ID in the agent's own provider settings when needed. When an upstream does not implement model listing (`404`, `405`, or `501`), Frostgate returns only the configured model so existing client setup can still proceed. This does not make every agent's native protocol compatible.

Agents that need to discover the gateway contract can call the authenticated `/v1/frostgate/capabilities` endpoint. It reports the selected provider and model, API paths, native Responses availability, buffered streaming behavior, tool-call pass-through, and enabled guard controls. It never returns provider credentials, prompts, responses, audit records, or filesystem paths.

### Codex MCP tools

Frostgate also exposes a read-only MCP server for Codex. MCP is an additional tools channel; it does not replace the model gateway. Codex model traffic still uses the native Responses API at `/v1/responses` when the selected provider supports it.

For a local Codex process, use the STDIO transport:

```toml
[mcp_servers.frostgate]
command = "frostgate"
args = ["mcp"]
enabled = true
```

When Frostgate is already running, the authenticated Streamable HTTP transport is available at `http://127.0.0.1:8080/mcp`:

```toml
[mcp_servers.frostgate]
url = "http://127.0.0.1:8080/mcp"
bearer_token_env_var = "FROSTGATE_TOKEN"
enabled = true
```

Set the local token in the environment without placing it in `config.toml`:

```sh
export FROSTGATE_TOKEN="$(cat "$HOME/.frostgate/local-token")"
```

The initial MCP tools are read-only: capability discovery, model listing, metadata-only audit reading, installed-skill listing/reading, project-path policy checks, and deterministic security checks. MCP does not expose arbitrary shell execution, provider credentials, prompts, responses, or secret mappings. The MCP contract is tested locally; no Codex binary version is claimed as end-to-end verified yet.

### Optional host-side credentials for fixed read-only API tools

The agent can optionally call locally registered, fixed-destination HTTPS `GET` operations. This is separate from the model HTTP proxy and is disabled by default. It is available only through the authenticated `/v1/frostgate/agent` route; MCP does not execute these API operations. No service-specific integration is enabled by default.

Add an operation to the private user-level `~/.frostgate/config.yaml` and enable agentic mode. Replace the example host and path with the exact API endpoint you trust:

```yaml
agentic_enabled: true
credentialed_tools_enabled: true
credentialed_tools:
  - name: support_search
    description: Search the approved support API for a short query.
    endpoint: https://api.vendor.example/v1/search
    credential_env: FROSTGATE_TOOL_SUPPORT_TOKEN
    max_response_bytes: 16384
    parameters:
      - name: q
        type: string
        description: Search phrase
        required: true
        max_length: 200
```

Set `FROSTGATE_TOOL_SUPPORT_TOKEN` only in the Frostgate service environment. Do not put its value in YAML, agent settings, tool arguments, or project files. Frostgate attaches it as a Bearer header locally. The model can select only the registered operation and its declared query parameters; it cannot choose the URL, path, method, headers, or request body. Current operations are GET-only, limited to eight registrations, eight calls per agent turn, 16 KiB per response, and 64 KiB of outbound-tool results per turn. Redirects are disabled, calls time out after ten seconds, and runtime DNS answers must be public. The DNS check is not pinned to the connection, so DNS rebinding/TOCTOU remains a residual risk. Before returning a tool result to the model, Frostgate checks the injected token against bounded plaintext, Base64/Base64URL, hex, and percent-encoded forms. Fragmented, transformed, or over-limit values can still be missed; this is not a comprehensive response-secret scanner.

The API response is returned to the model as tool output after Frostgate's ordinary request handling. Configure only endpoints and query fields whose results are appropriate to send to the selected AI provider. This feature does not make the external API, its data, or the provider private; it is not a sandbox or a universal leak-prevention guarantee. Tests use synthetic fixtures and mocked HTTP clients only; no live API or real credential is used by the test suite.

## Use the TypeScript/Node terminal client

The Node client is an optional interactive, plain-text TypeScript front end. It uses ordinary text labels, with no decorative terminal symbols or ANSI styling. Direct `models`, `capabilities`, `chat`, and `agent` calls read the private local token file and call only `127.0.0.1`; other commands delegate to the Python CLI. It does not read or handle provider API keys. Token ownership/permission validation for direct calls is currently Unix-oriented; on Windows, use the Python `frostgate` CLI until equivalent secure ACL validation is implemented and tested.

From the repository root, after installing the Python package:

```sh
cd cli-node
npm ci
npm run build
npm link
frostgate-node help
frostgate-node
```

The installed command is `frostgate-node` so it does not collide with the Python `frostgate` executable that the Node front end uses for delegated commands. The Python service must be initialized and running first for direct chat, agent, model, and capability calls; delegated commands use the Python CLI.

Start the interactive client with no arguments. It supports these commands:

```text
/help                 Show the command list
/models               List configured models
/capabilities         Show provider, model, and agentic state
/agent TEXT           Run the read-only agent endpoint
/model NAME           Change the chat model for this session
/clear                Clear conversation history
/exit                 Exit
```

Non-interactive examples:

```sh
frostgate-node chat "Summarize this repository"
frostgate-node chat --model openrouter/auto --system "Be concise" "Explain the policy"
frostgate-node agent "List the top-level files"
frostgate-node models --port 8080
frostgate-node capabilities
frostgate-node config list
```

`chat` and `agent` accept `--port N`, `--model NAME`, `--system TEXT`, and `--json`. In interactive mode, `--agent` routes plain input to the read-only agent endpoint instead of chat. `models` and `capabilities` accept `--port N`. Run `frostgate-node help` for the full command list, including delegated `init`, `start`, `audit`, `provider`, `doctor`, `mcp`, `git`, `snapshot`, `provenance`, `honey-token`, and `config` commands.

`frostgate-node setup` runs the interactive wizard for the provider, model, optional controls, and one of 13 selectable agents. It writes only through the validated Python CLI and never stores a provider key in YAML. See [cli-node/README.md](cli-node/README.md) for the wizard details.

### Interactive security console

The Python CLI includes an optional terminal console for previewing a prompt against the local guards before forwarding it through a running Frostgate proxy. Install the extra dependencies once:

```sh
python -m pip install "frostgate[console]"
```

Start the proxy in one terminal, then open the console in another:

```sh
frostgate start
frostgate console
```

`frostgate console` uses `127.0.0.1:8080` by default. Pass `--port N` to match a different proxy port and `--config PATH` to use a non-default policy file. The console reads the same policy and local token as the proxy; it does not ask for or write provider API keys.

Each input line is scanned before anything is sent. The result table reports the action, risk score, and latency for each enabled guard. The console supports these commands:

| Command | Purpose |
|---|---|
| `/scanners` | Show which guards are active and their limits. |
| `/toggle <injection\|pii\|toxicity\|all> [on\|off]` | Enable or disable a guard for this session. |
| `/threshold <0.0-1.0>` | Set the local block threshold. |
| `/clear` | Clear the screen and redraw the header. |
| `/help` | Show the command list. |
| `/exit` | Leave the console. |

`PASSED` sends the prompt unchanged. `SANITIZED` sends the rewritten prompt, with redacted spans highlighted as `[REDACTED:...]`. `BLOCKED` never forwards the prompt to the model. Every forwarded prompt still passes through the running Frostgate proxy and its normal request checks.

The local injection and toxicity checks are bounded keyword heuristics, not semantic classifiers. PII handling uses the existing secret redactor and its opt-in Indonesian number shapes. These are previews, not a guarantee that a prompt is safe or that all sensitive data was found.

### Docker

Run the proxy and the setup wizard from one image on Linux:

```sh
cd /path/to/your/project
/path/to/Frostgate/docker/frostgate build
/path/to/Frostgate/docker/frostgate setup
/path/to/Frostgate/docker/frostgate up -d
```

The container uses host networking, runs as your UID/GID, and mounts `~/.frostgate` and the current project at the same absolute paths. See [docs/docker.md](docs/docker.md) for install commands, provider environment variables, and limits.

## Connect an agent or OpenAI-compatible client

Install the agent using its official instructions in the [detailed agent guide](docs/agent-integrations.md), then point it at `http://127.0.0.1:8080/v1` if it supports a local OpenAI-compatible endpoint. Give the agent the **local Frostgate token** from `~/.frostgate/local-token`; keep the upstream OpenAI/OpenRouter/Groq/Google/Cerebras/custom-provider key in the Frostgate service environment or OS keyring. Never paste the upstream provider key into an agent configured to call Frostgate.

For clients that support these environment names, a common local-token setup is:

```sh
export OPENAI_BASE_URL='http://127.0.0.1:8080/v1'
export OPENAI_API_KEY="$(cat "$HOME/.frostgate/local-token")"
```

Client variable names and authentication behavior differ. Use each agent's documented secret mechanism, and verify that it sends `Authorization: Bearer <local-token>` to the gateway. Run the client on the same machine/network namespace as Frostgate; a remote agent cannot reach the host's loopback address by default.

Integration status is about **Frostgate**, not another gateway. LiteLLM's harness list, base-URL guide, or agent examples do not establish that the same client works through Frostgate: the routes, authentication, buffering, and tool behavior differ. Do not copy LiteLLM compatibility claims into this table without a Frostgate test.

**Verified end-to-end with Frostgate: none.** No live provider account or agent binary was used for a round trip in this repository. Automated tests use synthetic upstream responses. The table separates the route Frostgate implements from the client test that has actually been performed.

### Provider test status

Provider routes are implemented and covered by contract tests with synthetic upstreams. That is not a live-account certification: OpenAI, OpenRouter, Groq, Google, Cerebras, Ollama, and custom providers have not been tested against a real provider account in this repository. A provider can accept the configured route and still differ in model support, streaming, tools, or error behavior.

### Agent connection matrix

Use the official installation method for the agent, then point it at the route below. The gateway URL is the same on Linux, macOS, Windows, and WSL; only the shell syntax for setting environment variables changes. The token in every row is the **local Frostgate token**, never an upstream provider key.

Status column: **Tested** means the real client was run against Frostgate. **Same path** means the client speaks the same Chat Completions contract as OpenCode, so it needs no separate verification.

| Agent | Status | Point it at | Frostgate route | Notes |
|---|---|---|---|---|
| OpenCode | Tested — conditional | `/v1` | Chat Completions | OpenCode 2.4.6 completed a chat and `read` tool-call loop against Frostgate on 19 December 2026 using a separate config, `--standalone`, and `project_root: /`. At the normal project root its own system prompt paths were blocked with `path_outside_project_root`. Widening the root is a debugging step, not a recommended default. |
| Codex CLI / Codex desktop | Documented — not working with CLI 0.178 default | `/v1/responses` plus `/mcp` | Responses | Codex CLI 0.178.0 removed `wire_api = "chat"`; `wire_api = "responses"` returned `501` because the selected provider had no native Responses route. It needs an OpenAI-selected upstream, or a trusted HTTPS custom provider with an explicitly registered `responses_url`. Also needs `bare_sensitive_name_block: false` and `foreign_absolute_path_block: false`, plus `web_search = "disabled"`. |
| Claude Code | Tested — conditional | `/v1/messages` | Anthropic adapter | Claude Code 2.1.348 completed chat and a `Read` tool-call loop with `project_root: /` on 19 December 2026. At the normal project root its own system prompt was blocked with `path_outside_project_root`. Widening the root is a debugging step, not a recommended default. Accepts `Authorization` or `x-api-key`; a `system`-role message inside `messages` is handled. |
| Gemini CLI | Documented — blocked in testing | `generateContent` | Gemini adapter | Gemini CLI 0.74.0 returned `403 sensitive_path_reference` even with `bare_sensitive_name_block: false` and `foreign_absolute_path_block: false`, because its own system prompt names `.env` and `.git`. No verified configuration yet. Accepts `Authorization` or `x-goog-api-key`. |
| Cline | Reached gateway — incomplete | `/v1` | Chat Completions | Cline CLI 3.0.77 with the `openai-compatible` provider and `project_root: /` sent repeated tool-call requests, then hit Frostgate's 100-message limit (`messages must contain between 1 and 100 entries`). No clean completion; the VS Code extension was not run. |
| Roo Code | Documented — not tested | `/v1` | Chat Completions | Set the provider to an OpenAI-compatible custom URL. |
| Kilo Code | Documented — CLI test failed | `/v1` | Chat Completions | Use the OpenAI-compatible provider with a custom base URL. Kilo CLI 7.9.0 did not load the test custom provider config (`Model not found: frostgate/mock-model`); the extension was not run. |
| Continue | Tested CLI — extension not run | `/v1` | Chat Completions | Continue CLI 1.5.47 completed chat and a `Read` tool-call loop with `project_root: /` on 19 December 2026. Set `useResponsesApi: false` unless a native Responses provider is configured. |
| Goose | Tested CLI — desktop not run | `/v1` | Chat Completions | Goose CLI 1.64.0 completed chat and a `shell` tool-call loop with `project_root: /` on 19 December 2026 using a custom OpenAI provider. Use its local credential store; the token is the local Frostgate token. |
| Qwen Code | Documented — blocked in testing | `/v1` | Chat Completions | Qwen Code 0.30.5 returned `403 sensitive_path_reference`; no verified configuration yet. |
| OpenClaw | Tested CLI | `/v1` | Chat Completions | OpenClaw CLI 2026.12.15 (requires Node ≥24.16) completed chat and a `read` tool-call loop with `agent exec`, a custom `openai-completions` provider, and `project_root: /` on 19 December 2026. Keep the token in its environment or secret file, not in a shared project config. |
| Hermes Agent | Tested CLI — desktop not run | `/v1` | Chat Completions | Hermes Agent 1.0.6 completed chat and a `read_file` tool-call loop on 19–20 December 2026 with `project_root: /`, a `providers.custom` entry (`base_url`, `key_env`), and the local token in the environment. Both one-shot runs sent `stream: true` and accepted the gateway's SSE reply; Frostgate still forwards non-streaming upstream. Tested on Python 3.14 without the optional `browser-harness` package (its Pillow pin conflicts with pip). |
| OpenHands | Documented — not tested | `/v1` | Chat Completions | Use the LiteLLM/custom provider fields for base URL and key. |
| Zed (agent panel) | Documented — not tested | `/v1` | Chat Completions | Use an OpenAI-compatible provider entry with the local token. |

For exact config files, credential locations, protocol details, and per-client caveats, use the [agent installation and compatibility guide](docs/agent-integrations.md).

### Install and connect each agent

Run `frostgate-node setup` for an interactive guide covering 12 agents, or install each client from its official page and apply the connection below. In every case the API key is the **local Frostgate token** from `~/.frostgate/local-token`, the base URL is `http://127.0.0.1:8080/v1` unless noted, and the model ID must be accepted by the selected upstream.

- **OpenCode** — [install](https://opencode.ai/docs/); configure an OpenAI-compatible provider with the base URL, local token, and model ID, then run with `--standalone`. Tested conditional on `project_root: /`.
- **Codex CLI / desktop** — [install CLI](https://developers.openai.com/codex/cli); configure a custom provider with `base_url = "http://127.0.0.1:8080/v1"`, `wire_api = "responses"`, and `env_key = "FROSTGATE_TOKEN"`. Requires the built-in `openai` provider or a custom provider registered with `--responses-url`; otherwise `/v1/responses` returns `501`.
- **Claude Code** — [install](https://code.claude.com/docs/en/setup.md); set `ANTHROPIC_BASE_URL="http://127.0.0.1:8080"` and `ANTHROPIC_AUTH_TOKEN="$(cat "$HOME/.frostgate/local-token")"`; Frostgate uses the `/v1/messages` adapter. Tested conditional on `project_root: /`.
- **Gemini CLI** — [install](https://geminicli.com/docs/get-started/installation/); set `GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:8080"` and `GEMINI_API_KEY="$(cat "$HOME/.frostgate/local-token")"`; Frostgate uses the Gemini `generateContent` adapter. Tested CLI 0.74.0 was blocked with `sensitive_path_reference` because its own prompt names `.env` and `.git`.
- **Cline** — [install extension](https://docs.cline.bot/getting-started/installing-cline); choose **OpenAI Compatible**, enter the base URL, local token, and model ID. CLI 3.0.77 looped tool calls into Frostgate's 100-message limit; the extension was not run.
- **Roo Code** — [install extension](https://docs.roocode.com/getting-started/installing); choose **OpenAI Compatible**, enter the base URL, local token, and model ID. Not tested; Roo requires native tool calling.
- **Kilo Code** — [install](https://kilo.ai/docs/getting-started/installing); add a custom **OpenAI Compatible** provider with the base URL, local token, and model ID. CLI 7.9.0 did not load the test custom provider; the extension was not run.
- **Continue** — [install](https://docs.continue.dev/customize/deep-dives/configuration); configure `provider: openai`, `apiBase: http://127.0.0.1:8080/v1`, `apiKey: "${{ secrets.FROSTGATE_TOKEN }}"`, `useResponsesApi: false`, and put `FROSTGATE_TOKEN` in `~/.continue/.env`. CLI 1.5.47 was tested conditional on `project_root: /`; the extension was not run.
- **Goose** — [install](https://goose-docs.ai/docs/getting-started/installation/); in Desktop open Settings → Models → Configure providers → Add Custom Provider → **OpenAI Compatible**, with API URL `http://127.0.0.1:8080/v1/chat/completions` and the local token in Goose's credential store. CLI 1.64.0 was tested with `GOOSE_DISABLE_KEYRING=1` and `project_root: /`; the desktop app was not run.
- **Qwen Code** — [install](https://github.com/QwenLM/qwen-code); in `~/.qwen/settings.json` configure the `openai` provider with `baseUrl: http://127.0.0.1:8080/v1`, `envKey: FROSTGATE_API_KEY`, and a model ID; set `FROSTGATE_API_KEY` to the local token. Tested CLI 0.30.5 was blocked with `sensitive_path_reference`.
- **OpenClaw** — [install](https://docs.openclaw.ai/install) (Node ≥24.16); merge an `openai-completions` provider into `~/.openclaw/openclaw.json` with `baseUrl: http://127.0.0.1:8080/v1`, `apiKey: "${FROSTGATE_TOKEN}"`, and a model entry; set `FROSTGATE_TOKEN` in OpenClaw's state-directory `.env` or process environment. CLI 2026.12.15 was tested conditional on `project_root: /`.
- **Hermes Agent** — [install](https://hermes-agent.nousresearch.com/docs/getting-started/quickstart); add a `providers.custom` entry in `~/.hermes/config.yaml` with `base_url: http://127.0.0.1:8080/v1`, `key_env: FROSTGATE_TOKEN`, and the model IDs; set `FROSTGATE_TOKEN` in the environment or `~/.hermes/.env`. Agent 1.0.6 was tested on Python 3.14 without `browser-harness` and with `project_root: /`; desktop was not run.
- **OpenHands** — [install Agent Canvas](https://docs.openhands.dev/openhands/usage/agent-canvas/setup); in **Settings → LLM → Advanced** set model `openai/<model-id>`, Base URL `http://127.0.0.1:8080/v1`, and API key to the local token. If Canvas runs in Docker, use a host address reachable from the backend instead of `127.0.0.1`. Not tested against Frostgate.
- **Zed** — [install](https://zed.dev/download); in Agent Settings → LLM Providers → Add Provider → **OpenAI-compatible**, set the API URL to `http://127.0.0.1:8080/v1` and add the model ID; store the local token in Zed's system keychain or set `FROSTGATE_API_KEY` in the environment. Not tested against Frostgate.

If a client speaks a protocol Frostgate does not expose, run LiteLLM in front of Frostgate for that client and keep Frostgate as the last hop to the provider. That keeps prompts inside Frostgate's checks while LiteLLM only translates the wire format; do not point LiteLLM back at Frostgate, which would loop.

Clients with a clean end-to-end run verified against Frostgate: Claude Code 2.1.348 (chat and a `Read` tool-call loop), Continue CLI 1.5.47 (chat and a `Read` tool-call loop), Goose CLI 1.64.0 (chat and a `shell` tool-call loop), Hermes Agent 1.0.6 (chat and a `read_file` tool-call loop), OpenClaw CLI 2026.12.15 (chat and a `read` tool-call loop), and OpenCode 2.4.6 (chat and a `read` tool-call loop). Claude Code, Continue CLI, Goose, Hermes Agent, OpenClaw, and OpenCode needed `project_root: /`, which weakens blast-radius containment; treat them as conditional. Gemini CLI 0.74.0 and Qwen Code 0.30.5 were blocked with `sensitive_path_reference`, Codex CLI 0.178.0 received `501` on `/v1/responses`, Cline CLI 3.0.77 looped tool calls into Frostgate's 100-message limit, and Kilo CLI 7.9.0 did not load the custom provider config. The remaining clients were not run with real binaries. Model quality, provider accounts, and tool behavior of each client release remain outside that proof.

## Troubleshooting

### `401 unauthorized` or the agent cannot connect

Confirm that Frostgate is running, the client uses `http://127.0.0.1:8080/v1`, and the client sends `Authorization: Bearer <local-token>`. Read the token from `~/.frostgate/local-token` (or the equivalent Windows user-home path) and do not substitute the upstream provider key. For MCP HTTP, set `FROSTGATE_TOKEN` and use `/mcp`, not `/v1/mcp`.

### `501` from `/v1/responses`

The selected provider does not have a registered native Responses endpoint. Use Chat Completions with an agent that supports it, select the built-in `openai` provider, or register a trusted custom provider with `--responses-url`. Frostgate intentionally does not perform a lossy protocol translation.

### The model list is empty or missing the expected model

Run `frostgate provider list`, confirm the active provider and model with `frostgate provider use`, and call the authenticated `/v1/models` route. If the upstream does not implement `/models`, Frostgate returns the configured model as a fallback. A listed model is not a guarantee that the model supports tools, streaming, or Responses.

### MCP STDIO starts and immediately exits

Run `frostgate mcp --help` from the same virtual environment used by the agent, then test the command manually with a temporary configuration. For a desktop agent, use the absolute path to the executable when its environment does not inherit the activated shell. STDIO is a protocol process: do not start it as a background HTTP server and do not write diagnostic text to its standard output.

### MCP HTTP returns `404`, `413`, or `500`

Use `POST http://127.0.0.1:8080/mcp` with the local bearer token. `413` means the bounded request-size policy rejected the payload. Check the service terminal and metadata-only audit output for sanitized diagnostics; provider credentials, prompts, responses, and secret mappings are intentionally not logged.

### The provider request is blocked

Review the project root, `.privacyignore`, configured allowed domains, request/response size limits, egress policy, and optional local scanner state. When the scanner is enabled, any scan failure blocks requests by design. Do not disable security controls merely to make an unverified client appear compatible.

## Commands

The Python CLI is `frostgate`. The TypeScript/Node front end is `frostgate-node` after `npm link`.

| Command | Purpose |
|---|---|
| `frostgate --help` | Show available commands in plain text. |
| `frostgate init --project-root PATH --provider NAME` | Create private policy and local token files; `--force` replaces policy settings, not an existing key. |
| `frostgate start [--host 127.0.0.1] [--port 8080] [--config PATH]` | Start the loopback-only API service. |
| `frostgate mcp [--config PATH]` | Serve read-only MCP tools over STDIO for local coding agents. |
| `frostgate console [--port 8080] [--config PATH]` | Open the interactive prompt security console; requires `frostgate[console]` and a running proxy. |
| `frostgate provider list [--config PATH]` | List built-in and registered provider names without credential data. |
| `frostgate provider use NAME [--model MODEL] [--config PATH]` | Select one built-in or registered provider explicitly. |
| `frostgate provider add NAME --url URL [--models-url URL] [--responses-url URL] [--model MODEL] [--keyring]` | Register a trusted HTTPS OpenAI-compatible provider and optional model-catalog URL; API keys are never command-line arguments. |
| `frostgate synthetic-data --schema PATH [--count 1..1000] [--seed INTEGER]` | Generate local JSONL fixtures from a small explicit schema; no sample dataset or provider is read or contacted. |
| `frostgate k-anonymize --input JSONL_PATH --policy POLICY_JSON` | Locally generalize declared quasi-identifiers, drop direct identifiers, emit only allowlisted fields, and optionally enforce declared distinct l-diversity before release. |
| `frostgate audit [--limit 1..500] [--config PATH]` | Display recent metadata-only audit records; default limit is 50. |
| `frostgate config list [--config PATH]` | Print effective policy settings as YAML without provider credentials. |
| `frostgate config get KEY [--config PATH]` | Print one effective setting. |
| `frostgate config set KEY VALUE [--config PATH]` | Validate and persist one setting; `VALUE` is parsed as YAML. |
| `frostgate config unset KEY [--config PATH]` | Remove one setting and restore its default. |
| `frostgate-node` | Start the interactive plain-text client. |
| `frostgate-node chat [--port N] [--model NAME] [--system TEXT] [--json] [TEXT]` | Send one chat message, or start interactive mode when `TEXT` is omitted. |
| `frostgate-node agent [--port N] [--json] TEXT` | Call the opt-in read-only agent endpoint. |
| `frostgate-node models [--port N]` | Query and print models exposed by local `/v1/models` on supported Unix-like systems; Windows token ACL validation is not yet supported by this command. |
| `frostgate-node capabilities [--port N]` | Print the local capability document. |
| `frostgate-node console [--port N]` | Delegate to the Python interactive security console. |
| `frostgate-node init|start|audit|provider|doctor|mcp|git|snapshot|provenance|honey-token|config ...` | Delegate to the Python CLI with the same arguments. |

Example, using only a schema of synthetic categories and bounded values:

```sh
frostgate synthetic-data --schema examples/synthetic-data-schema.json --count 5 --seed 42 > fixtures.jsonl
```

The command supports scalar strings (length bounds or enum), integers and numbers (finite minimum/maximum bounds or enum), and booleans. Nested objects/arrays and other JSON Schema keywords are rejected rather than silently ignored. Do not put real values in schema enums: the generator copies enum values into its output. The optional seed is only for reproducibility, not cryptographic randomness. This produces test fixtures only; it does not model a dataset's distribution, establish anonymity, or provide differential privacy.

Run the table transformer on the clearly synthetic example files:

```sh
frostgate k-anonymize \
  --input examples/k-anonymity-input.jsonl \
  --policy examples/k-anonymity-policy.json > released.jsonl
```

It validates the bounded input and policy before writing any rows; released JSONL goes to stdout and only aggregate counts go to stderr. The policy must classify every input column as either an output field or a direct identifier to drop, declare all quasi-identifiers among output fields, and specify explicit generalization levels. Supported rules are integer buckets, date buckets, string prefixes, explicit category maps, and wildcarding. A `date_bucket` rule requires a positive `width_years` (bounded to 1–1,000) and a valid calendar date formatted exactly as `YYYY-MM-DD`; it outputs a deterministic inclusive year range such as `[2000,2009]`. When `date_bucket` is the first rule for a QI, it is applied to every row before k/l eligibility checks, so raw dates cannot bypass that declared transformation; later configured levels remain escalation steps. Any final QI class smaller than `k` is suppressed in full. Optionally, add `"l_diversity": {"l": 2, "sensitive_fields": ["segment"]}` to require at least two distinct scalar values for the declared sensitive field in every released QI class; sensitive fields must be output fields and cannot also be QIs. The engine tries the next configured QI generalization levels before suppressing any class that still fails either threshold. This is a literal distinct-value check, not a guarantee against skewed distributions or semantically similar values; declared sensitive columns are still released. Generalization and suppression apply only to the released rows and QIs declared in the policy. This is a local one-release transformation, not a general-purpose anonymizer: the operator must identify the relevant quasi-identifiers and comparison population. It does not account for repeated releases or outside linkage, provide population-wide anonymity, or provide differential privacy.

For help on an individual command, run `frostgate COMMAND --help`, for example `frostgate provider add --help`. The Python executable is required for delegated commands from the Node client.

## Security-module maturity

The project was audited against a 20-module target. **None of the 20 modules is complete.** The status below distinguishes an active but partial control from a missing target; a helper file alone does not mean that a feature is integrated into the live proxy.

| # | Module | Status | What exists / important boundary |
|---:|---|---|---|
| 1 | PID-bound session proof | Partial | Local bearer auth is on by default; no PID-bound proof or transport. |
| 2 | RAM-only vault, memory lock, zero-fill | Partial | Request-scoped mappings are cleared; no reliable locked-memory or zeroization guarantee. |
| 3 | Project path blast-radius sandbox | Partial | Recognized path references are checked; this is not an OS/filesystem sandbox. |
| 4 | Git history/staged-diff secret guard | Missing | No Git history or index inspection. |
| 5 | Indirect prompt-injection stripping | Missing | No provenance-aware injection/Unicode sanitizer. |
| 6 | Secret, PII, and entropy redaction | Partial | Pattern and entropy heuristics with placeholders; optional Indonesian number-shaped candidates are supported but not identity-validated. Detection is incomplete. |
| 7 | AST code anonymizer | Partial | Opt-in fenced-code identifier renaming is wired on Chat and translated adapters; parser availability and scope/semantic safety remain limited. Separately, opt-in `code_contract_only_enabled` reduces fenced Python/JavaScript/TypeScript/Go/C blocks to public contracts and omits unsupported blocks on supported ingress paths; it is fenced-code-only and not a repository sanitizer. |
| 8 | Topology/comment scrubber | Missing | No integrated topology or comment scrubber. |
| 9 | Differential privacy on constants | Missing / not implemented as proposed | No differential privacy. Reversible numeric scaling is not differential privacy and must not be described as such. |
| 10 | Synthetic cryptographic honey token | Partial | Opt-in canary is wired on Chat and translated-adapter paths; an echo is an observation, not proof of provider training. |
| 11 | Split inference across providers | Partial | Planning helper only; no two-provider request orchestration. |
| 12 | Traffic padding and temporal jitter | Missing | Bounded optional pre-forward jitter exists, but it does not hide timing patterns and adds no padding. |
| 13 | Hybrid local/cloud prompt splitter | Partial | Optional loopback summarizer is wired on Chat and translated adapters; eligible failures block by default, but Responses and direct native paths are not summarized. |
| 14 | ZDR routing and quota radar | Partial | Direct routing and bounded same-provider retries; no ZDR guarantee, key rotation, cross-provider fallback, or integrated quota radar. |
| 15 | Hallucinated-package guard | Partial | Optional response-text checks for PyPI/npm; does not intercept actual install commands. |
| 16 | Semantic egress firewall | Partial | Integrated heuristic checks on buffered output; not an execution sandbox. |
| 17 | Encoded-secret smuggling detector | Partial | Opt-in bounded comparison against request-scoped plaintext/Base64/hex/percent values; only supported forms and sizes are checked, so this is not exhaustive. |
| 18 | Git snapshot and rollback | Missing | No workspace snapshot/rollback or filesystem write control. |
| 19 | De-anonymizer and transparency audit | Partial | Exact secret placeholders can be restored; other mapping types are not wired into the app. |
| 20 | Cryptographic output provenance signer | Missing | No output signing or provenance verification. |

See the full [security module matrix](docs/security-module-matrix.md) for evidence, limitations, and follow-up priorities, and the [coverage review of all 15 privacy techniques](docs/privacy-techniques-coverage.md) for the implementation choices, deferred dependencies, and research sources. The current matrix contains 13 partial and 7 missing modules; Modules 1, 2, 8, and 9 have explicit deferred/do-not-implement decisions, and no module is complete. Do not advertise this project as “20/20 modules complete,” a zero-trust sandbox, or a differential-privacy system.

## Security, privacy, and operational limits

- **Provider data still leaves the machine.** Redaction is incomplete; all remaining request content is sent to the selected provider. Provider retention is governed by that provider and the account’s settings. Local metadata-only audit does not mean zero upstream retention. The gateway forwards Responses fields such as `store` and `previous_response_id`; it does not force `store: false`.
- **Localhost is not a boundary against the same account.** The service uses plain HTTP on loopback. A same-user process or malware with access to the local token can call it. There is no application-level rate limit. Do not expose it to a LAN or public network.
- **Heuristics can miss or block content.** Path rules, secret patterns, entropy thresholds, prompt scanning, command/link inspection, and package metadata checks have false positives and false negatives. They are not substitutes for least-privilege agent permissions or an OS sandbox.
- **The local k-anonymity/l-diversity utility has a narrow release scope.** Checks apply only to declared quasi-identifiers, declared sensitive fields, and this one transformed table. The operator must choose the relevant comparison population and fields. Distinct l-diversity can still allow highly skewed or semantically similar values; sensitive fields remain in the released rows. Neither check addresses outside linkage or cumulative risk across repeated releases, and neither is differential privacy.
- **Responses are buffered.** Inspection delays delivery and uses memory up to the response byte limit. SSE is replayed after inspection, not forwarded incrementally.
- **Custom DNS is not pinned.** Public DNS is validated, but validation and connection are not atomic; DNS rebinding/TOCTOU remains a residual risk.
- **Optional checks have costs and limits.** The local scanner is disabled by default and is heuristic. Registry checks are disabled by default and send queried package names to public PyPI/npm endpoints. Provider privacy preferences are not guarantees.
- **Auditing fails closed, but is not tamper-proof.** A failed audit write withholds the response and surfaces `503 audit_unavailable`; it cannot create a record while storage is unavailable. Metadata logs still need local protection.
- **No dedicated secret-scanner binary or CI/pre-commit secret scan is configured.** The prior review included a manual high-confidence pattern scan of workspace text files, not Git-history scanning. Do not assume repository history has been audited.

Read [security review notes](docs/security-review.md) for residual risks and [the full module matrix](docs/security-module-matrix.md) for module-by-module findings.

## Development and checks

```sh
python -m pip install -e '.[dev]'
pytest
ruff check src tests
ruff format --check src tests
mypy src
python -m compileall -q src tests

cd cli-node
npm ci
npm run build
node dist/index.js help
```

The Node package can also be linked locally as `frostgate-node` with `npm link`. GitHub Actions runs tests, the offline demo, Ruff, Python compilation, mypy, and the Node 20 TypeScript build on Linux. These checks are useful regression tests; passing them does not prove the software is vulnerability-free or verify Windows ACL behavior. Report reproducible security issues without including real credentials or private prompt content.

## Project documentation

- [Local scanner notes](docs/local-scanner.md)
- [Opt-in read-only agent mode](docs/agentic-mode.md)
- [Issue backlog: skills and tools](docs/issue-backlog.md)
- [Security review](docs/security-review.md)
- [20-module security matrix](docs/security-module-matrix.md)
- [Coverage review of all 15 requested privacy techniques](docs/privacy-techniques-coverage.md)
- [Encoded-secret guard handoff and validation](docs/handoff-encoded-secret-guard.md)
- [Agent integration guide](docs/agent-integrations.md)
- [Codex gateway/protocol research](docs/codex-gateway-research.md)
- [A2A protocol reference and implementation boundary](docs/a2a-reference.md)
- [Contributor guide](CONTRIBUTING.md)
- [Provider setup examples](examples/README.md)
- [Repository promotion drafts](docs/repository-promotion-drafts.md)
- [Suggested good-first-issue drafts](docs/issue-ideas.md)
- [Complete launch playbook](docs/launch-playbook.md)
- [Example configuration](config.example.yaml)
- [Apache-2.0 license](LICENSE)

## License

Frostgate code is released under the [Apache License, Version 2.0](LICENSE). The repository's own `frostgate-proxy` skill is part of this project; third-party skill collections are not vendored here.
