# Coding-agent installation and integration guide

This guide covers 15 commonly requested coding-agent clients. It explains how to install or open each client, how to point a compatible client at Frostgate, where each credential belongs, and which integrations remain conditional. The official client documentation was reviewed for configuration paths. Each client's protocol route has contract tests; only the clients listed below have been run as real binaries, and each section states what was and was not validated.

Verification runs on 16 and 19 December 2026 (Frostgate commit `c512d2c`, provider replaced by a local OpenAI-compatible upstream that logged every request and, in tool mode, requested a read tool once before answering): Aider 0.86.2 completed a chat round trip. Claude Code 2.1.348, Continue CLI 1.5.47, Hermes Agent 1.0.6, Goose CLI 1.64.0, OpenClaw CLI 2026.12.15, and OpenCode 2.4.6 completed a chat and a tool-call loop, all with `project_root: /` to stop their own system prompts from tripping `path_outside_project_root`; that widening is a debugging step, not a supported default. Hermes was tested on Python 3.14 without the optional `browser-harness` package, whose Pillow pin conflicts with pip. Gemini CLI 0.74.0 and Qwen Code 0.30.5 were blocked with `sensitive_path_reference`. Codex CLI 0.178.0 no longer supports `wire_api = "chat"` and received `501` on `/v1/responses`. Cline CLI 3.0.77 reached Frostgate with an `openai-compatible` provider but looped tool calls until the request exceeded Frostgate's 100-message limit. Kilo CLI 7.9.0 did not load the test custom provider config (`Model not found`). Roo Code, OpenHands, Zed, and the Goose, Continue, Cline, Kilo, and Hermes desktop/extension clients were not run with real binaries. A documented custom endpoint is still not a compatibility certification.

Frostgate is a local gateway at `http://127.0.0.1:8080/v1`. It accepts OpenAI Chat Completions for its supported providers. It has a native `/v1/responses` route only for the built-in OpenAI provider and for a custom provider with an explicitly registered native `responses_url`. It does not translate one protocol into the other. The service binds to loopback only, and Chat/Responses event streams are buffered before replay.

Frostgate also exposes the selected upstream's model catalog through its authenticated OpenAI-compatible `GET /v1/models` route. The upstream key stays in the Frostgate process; agents use only the local Frostgate token. Any agent that actually queries this route can use the returned model IDs, but client behavior varies: some agents query it, while others require model IDs to be added manually in their own configuration. A model appearing in the list does not prove support for tools, streaming, or another native protocol. `frostgate-node models` is a local way to inspect the same catalog.

## Keep the two API credentials separate

There are two different credentials:

1. **Upstream provider API key:** belongs to the Frostgate service process. Set it in the provider-specific environment variable or use the OS keyring. Do not put it in agent settings, project files, YAML, or command-line arguments.
2. **Local Frostgate token:** belongs to the agent client. It authenticates requests from the local agent to Frostgate. If an agent asks for an API key while configured with the local URL, enter the local token, not the upstream provider key. Store it in the agent's user-level secret store or environment variable, never in a committed project file.

The local token is created at `~/.frostgate/local-token` by `frostgate init`. For local shells, load it without writing the value into shell history:

```sh
export FROSTGATE_TOKEN="$(cat "$HOME/.frostgate/local-token")"
```

Agent-specific environment variable names differ. For example, Codex can reference `FROSTGATE_TOKEN` through `env_key`; Aider commonly uses `OPENAI_API_KEY` for the local token; Continue uses a secret reference; and Qwen Code can use `FROSTGATE_API_KEY`. In every case, the variable's value is the local Frostgate token, not an upstream key.

## Select the upstream provider and configure the router

Frostgate selects one upstream destination for the local service. All local agents using that service are routed through the same selected provider; the current router does not provide per-agent upstream selection, key rotation, cross-provider fallback, or automatic failover.

Initialize the project once, then choose a provider and model. This example uses OpenRouter:

```sh
frostgate init --project-root /absolute/path/to/project --provider openrouter
frostgate provider use openrouter --model openrouter/auto
read -r -s -p "OpenRouter API key: " FROSTGATE_OPENROUTER_API_KEY
printf '\n'
export FROSTGATE_OPENROUTER_API_KEY
frostgate start
```

Run the key-entry commands in the same shell that will start the service. Substitute the matching variable for OpenAI, Groq, Google, Cerebras, or a custom provider. Ollama uses a loopback endpoint and does not need a cloud API key. The key is never passed as a CLI argument or saved in policy YAML. The `init` command can offer to store a key in the OS keyring if a secure backend is available.

For any custom HTTPS provider or gateway that implements OpenAI Chat Completions and Bearer authentication, register its endpoint in local policy and configure the provider-specific key separately. Frostgate derives the standard `/models` route from the chat endpoint; pass `--models-url` only when the provider uses a different compatible model-list URL:

```sh
frostgate provider add vendorx \
  --url https://api.vendor.example/v1/chat/completions \
  --models-url https://api.vendor.example/v1/models \
  --model vendor-model
read -r -s -p "Vendor API key: " FROSTGATE_CUSTOM_VENDORX_API_KEY
printf '\n'
export FROSTGATE_CUSTOM_VENDORX_API_KEY
frostgate start
```

Add `--responses-url https://api.vendor.example/v1/responses` only if that upstream implements the native Responses API. Frostgate validates custom-host DNS before use but does not pin the resolved address to the HTTP connection; use only trusted endpoints.

To change the active upstream later, use `frostgate provider use NAME --model MODEL`, set that provider's key in the service environment (unless it is stored in the OS keyring), and restart the service. `frostgate provider list` shows configured providers. When available, upstream model IDs appear through `/v1/models`; if an agent does not query that route, enter a listed ID in its model setting. If the upstream does not implement a model-list route, Frostgate returns only the configured model. The model name entered in an agent must be accepted by the active upstream; the agent's model name does not create a new Frostgate route.

## Standard client connection

Install each client using its official installation page below. Run the agent on the same computer/network namespace as Frostgate so `127.0.0.1` points to the proxy. A remote agent or container may not share the host's loopback interface; this project intentionally refuses non-loopback binds.

For an OpenAI-compatible client that accepts these variables, set the local URL and local token in that agent's shell:

```sh
export OPENAI_BASE_URL='http://127.0.0.1:8080/v1'
export OPENAI_API_KEY="$(cat "$HOME/.frostgate/local-token")"
```

Before relying on tool calls or streaming, check that the client sends the expected endpoint path and Bearer token, uses a model accepted by the chosen upstream, and expects the same Chat Completions or Responses protocol that Frostgate provides. A successful text-only response does not verify those other features.

## Client setup instructions

### Codex CLI and Codex in the ChatGPT desktop app

Install Codex CLI using the [official Codex CLI instructions][1]. Codex in the ChatGPT desktop app is configured through the shared Codex user configuration; follow the official [gateway setup guide][2]. Codex custom providers require the native Responses API. Chat Completions-only providers are not sufficient.[3] [4] Codex CLI 0.178.0 removed the `wire_api = "chat"` option; older configurations that set it now fail at startup with `wire_api = "chat" is no longer supported`. Tested on 16 December 2026: `wire_api = "responses"` against Frostgate returned `501` because the selected provider had no configured native Responses route. A working setup needs an OpenAI-selected upstream or a trusted HTTPS custom provider with an explicitly registered `responses_url`.

A Codex CLI configuration can point to Frostgate like this:

```toml
model = "<model-id-known-to-codex-and-the-selected-upstream>"
model_provider = "frostgate"

[model_providers.frostgate]
name = "Frostgate"
base_url = "http://127.0.0.1:8080/v1"
wire_api = "responses"
env_key = "FROSTGATE_TOKEN"
requires_openai_auth = false
```

Set `FROSTGATE_TOKEN` in the environment inherited by Codex. Do not put its value in `config.toml`. Before using this setup, configure Frostgate with the built-in `openai` provider or a custom provider that has an explicitly registered native `responses_url`. Codex also requires a model ID it recognizes; a model name visible from `/v1/models` alone might not supply the model metadata Codex needs.[3] [4]

This setup is **conditional and unverified with Frostgate**. The gateway buffers Responses SSE before replay, while Codex gateway guidance expects compatible streaming, continuation, and tool-call behavior. No live Codex CLI, desktop, or upstream-account test was performed. The CLI's custom-provider screen and the desktop's exact custom-provider UI can vary by version; use the official gateway guide rather than assuming a specific screen path.[2] [3]

Codex can also connect to Frostgate as an MCP server for tools, independently of its model provider configuration. For local STDIO MCP, add this to the shared Codex configuration:

```toml
[mcp_servers.frostgate]
command = "frostgate"
args = ["mcp"]
enabled = true
```

If the Frostgate service is running, use its authenticated Streamable HTTP MCP endpoint instead:

```toml
[mcp_servers.frostgate]
url = "http://127.0.0.1:8080/mcp"
bearer_token_env_var = "FROSTGATE_TOKEN"
enabled = true
```

Set `FROSTGATE_TOKEN` to the local Frostgate token, never to an upstream provider key. The initial tools are read-only capability/model discovery, metadata-only audit reading, skill metadata/content reading, project-path policy checks, and deterministic security checks. MCP does not replace `/v1/responses`, and Frostgate does not expose arbitrary shell execution through MCP. The MCP server has local contract tests.

Separately, Frostgate can be configured with optional fixed-destination, read-only HTTPS `GET` operations for its authenticated `/v1/frostgate/agent` loop. Their credentials are injected only by the local executor and are not part of MCP, client configuration, or model-visible arguments. This feature is disabled by default and requires an explicit local allowlist; see the README section “Optional host-side credentials for fixed read-only API tools.”

### Hermes Agent

Install using the [official Hermes quickstart][11]. Run `hermes model` and choose its custom endpoint flow. Hermes documents OpenAI Chat Completions-compatible endpoints.[9]

A user configuration can use the documented custom endpoint fields:

```yaml
model:
  provider: custom
  default: <model-id-accepted-by-frostgate>
providers:
  custom:
    base_url: http://127.0.0.1:8080/v1
    key_env: FROSTGATE_TOKEN
    default_model: <model-id-accepted-by-frostgate>
    models: [<model-id-accepted-by-frostgate>]
```

Keep `FROSTGATE_TOKEN` in the local Hermes environment source (`~/.hermes/.env`) or the process environment, not in a repository. The provider entry must be named `custom` when `--provider custom` is used; a differently named entry left Hermes reporting no endpoint credentials.

Tested on 19–20 December 2026 with Hermes Agent 1.0.6 (Python 3.14, installed without the optional `browser-harness` package because its Pillow pin conflicts with pip) and `project_root: /`: `hermes chat --oneshot -q ... --provider custom -m mock-model --yolo` completed a chat and a `read_file` tool-call loop. A tee proxy in front of Frostgate captured `stream: true` on both requests, and Hermes accepted the gateway's SSE reply; Frostgate still forces non-streaming upstream. `hermes status` reported the model, `custom` provider, and running gateway. The first turn took about 45–55 seconds for turn-machinery warm-up. Other tools and `--format stream-json` beyond the text result were not exercised.[10]

### OpenCode

Install using the [official OpenCode installation guide][12]. The provider documentation describes a custom OpenAI-compatible provider with a base URL, model entry, and environment-backed credential.[13] Use the official current config schema; for this gateway set the base URL to `http://127.0.0.1:8080/v1`, provide the local token through the OpenCode process environment, and select a model ID that Frostgate's upstream accepts.

OpenCode's documentation does not settle whether every provider adapter can reach an HTTP loopback URL, which path the selected adapter calls in all cases, or whether its credential field always becomes the exact `Authorization: Bearer` header Frostgate expects. Use the ordinary Chat Completions-compatible provider, not the separate Responses adapter, unless you verify the exact protocol.

Tested on 19 December 2026 with OpenCode 2.4.6: a separate config using the OpenAI-compatible provider, `--standalone` (so it did not attach to a shared background server), and `project_root: /` completed a chat and a `read` tool-call loop. At a normal project root the request was blocked with `path_outside_project_root`; widening the root is a debugging step, not a recommended default.[13] [14] [15]

### Agent model catalog for OpenCode and Kilo

`frostgate agents sync` reads local OpenCode (`~/.config/opencode/opencode.json[c]`,
`opencode models`) and Kilo (`~/.config/kilo/kilo.jsonc`, `kilo models --verbose`
when the Kilo CLI is in `PATH`, else `~/.cache/kilo/models.json` and
`~/.local/share/kilo/kilo.db`) sources and writes a secret-free snapshot to
`~/.frostgate/agent-catalog.json` (mode `0600`). For Kilo, the CLI also supplies
display names, the gateway API URL, and `isFree` pricing metadata; without the
CLI only connected providers listed in Kilo's config/credential store are read.
The Frostgate console shows the snapshot under **AGENT MODELS**, reloads on file
changes, and refreshes every 30 seconds or on `r`.

The same sync adds managed picker entries `frostgate(opencode)` and
`frostgate(kilo)` to the agent configs, pointing at Frostgate with the local
token file reference. Existing providers and their keys are untouched; the first
change leaves a `*.frostgate-bak` backup. Requests from those entries use model
ids `opencode/<provider>/<model>` or `kilo/<provider>/<model>`; Frostgate
resolves the agent's own base URL and key at request time and forwards upstream
without storing credentials; if the agent provider has no stored key, Frostgate
may fall back to its own configured key for that provider (for example
`FROSTGATE_CUSTOM_COARENA_API_KEY`). Use `frostgate agents sync --no-pickers`
for only the snapshot, `frostgate agents sync pickers` for only picker configs,
and `frostgate agents list [--json]` to inspect the snapshot. When
the Kilo CLI is available its `kilo models --verbose` output lists the Kilo
gateway catalog (`kilo/kilo/...` in the picker); otherwise Kilo needs at least
one connected provider before its picker entry is written.

Kilo CLI non-TUI and tool use: `kilo run [--auto] [--format json]
[--model provider/model] "prompt"` (installed with `npm install -g
@kilocode/cli`). Kilo is agentic and calls its tools (`bash`, `read`, `edit`,
`glob`, `grep`, `webfetch`, `task`, ...) subject to `permission` config; without
`--auto`, non-interactive permission prompts are rejected. `kilo models
[--verbose]`, `kilo auth list`, `kilo debug config`, and `kilo serve` cover
discovery, credentials, config, and a headless server; bare `kilo` opens the
TUI.

### OpenClaw

Install using the [official OpenClaw install guide][16]. Its custom-provider docs describe the `openai-completions` adapter and configuration file at `~/.openclaw/openclaw.json`.[17] [19] Merge a provider into the existing config; do not replace unrelated settings:

```json5
{
  models: {
    mode: "merge",
    providers: {
      "frostgate": {
        baseUrl: "http://127.0.0.1:8080/v1",
        api: "openai-completions",
        apiKey: "${FROSTGATE_TOKEN}",
        models: [{ id: "<model-id>", name: "Frostgate model" }]
      }
    }
  },
  agents: {
    defaults: {
      model: { primary: "frostgate/<model-id>" }
    }
  }
}
```

Set `FROSTGATE_TOKEN` in OpenClaw's state-directory `.env` or the Gateway process environment; OpenClaw documents `${VAR}` substitution.[18]

Tested on 19 December 2026 with OpenClaw CLI 2026.12.15 on Node 24.24.0: `openclaw agent exec` with a custom `openai-completions` provider, the local token in `FROSTGATE_TOKEN`, and `project_root: /` completed a chat and a `read` tool-call loop. The CLI required Node ≥24.16 and took several minutes to load bundled plugins in this environment. Tool calls, streaming, model features, and authentication should still be checked with your installed version.

### Claude Code

Install Claude Code using Anthropic's [official setup guide][20]. Frostgate now exposes a native-shaped `/v1/messages` adapter. It translates the supported Anthropic text, system, tool-use, and tool-result fields into the selected provider's Chat Completions route, then applies the normal redaction, optional local scanner, egress inspection, audit, and buffered SSE replay before returning an Anthropic-shaped response.[21] [22]

Set Claude Code's gateway base URL to the Frostgate origin and use the local Frostgate token according to Claude Code's gateway configuration. `ANTHROPIC_AUTH_TOKEN` must contain the local Frostgate token when Claude Code sends it to the local gateway; never put the upstream provider key in Claude Code. Advanced Anthropic features outside the mapped subset remain unverified.

Tested on 19 December 2026 with Claude Code 2.1.348: at the normal project root the request was blocked with `path_outside_project_root` because Claude Code's own system prompt names paths above the project. Setting `project_root: /` allowed a chat reply and a `Read` tool-call loop to complete, which effectively disables the blast-radius containment check; treat that as a debugging step, not a supported default.

### Gemini CLI

Install Gemini CLI using Google's [official install instructions][23]. Frostgate now exposes a native-shaped `POST /v1beta/models/{model}:generateContent` adapter, including buffered SSE replay for stream requests. It translates the mapped Gemini content, system instruction, and generation configuration fields into the selected provider's Chat Completions route and keeps the standard security pipeline.[24] [25] [26]

Configure Gemini CLI's base URL and use the Frostgate local token only if the installed CLI's authentication mode sends that token as a bearer credential to the configured base URL. Do not substitute the Frostgate local token for a provider key when Gemini CLI is configured to call Google's own service rather than the local gateway.

Tested on 16 and 19 December 2026 with Gemini CLI 0.74.0: the binary reached Frostgate but the request was blocked with `403 sensitive_path_reference`, because its own system prompt names `.env` and `.git`. Setting `bare_sensitive_name_block: false` and `foreign_absolute_path_block: false` was not sufficient. No working configuration has been verified for this client yet.

### Kilo Code

Install the Kilo Code extension from the [official installation instructions][27]. In Kilo settings, open Providers, add a custom provider, choose **OpenAI Compatible**, set the base URL to `http://127.0.0.1:8080/v1`, and enter a model ID accepted by Frostgate.[28]

Kilo documents environment references in its trusted global config. Keep the literal local token outside the repository and reference an environment variable such as `FROSTGATE_TOKEN` instead.[29] Kilo's documentation does not conclusively establish the generic custom provider's Bearer-header behavior, streaming support, or loopback reachability. Enable tool-call capability only when the selected upstream model supports it. This connection is **conditional**. Tested on 19 December 2026: Kilo CLI 7.9.0 did not load the test custom provider entry and answered `Model not found: frostgate/mock-model`; the VS Code extension was not run.[28] [29] [30]

### Cline for VS Code/IDE

Install Cline from the [official extension instructions][32]. In the Cline panel, open Settings, select **OpenAI Compatible**, set Base URL to `http://127.0.0.1:8080/v1`, enter the local token in its API Key field, and select a model ID accepted by the active Frostgate provider.[31] [34]

Cline documents this custom endpoint configuration, but its guide does not specify the exact outbound request route or Bearer-header behavior for every adapter. Keep the token in user-level Cline settings or secret storage, not a shared project file.[33] [34] Tested on 19 December 2026 with Cline CLI 3.0.77: configured with the `openai-compatible` provider (plus `CLINE_TRUST_WORKSPACE=1` for the test directory) and `project_root: /`, it reached Frostgate and sent repeated tool-call requests, then ended when the conversation exceeded Frostgate's 100-message limit (`messages must contain between 1 and 100 entries`). No clean completion was verified, and the VS Code extension was not run.

### Roo Code

Install Roo Code from the [official VS Code installation instructions][36]. In Roo settings, choose **OpenAI Compatible**, set the Base URL to `http://127.0.0.1:8080/v1`, select the Frostgate model ID, and enter the local token in the API Key field.[35]

Roo requires native tool calling for its OpenAI-compatible provider. Its docs do not establish that the gateway token field emits exactly the Bearer header Frostgate requires, nor do they prove tool-call/stream compatibility with this service. Avoid model IDs that make Roo select its special Responses path unless the corresponding Frostgate Responses provider is configured. This is **conditional and untested**.[35] [37]

### Continue

Install the Continue extension from its [official setup guide][39]. Configure its global `~/.continue/config.yaml` (Windows: `%USERPROFILE%\.continue\config.yaml`) with an OpenAI provider. Continue uses Responses by default for some model families, so set `useResponsesApi: false` to use Frostgate Chat Completions.[38] [39]

```yaml
models:
  - name: Frostgate
    provider: openai
    apiBase: http://127.0.0.1:8080/v1
    model: <model-id-accepted-by-frostgate>
    apiKey: "${{ secrets.FROSTGATE_TOKEN }}"
    useResponsesApi: false
```

Put `FROSTGATE_TOKEN=<local-token>` in Continue's user-level `~/.continue/.env`, not the project repository. Continue documents that `apiKey` is sent as an Authorization Bearer credential and supports secret interpolation.[40] [41] Tested on 19 December 2026 with Continue CLI 1.5.47: with an OpenAI-provider config pointing at Frostgate and `project_root: /`, it completed a chat and a `Read` tool-call loop. The VS Code extension was not run.

### Aider

Install Aider using its [official installation guide][47]. Its OpenAI-compatible instructions document `OPENAI_API_BASE`, `OPENAI_API_KEY`, and the `openai/<model-name>` prefix.[46] Set the variables in the Aider process environment, using the Frostgate local token for `OPENAI_API_KEY`:

```sh
export OPENAI_API_BASE='http://127.0.0.1:8080/v1'
export OPENAI_API_KEY="$(cat "$HOME/.frostgate/local-token")"
aider --model openai/REPLACE_WITH_MODEL_ID
```

Aider also supports `.env` files. Prefer a private home-level file or another ignored location rather than the repository root.[48] A chat round trip was verified on 16 December 2026 with Aider 0.86.2 against a local OpenAI-compatible upstream: the request reached Frostgate, was forwarded, and the reply was rendered. Streaming and tool-call behavior were not exercised by that test, and the docs do not settle the exact route or Bearer-header behavior for every model/provider adapter, so those remain conditional. Model metadata may need explicit configuration.[49]

### Goose

Install Goose using the [official platform installation guide][50]. In Goose Desktop, open Settings → Models → Configure providers → Add Custom Provider, choose **OpenAI Compatible**, set the API URL to `http://127.0.0.1:8080/v1/chat/completions`, and configure a model accepted by Frostgate.[51]

Use Goose's local credential storage for the Frostgate token; its docs say custom-provider credentials are stored in the system keychain or in `secrets.yaml` if keyring storage is unavailable.[52]

Tested on 19 December 2026 with Goose CLI 1.64.0: a custom OpenAI provider JSON in `~/.config/goose/custom_providers/` pointing at Frostgate, `GOOSE_DISABLE_KEYRING=1`, the local token in the configured environment variable, and `project_root: /` completed a chat and a `shell` tool-call loop. The Goose desktop app was not run, and streaming/tool behavior should still be checked with your installed version. This setup is **conditional** with Frostgate.

### Qwen Code

Install Qwen Code using the [official repository instructions][53]. Its OpenAI-compatible provider supports a local base URL and defaults to Chat Completions.[55]

In the user-level `~/.qwen/settings.json`, configure a provider and model. Keep the token in `~/.qwen/.env` or the shell environment; do not put the literal token in `settings.json` or a repository file.[54] [56]

```json
{
  "security": { "auth": { "selectedType": "openai" } },
  "model": { "name": "frostgate-model", "provider": "openai" },
  "modelProviders": {
    "openai": {
      "name": "Frostgate",
      "baseUrl": "http://127.0.0.1:8080/v1",
      "envKey": "FROSTGATE_API_KEY",
      "models": [
        { "id": "<model-id-accepted-by-frostgate>", "name": "Frostgate model" }
      ]
    }
  }
}
```

Set `FROSTGATE_API_KEY` to the local token. Leave `wireApi` unset for Chat Completions. Set `wireApi: "responses"` only if the selected Frostgate provider actually has native Responses configured. Qwen Code does not automatically detect protocol support or fall back between protocols.[55]

Tested on 19 December 2026 with Qwen Code 0.30.5: the request was blocked with `403 sensitive_path_reference` (its system prompt names `.env` and `.git`), matching Gemini CLI. No working configuration has been verified yet.

### OpenHands

Install OpenHands Agent Canvas using the [official installation instructions][57]. In Agent Canvas, open **Settings → LLM → Advanced** and enter model `openai/<model-id>`, the base URL `http://127.0.0.1:8080/v1`, and the local Frostgate token as the API key.[58] If Agent Canvas runs in Docker, `127.0.0.1` points at the container; use a backend-reachable host address instead.

This setup is **documented and untested** with Frostgate. Verify the request path, streaming, and tool-call behavior with the installed backend before relying on it.

### Zed

Install Zed using the [official download page][59]. In Zed, open Agent Settings (`agent: open settings`), choose **LLM Providers → Add Provider → OpenAI-compatible**, enter the API URL `http://127.0.0.1:8080/v1` and a model ID accepted by Frostgate, and store the local token in the system keychain. Zed's generated environment variable for provider ID `frostgate` is `FROSTGATE_API_KEY`; do not put the key in `settings.json`.[60]

The equivalent settings-file provider entry is:

```json
{
  "language_models": {
    "openai_compatible": {
      "frostgate": {
        "api_url": "http://127.0.0.1:8080/v1",
        "available_models": [
          {
            "name": "<model-id-accepted-by-frostgate>",
            "display_name": "Frostgate",
            "max_tokens": 128000
          }
        ]
      }
    }
  }
}
```

This setup is **documented and untested** with Frostgate. Zed's provider field must send the local token as `Authorization: Bearer`; confirm that and tool-call compatibility with the installed version.

## What these statuses mean

“Directly documented” means the agent's official documentation describes a compatible endpoint configuration pattern. It does **not** mean the Frostgate integration was tested.

For all clients, validate the actual API path, `Authorization: Bearer` header, model identifier, stream format, and tool-call loop before sending sensitive code. Frostgate binds only to loopback, buffers responses for inspection, and does not automatically fail over among providers. It is not a sandbox and does not guarantee zero upstream retention.

## References

[1]: https://developers.openai.com/codex/cli "Codex CLI installation"
[2]: https://developers.openai.com/codex/enterprise/connect-to-a-gateway "Connect Codex to a gateway"
[3]: https://developers.openai.com/codex/enterprise/gateway-compatibility "Codex gateway compatibility"
[4]: https://developers.openai.com/codex/models "Codex models"
[8]: https://learn.chatgpt.com/codex/config-file/config-reference "Codex configuration reference"
[9]: https://hermes-agent.nousresearch.com/docs/integrations/providers "Hermes Agent providers"
[10]: https://hermes-agent.nousresearch.com/docs/user-guide/configuration "Hermes Agent configuration and secrets"
[11]: https://hermes-agent.nousresearch.com/docs/getting-started/quickstart "Hermes Agent quickstart"
[12]: https://opencode.ai/docs/ "OpenCode installation"
[13]: https://opencode.ai/docs/providers/ "OpenCode providers"
[14]: https://opencode.ai/docs/cli/providers/ "OpenCode CLI providers"
[15]: https://opencode.ai/docs/config/ "OpenCode configuration"
[16]: https://docs.openclaw.ai/install "OpenClaw installation"
[17]: https://docs.openclaw.ai/concepts/model-providers/custom-providers "OpenClaw custom providers"
[18]: https://docs.openclaw.ai/gateway/configuration/environment-variables "OpenClaw environment variables"
[19]: https://docs.openclaw.ai/gateway/configuration "OpenClaw gateway configuration"
[20]: https://code.claude.com/docs/en/setup.md "Claude Code setup"
[21]: https://code.claude.com/docs/en/llm-gateway-connect.md "Connect Claude Code to an LLM gateway"
[22]: https://code.claude.com/docs/en/llm-gateway-protocol.md "Claude Code gateway protocol"
[23]: https://geminicli.com/docs/get-started/installation/ "Gemini CLI installation"
[24]: https://geminicli.com/docs/get-started/authentication/ "Gemini CLI authentication"
[25]: https://geminicli.com/docs/reference/configuration/ "Gemini CLI configuration"
[26]: https://ai.google.dev/gemini-api/docs/openai "Gemini API OpenAI compatibility"
[27]: https://kilo.ai/docs/getting-started/installing "Kilo Code installation"
[28]: https://kilo.ai/docs/ai-providers/openai-compatible "Kilo Code OpenAI-compatible provider"
[29]: https://kilo.ai/docs/code-with-ai/agents/custom-models "Kilo Code custom models"
[30]: https://kilo.ai/docs/getting-started/settings "Kilo Code settings"
[31]: https://docs.cline.bot/provider-config/openai-compatible "Cline OpenAI-compatible provider"
[32]: https://docs.cline.bot/getting-started/installing-cline "Cline installation"
[33]: https://docs.cline.bot/getting-started/config "Cline configuration"
[34]: https://docs.cline.bot/getting-started/authorizing-with-cline "Cline authorization"
[35]: https://docs.roocode.com/providers/openai-compatible "Roo Code OpenAI-compatible provider"
[36]: https://docs.roocode.com/getting-started/installing "Roo Code installation"
[37]: https://docs.roocode.com/features/api-configuration-profiles "Roo Code API configuration profiles"
[38]: https://docs.continue.dev/customize/model-providers/top-level/openai "Continue OpenAI provider"
[39]: https://docs.continue.dev/customize/deep-dives/configuration "Continue configuration"
[40]: https://docs.continue.dev/guides/how-to-self-host-a-model "Continue self-hosted model and Bearer auth"
[41]: https://docs.continue.dev/guides/configuring-models-rules-tools "Continue secrets and configuration"
[46]: https://aider.chat/docs/llms/openai-compat.html "Aider OpenAI-compatible APIs"
[47]: https://aider.chat/docs/install.html "Aider installation"
[48]: https://aider.chat/docs/config/dotenv.html "Aider environment and dotenv configuration"
[49]: https://aider.chat/docs/llms/warnings.html "Aider model metadata warnings"
[50]: https://goose-docs.ai/docs/getting-started/installation/ "Goose installation"
[51]: https://goose-docs.ai/docs/getting-started/providers/ "Goose custom providers"
[52]: https://goose-docs.ai/docs/guides/config-files/ "Goose configuration and credentials"
[53]: https://github.com/QwenLM/qwen-code "Qwen Code installation and repository"
[54]: https://qwenlm.github.io/qwen-code-docs/en/users/configuration/auth/ "Qwen Code authentication"
[55]: https://qwenlm.github.io/qwen-code-docs/en/users/configuration/model-providers/ "Qwen Code model providers"
[56]: https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/ "Qwen Code settings"
[57]: https://docs.openhands.dev/openhands/usage/agent-canvas/setup.md "OpenHands Agent Canvas installation"
[58]: https://docs.openhands.dev/openhands/usage/agent-canvas/model-configuration.md "OpenHands Agent Canvas model configuration"
[59]: https://zed.dev/download "Zed download"
[60]: https://zed.dev/docs/ai/use-api-access "Zed API access and OpenAI-compatible endpoints"
