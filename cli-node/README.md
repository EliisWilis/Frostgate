# Frostgate TypeScript CLI

This package is an optional plain-text TypeScript front end for the Python service. It uses no decorative symbols or terminal graphics.

From this directory, install dependencies and compile the client:

```sh
npm ci
npm run build
```

Install the Python package first from the repository root with `python -m pip install .`. Then run `node dist/index.js help`, or link the Node executable with `npm link` and run `frostgate-node help`. The `frostgate-node` name is intentional: the Python service command remains `frostgate`, which the Node client invokes for delegated commands.

The `models` command reads the private local bearer token from `~/.frostgate/local-token` or `FROSTGATE_TOKEN_FILE`, verifies restrictive file permissions, and connects only to `127.0.0.1`. Other commands delegate to the Python CLI. The Node client does not read or handle provider API keys.

## Setup wizard

Run the interactive wizard in a terminal:

```sh
frostgate-node setup
```

It walks through four steps:

1. **Provider and model.** Built-in providers are OpenRouter, OpenAI, Google AI, Groq, Cerebras, and local Ollama, plus a custom HTTPS `/chat/completions` endpoint. The model list is generated from OpenCode's bundled `models.dev` snapshot and contains all 706 models for the five cloud providers; type to search. Each provider has one marked recommendation, and a manual model ID is always accepted.
2. **Settings.** Proxy port, project root, and optional controls: native Anthropic/Gemini adapters, MCP, A2A, encoded-secret checks, the local scanner, Indonesian PII shapes, registry checks, and traffic jitter.
3. **Agent.** The 15 documented clients are listed and locally installed binaries are detected and preselected. Claude Code and Gemini CLI use the translated routes with the selected provider by default, so any supported provider works; the native Anthropic/Google pass-through is a separate opt-in in step 2 and needs that provider's own key.
4. **Review and apply.** The wizard prints the plan and applies it through `frostgate init`, `provider add|use`, and `config set`. The provider API key is never requested or written; the final screen prints the exact environment variable and the endpoint/token setup for the selected agent, including the read-only MCP endpoint.

Codex CLI and Codex Security need a native Responses API. With OpenRouter, Google AI, Groq, or Cerebras selected, the wizard warns before applying that `/v1/responses` returns 501; choose OpenAI, or register a custom provider with `frostgate provider add --name ... --url ... --responses-url ...`. The MCP section is printed only when `mcp_enabled` is on. Enabling traffic jitter without configured bounds writes 25-75 ms; existing bounds are preserved.

The wizard is the only Node command that writes policy, and it only does so after confirmation. Declining the final prompt prints the equivalent `frostgate` commands instead. Non-terminal use fails with a clear message; there is no silent fallback that edits files.

Regenerate the model catalog when OpenCode updates its snapshot:

```sh
npm run catalog
npm test
```

