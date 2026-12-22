# Spec: Agent Model Catalog — V1

Status: approved (2026-12-21; implementation in progress)

Intent: `docs/intent/2026-12-21-agent-model-catalog.md`

## Objective

Discover, locally and automatically, the model catalog of each installed
coding agent that owns its own model catalog/account (paid, free, or both)
reached with the owner's own credential, expose it read-only in Frostgate's
TUI with auto-refresh, and serve it through Frostgate so each agent's model
picker shows those models under the provider label `frostgate(<agent>)`.

## Assumptions

1. "Agent owns a catalog" means the agent ships or connects its own model
   catalog/account (e.g. OpenCode providers/accounts, Kilo Gateway/catalog)
   usable with the owner's own key or account. Agents that only pass through
   arbitrary third-party keys are not adapters.
2. Initial adapters: **opencode** and **kilo** (both present locally). The
   adapter shape allows later agents (Claude Code, Codex, Qwen Code, Continue)
   without changing the contract.
3. Discovery reads local files/CLI output only. No network call happens during
   normal proxy traffic or TUI startup.
4. Secrets never leave the agent's existing config/store. Frostgate stores
   model metadata only.
5. Implementation is TDD-first; no commit or push before approval.

## Current State

- `src/frostgate/security_console.py` renders header, main menu, settings,
  scanners, help; no model section and no refresh loop beyond the menu prompt.
- `src/frostgate/cli.py` has `provider`, `config`, `init`, `start`, `console`;
  no agent/catalog command.
- `src/frostgate/config.py` validates custom providers and `key_source: env`;
  no per-agent model catalog.
- Local agent data exists:
  - OpenCode: `~/.config/opencode/opencode.json` (`providers.frostgate`,
    legacy `provider`), `~/.config/opencode/opencode.jsonc` (`opencode-acc1..5`),
    CLI `opencode models` lists 428 models.
  - Kilo: `~/.config/kilo/kilo.jsonc`, `~/.cache/kilo/models.json`
    (330 providers, 10 281 models), `~/.local/share/kilo/kilo.db`; no `kilo`
    binary in `PATH`.

## Behavior

### 1. Catalog snapshot (secrets-free)

- New module `src/frostgate/agent_catalog.py` writes a snapshot to
  `~/.frostgate/agent-catalog.json` (dir `0700`, file `0600`, created
  atomically, refuses symlinks, size cap 8 MiB input per source).
- Snapshot fields per agent: `id`, `label` (`frostgate(<id>)`), `status`
  (`ok`/`unavailable`/`stale`), `models` list of `{id, name, free, paid}`,
  `updated_at`, and a non-secret `reason` when unavailable.
- Snapshot contains no API keys, tokens, auth headers, or credential file
  paths. Model IDs and display names only.
- Input errors (missing file, malformed JSON/JSONC, oversized file, missing
  CLI) degrade that agent to `unavailable`; other agents still sync; the
  previous snapshot stays usable.

### 2. Adapters

- One adapter per agent exposing `discover(local sources) -> AgentCatalog`.
- **opencode**: parse `opencode.json`/`opencode.jsonc` provider blocks; when
  the `opencode` CLI is present, merge `opencode models` output (10 s timeout,
  no secrets read). Models from `apiKey`-bearing providers are kept as IDs.
- **kilo**: parse `~/.config/kilo/kilo.jsonc` and the local catalog cache
  `~/.cache/kilo/models.json`; mark each model free/paid when the cache
  encodes pricing (`cost == 0` or missing price source marks unknown, not
  free). When the `kilo` CLI is present, prefer `kilo models --verbose` (30 s
  timeout, no secrets read), which reports model names, gateway API URL, and
  `isFree` flags; fall back to config/cache/credential DB when the CLI is
  absent or fails. No CLI is required for the fallback path.
- Adding a new agent = adding one adapter + fixture tests; no contract change.

### 3. TUI auto-display and auto-refresh

- `render_main_menu` shows an "Agent models" section: one row per agent with
  status, total count, free/paid counts, and last updated time; unavailable
  agents show their non-secret reason.
- While the console is open, it re-reads the snapshot when the file mtime
  changes and on a 30 s interval without blocking input; a manual `r` refresh
  runs discovery once. No passphrase or credential prompt.

### 4. Frostgate model endpoint and picker labels

- Source of truth for OpenCode is `opencode models` (428 models across every
  configured provider/account: coarena, groq, opencode, opencode-acc1..5,
  orcarouter, sandbase, tokenrouter, zenmux, frostgate), merged with the
  provider blocks in `opencode.json`/`opencode.jsonc`. Every listed model is
  mirrored through Frostgate, not a hand-picked subset.
- `GET /v1/models` additionally lists each agent's models as
  `{id: "<agent>/<original-id>", owned_by: "frostgate(<agent>)"}` (for
  OpenCode: `opencode/groq/allam-2-7b`, `opencode/deepseek-v4-1-flash-1017`).
  Existing model IDs and response shape are unchanged.
- A sync action (CLI `frostgate agents sync pickers`, and the TUI refresh key)
  writes a generated provider entry with display name `frostgate(opencode)`
  (provider id `frostgate-opencode`) and `frostgate(kilo)` (provider id
  `frostgate-kilo`) into the OpenCode/Kilo config, pointing at Frostgate's
  local base URL and local token, listing all discovered model IDs.
  - Only a clearly delimited managed entry is created/updated; existing
    providers and their literal keys are never modified or copied.
  - Config writes are atomic, keep file mode, and back up once before the
    first change.
  - If the agent config is absent/unwritable, skip with a non-secret status.

### 5. Request routing for agent models

- Example flow: `opencode run -m frostgate-opencode/opencode/groq/allam-2-7b "..."`
  -> OpenCode sends to `http://127.0.0.1:8080/v1` with local Frostgate token
  -> Frostgate maps `opencode/groq/allam-2-7b` to upstream provider `groq` and
  model `allam-2-7b`, resolves the OpenCode provider's base URL and credential
  at request time from OpenCode's own config/env -> forwards upstream ->
  audit log records agent id and model id only.
- Same flow for Kilo: `frostgate-kilo` provider, model id
  `kilo/<original-id>`, upstream/credential resolved from Kilo's config/store.
- Nothing about provider credentials is persisted in Frostgate; credentials
  are read per request from the owning agent's existing config/env and never
  logged or written back.
- Unknown agent/model or missing credential returns a clear 4xx error without
  echoing the credential; audit log records agent id and model id only.
- Existing direct provider entries in OpenCode/Kilo stay untouched; the
  Frostgate mirror is additive and can be removed cleanly.

## Non-goals

- No new UI in OpenCode/Kilo, no model-by-model manual setup.
- No copying agent credentials into Frostgate config or keyring.
- No guarantee that a listed model is entitled or free at request time.

## Verification

- Unit tests (fixtures in temp dirs, TDD-first): snapshot permissions,
  malformed/oversized/symlink rejection, OpenCode CLI-absent and CLI-present
  paths, Kilo cache parsing, free/paid marking, no-secret scan of snapshot/
  logs/errors, `/v1/models` agent ids and `owned_by` labels, picker managed
  entry creation preserving existing keys and mode.
- Manual check: PTY render of TUI with fixtures shows counts and refreshes on
  snapshot change; `opencode models` shows `frostgate(opencode)` and Kilo
  config shows `frostgate(kilo)`.
- Existing suite remains green: `pytest`, `ruff`, `mypy`, Node CLI tests.
- Real Coarena/Kilo upstream tests stay separate from this feature.

## Risks / Open questions for approval

1. Picker sync edits OpenCode/Kilo config files. Confirm this is acceptable
   with the managed-entry + backup safeguard, or limit V1 to serving
   `/v1/models` and have the owner add one provider entry per agent manually.
2. The Kilo CLI is optional; without it V1 relies on Kilo's local
   cache/config, and with it `kilo models --verbose` provides the gateway
   catalog. Live Kilo gateway chat still needs a Kilo credential in
   `~/.local/share/kilo/auth.json`, `kilo.db`, config, or Frostgate's provider
   environment.
3. Paid/free marking depends on local catalog metadata; unknown pricing is
   shown as unknown rather than free.
