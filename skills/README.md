# Project skills

Only the project's own skills live here. The `frostgate-proxy` skill documents
how to build, configure, test, and security-review the Frostgate
gateway.

Earlier revisions of this repository copied third-party skill packages from
external projects; those directories were removed on 1 December 2026 so the
skill tree is entirely the project's own content.

The runtime gateway remains provider-neutral. Coding agents use the
authenticated OpenAI-compatible API documented in
`docs/agent-integrations.md`; skills do not receive or store upstream API keys.
