# A2A reference

Frostgate uses the [official A2A repository](https://github.com/a2aproject/A2A) as the protocol reference for possible agent-to-agent delegation. The local reference studied at this stage is pinned to commit `a506d01`.

A2A and MCP have different boundaries:

- MCP connects a model or agent to tools and a context server.
- A2A connects agents for delegation, task lifecycle, streaming, and work results.
- The Responses API remains the model-traffic path from Codex to Frostgate.

A2A is an optional, limited facade, not a required runtime dependency or a full implementation of the protocol. When `a2a_enabled` is true, the gateway exposes `/.well-known/agent-card.json` and authenticated `POST /a2a` (also `/a2a/`). The current handler accepts a text message, routes it through the normal chat policy pipeline, and returns a completed text response. It does not implement the A2A task lifecycle, streaming, push notifications, or durable task state. Keep these limits explicit; do not claim full A2A support merely because the reference repository is available.
