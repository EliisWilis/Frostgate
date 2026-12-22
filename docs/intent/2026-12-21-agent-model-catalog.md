# Intent: Agent Model Catalog in Frostgate

## Outcome

Frostgate automatically shows the model catalog of every locally configured
coding agent that owns its own catalog (paid, free, or both) and reaches it
with the user's own key, and keeps that list refreshed. Each agent's models
appear in Frostgate's TUI and in the agent's model picker through Frostgate
under the label `frostgate(<agent>)` (for example `frostgate(opencode)`,
`frostgate(kilo)`).

## User

The owner of this machine, working only from terminal/CLI agents such as
OpenCode and Kilo.

## Why now

Today the owner has to check each agent's account and configure models by
hand. The catalog exists inside each agent already, so Frostgate should read
it and expose it without copying keys or touching the agents' own accounts.

## Success

- Open Frostgate's TUI: models for each agent (free and paid marked) are shown
  automatically and refresh without restarting.
- In OpenCode, the picker lists agent models under `frostgate(opencode)`; in
  Kilo, under `frostgate(kilo)`. Choosing one sends the request through
  Frostgate.
- No credential is written into Frostgate config, logs, or the catalog file.

## Constraints

- Only agents that have their own model catalog/account (paid and/or free)
  authenticated with the user's own key or account; agents that merely relay
  third-party provider keys are out of scope.
- Existing OpenCode and Kilo accounts keep working; no model is configured one
  by one.
- Terminal-only; no new TUI in OpenCode or Kilo.
- No new dependencies; no root.

## Out of scope

- Guaranteeing free quota or paid billing outcomes.
- Editing the agents' own model catalogs or accounts.
