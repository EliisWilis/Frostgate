# Local scanner

Frostgate's own dependency-free input/output scanner replaces the
previous optional LLM Guard adapter. It runs entirely inside the proxy process
and never contacts an external service.

## What it does

- **Ingress (`scan_input`):** strips invisible Unicode control characters and
  chat-template tokens (reusing the injection guard), then fails closed when
  risky execution/command patterns remain (for example `curl | bash`,
  `base64 -d | sh`, `python -c`, `rm -rf /`).
- **Egress (`scan_output`):** fails closed when model output contains a
  recognized secret pattern, a risky command pattern, or a Markdown link to a
  remote domain that is not explicitly allowed.

## Enabling

```yaml
local_scan_enabled: true
```

The scanner is **disabled by default**. When enabled, any scan failure blocks
the request by design (fail closed); there is no silent bypass.

## Limits

Detection is heuristic: it is not a semantic jailbreak classifier, it does not
understand natural-language instruction text, and it can both miss novel
attacks and block legitimate content. Treat it as bounded risk reduction, not
a safety guarantee.
