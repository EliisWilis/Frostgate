# Contract-only code reduction

`code_contract_only_enabled` is an opt-in, deterministic ingress transform for
reducing what a provider sees from fenced code. It is disabled by default.

When enabled, a fenced Markdown code block is rewritten before forwarding:

- **Python blocks** (`python`, `py`, `python3`, `pyi`) are replaced with public
  declarations only: top-level functions, classes, public methods, dunder
  methods, and annotated fields.
- **JavaScript and TypeScript blocks** (`js`, `javascript`, `jsx`, `mjs`,
  `cjs`; `ts`, `typescript`, `mts`, `cts`, `tsx`) are reduced to exported
  declarations: exported functions, classes, default exports, TypeScript
  interfaces, type aliases, enums, and annotated exported variables. Public
  class methods and fields are kept as signatures; private/protected members,
  `#` and single-underscore members, imports, decorators, defaults, bodies,
  initializers, comments, and enum values are removed. `jsx` normalizes to
  `javascript`; `tsx` keeps the `tsx` label.
- **Go blocks** (`go`, `golang`) are reduced to exported (uppercase) functions,
  methods, types, struct fields, interface members, and typed exported
  `const`/`var` declarations. Package clauses, imports, unexported
  declarations, bodies, initializers, struct tags, and comments are removed.
- **C blocks** (`c`, `h`) are reduced to non-static function definitions and
  prototypes plus named struct, union, enum, and typedef declarations. Static
  helpers, preprocessor directives and macros, global variable declarations,
  initializers, comments, bodies, and enum values are removed.
- **Opening fences** are normalized to the fence marker and recognized language
  label; extra info-string text such as filenames or titles is dropped.
- **Unsupported or unsafe blocks** — other languages, unlabelled fences,
  malformed source, blocks over 1 MiB, and unterminated fences — have their body
  replaced with `[frostgate: code block omitted]`. They are not forwarded
  unchanged. A supported fenced block with no public declarations is replaced
  with `[frostgate: no public declarations]`. An unterminated fence treats the
  rest of the string as block content and replaces it with the omission marker.
  Closing fences must be followed only by ASCII spaces or tabs.
- **Fence-like non-CommonMark variants** — such as a list marker with no
  following space, five or more spaces after a list marker, excessive
  indentation after a blockquote/list prefix, or a fence pushed into indented
  code by leading whitespace or tabs — are collapsed to their container or
  indentation prefix plus `[frostgate: code block omitted]`. Content through the
  matching closing fence is dropped; if no closing fence exists, the rest of
  the input is dropped.

The output is a readable, non-runnable contract summary. It is not rewritten
back on the response, and generated code in the provider response is not hidden
from the caller.

## Example

Input:

````markdown
```python
API_TOKEN = "synthetic-secret-value"

def calculate_price(items: list[int], coupon: str = "SAVE50") -> int:
    """Private pricing rule."""
    total = sum(items) * 42
    return total
```
````

Forwarded block:

```python
def calculate_price(items: list[int], coupon: str=...) -> int:
    ...
```

## Enable

Add to the private local configuration:

```yaml
code_contract_only_enabled: true
```

Or change the setting and restart Frostgate:

```sh
frostgate config set code_contract_only_enabled true
```

The enabled state is reported in `GET /v1/frostgate/capabilities` under
`security.code_contract_only` and in `frostgate doctor` as
`code_contract_only=true`.

## Coverage

The transform runs on supported ingress paths for Chat Completions, Responses,
native Anthropic Messages, native Gemini GenerateContent, and translated
adapters before any provider call. The opt-in agent loop is covered
indirectly because each model call goes through the translated adapter path.
The transform runs after local secret/PII redaction. The metadata-only audit
counts rewritten blocks as `code_blocks_contracted` on the corresponding
request, response, Anthropic, Gemini, or adapter audit event (including the
adapter's `chat_request` event during an agent run).

## Limits

- Only CommonMark-valid fenced Markdown code blocks are contracted or omitted
  with retained fences, including fences inside blockquotes or list items,
  fences directly after a list marker, and mixed blockquote/list containers.
  Tabs in fence, container, and body indentation are expanded to four-column
  tab stops before matching and parsing. Ordinary prose, inline code, unfenced
  file contents, and indented code without a fence-like opening line are not
  detected or rewritten.
- Fence-like lines that are not valid fences under CommonMark rules (such as a
  list marker without following whitespace, five or more spaces after a list
  marker, or excessive/tab indentation that makes the line indented code) fail
  closed as described above. Indented code containing a fence-like opening line
  is therefore omitted through its closing fence or the end of input.
- Parsed languages are Python, JavaScript/TypeScript (including JSX/TSX), Go,
  and C. Other languages are omitted rather than approximated. Python uses the
  standard-library `ast`; the other languages use `tree-sitter` and matching
  grammars installed as core dependencies. If a parser fails or is unavailable,
  the block fails closed to the omission marker.
- Public names, annotations, type expressions, class bases, interface/type-alias
  bodies, Go exported types, and C struct/union fields are retained. They can
  still reveal domain structure, and string literals inside annotations or type
  expressions are not removed. Go struct tags and C enum values are dropped.
- The output is not executable and may not preserve behavior. Do not treat it
  as a refactoring or a proof that two programs are equivalent.
- Code that is JSON-escaped inside tool-call arguments, base64-encoded, or
  otherwise transformed before reaching the proxy may not match a fenced block
  and will not be reduced.
- This is data minimization, not encryption or a confidentiality guarantee. Any
  remaining text, plus the provider's response, is still subject to the
  provider's retention policy. Use a local model when the full logic must never
  leave the machine.
