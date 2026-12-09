export type Protocol = "openai-chat" | "responses" | "anthropic" | "gemini";

export interface AgentOption {
  id: string;
  name: string;
  protocol: Protocol;
  note: string;
  binaries: string[];
}

export interface GuideInput {
  port: number;
  model: string;
  provider: string;
}

const TOKEN_PATH = "~/.frostgate/local-token";

export const AGENTS: AgentOption[] = [
  {
    id: "codex",
    name: "Codex CLI / desktop",
    protocol: "responses",
    note: "Responses API only; select OpenAI or a custom provider registered with --responses-url.",
    binaries: ["codex"],
  },
  {
    id: "codex-security",
    name: "Codex Security CLI",
    protocol: "responses",
    note: "Custom provider must speak native Responses; verify auth and streaming with your build.",
    binaries: ["codex-security", "codex"],
  },
  {
    id: "hermes",
    name: "Hermes Agent",
    protocol: "openai-chat",
    note: "Documented OpenAI-compatible provider; tools and delayed SSE need a local check.",
    binaries: ["hermes"],
  },
  {
    id: "opencode",
    name: "OpenCode",
    protocol: "openai-chat",
    note: "Use a custom OpenAI-compatible provider with the local token as its API key.",
    binaries: ["opencode"],
  },
  {
    id: "openclaw",
    name: "OpenClaw",
    protocol: "openai-chat",
    note: "Use api=openai-completions; keep the token in its secret store.",
    binaries: ["openclaw"],
  },
  {
    id: "claude-code",
    name: "Claude Code",
    protocol: "anthropic",
    note: "Uses the translated /v1/messages route with the selected provider; the native Anthropic pass-through stays off unless you enable it.",
    binaries: ["claude"],
  },
  {
    id: "gemini-cli",
    name: "Gemini CLI",
    protocol: "gemini",
    note: "Uses the translated generateContent route with the selected provider; the native Google pass-through stays off unless you enable it.",
    binaries: ["gemini"],
  },
  {
    id: "kilo-code",
    name: "Kilo Code",
    protocol: "openai-chat",
    note: "Choose OpenAI Compatible and the local base URL; streaming is buffered.",
    binaries: ["kilo"],
  },
  {
    id: "cline",
    name: "Cline",
    protocol: "openai-chat",
    note: "OpenAI Compatible provider; bearer mapping and tools need a version check.",
    binaries: ["cline"],
  },
  {
    id: "roo-code",
    name: "Roo Code",
    protocol: "openai-chat",
    note: "OpenAI Compatible provider; confirm bearer and tool-call behavior.",
    binaries: ["roo"],
  },
  {
    id: "continue",
    name: "Continue",
    protocol: "openai-chat",
    note: "Use the openai provider with useResponsesApi=false.",
    binaries: ["continue"],
  },
  {
    id: "cursor",
    name: "Cursor",
    protocol: "openai-chat",
    note: "Conditional: Cursor may not reach host loopback; verify the custom base URL path.",
    binaries: ["cursor"],
  },
  {
    id: "aider",
    name: "Aider",
    protocol: "openai-chat",
    note: "Works with an OpenAI-compatible base URL; use --no-stream if a delayed SSE is rejected.",
    binaries: ["aider"],
  },
  {
    id: "goose",
    name: "Goose",
    protocol: "openai-chat",
    note: "Custom OpenAI-compatible provider; discovery is not guaranteed.",
    binaries: ["goose"],
  },
  {
    id: "qwen-code",
    name: "Qwen Code",
    protocol: "openai-chat",
    note: "Set wireApi=chat-completions; do not select the Responses route for chat-only providers.",
    binaries: ["qwen"],
  },
];

export function agentById(id: string): AgentOption | undefined {
  return AGENTS.find((agent) => agent.id === id);
}

export function detectAgents(which: (binary: string) => boolean): string[] {
  return AGENTS.filter((agent) => agent.binaries.some(which)).map((agent) => agent.id);
}

export function detectAgentsFromList(
  hostBinaries: string | undefined,
  which: (binary: string) => boolean,
): string[] {
  const listed = hostBinaries
    ?.split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (listed === undefined || listed.length === 0) return detectAgents(which);
  const available = new Set(listed);
  return detectAgents((binary) => available.has(binary));
}

export function buildAgentGuide(agent: AgentOption, input: GuideInput): string[] {
  const base = `http://127.0.0.1:${input.port}`;
  const lines: string[] = [];
  if (agent.protocol === "openai-chat") {
    lines.push(
      `Base URL: ${base}/v1`,
      `Wire path: POST /v1/chat/completions`,
      `export OPENAI_BASE_URL="${base}/v1"`,
      `export OPENAI_API_KEY="$(cat ${TOKEN_PATH})"`,
      `Model: ${input.model}`,
    );
  } else if (agent.protocol === "responses") {
    lines.push(
      `Base URL: ${base}/v1`,
      `Wire path: POST /v1/responses`,
      `export OPENAI_BASE_URL="${base}/v1"`,
      `export OPENAI_API_KEY="$(cat ${TOKEN_PATH})"`,
      `Model: ${input.model}`,
    );
  } else if (agent.protocol === "anthropic") {
    lines.push(
      `Base URL: ${base}`,
      `Wire path: POST /v1/messages`,
      `export ANTHROPIC_BASE_URL="${base}"`,
      `export ANTHROPIC_AUTH_TOKEN="$(cat ${TOKEN_PATH})"`,
      `Model: ${input.model}`,
    );
  } else {
    lines.push(
      `Base URL: ${base}`,
      `Wire path: POST /v1beta/models/${input.model}:generateContent`,
      `export GOOGLE_GEMINI_BASE_URL="${base}"`,
      `export GEMINI_API_KEY="$(cat ${TOKEN_PATH})"`,
      `Model: ${input.model}`,
    );
  }
  return lines;
}

export function buildMcpGuide(port: number, stdio = false): string[] {
  const base = `http://127.0.0.1:${port}`;
  const lines = [
    `HTTP endpoint: ${base}/mcp`,
    `STDIO command: frostgate mcp`,
    `export FROSTGATE_TOKEN="$(cat ${TOKEN_PATH})"`,
    `Header: Authorization: Bearer <local-token>`,
  ];
  if (stdio) lines.push(`Codex TOML:\n[mcp_servers.frostgate]\nurl = "${base}/mcp"\nbearer_token_env_var = "FROSTGATE_TOKEN"\nenabled = true`);
  return lines;
}
