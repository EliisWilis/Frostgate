import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  AGENTS,
  agentById,
  buildAgentGuide,
  buildMcpGuide,
  detectAgentsFromList,
  type AgentOption,
} from "./agents.js";
import { PROVIDERS, modelChoices, providerById, type ProviderOption } from "./providers.js";
import { bold, dim, divider, green, promptConfirm, promptMultiSelect, promptSelect, promptText } from "./ui.js";

export interface CustomProvider {
  name: string;
  url: string;
}

export interface JitterBounds {
  min: number;
  max: number;
}

export interface SetupPlan {
  provider: string;
  model: string;
  port: number;
  projectRoot: string;
  custom?: CustomProvider;
  toggles: Record<string, boolean>;
  agent: AgentOption;
}

interface Toggle {
  key: string;
  label: string;
  hint: string;
}

export const TOGGLES: Toggle[] = [
  {
    key: "native_anthropic_enabled",
    label: "Anthropic native pass-through",
    hint: "sends /v1/messages straight to Anthropic; needs FROSTGATE_ANTHROPIC_API_KEY",
  },
  {
    key: "native_gemini_enabled",
    label: "Google native pass-through",
    hint: "sends generateContent straight to Google; needs FROSTGATE_GOOGLE_API_KEY",
  },
  {
    key: "mcp_enabled",
    label: "Read-only MCP tools",
    hint: "HTTP /mcp and STDIO",
  },
  {
    key: "a2a_enabled",
    label: "A2A facade",
    hint: "agent-to-agent JSON-RPC",
  },
  {
    key: "encoded_secret_check_enabled",
    label: "Encoded-secret output check",
    hint: "Base64/hex/percent copies of request secrets",
  },
  {
    key: "local_scan_enabled",
    label: "Local prompt/output scanner",
    hint: "blocks risky commands and remote Markdown links",
  },
  {
    key: "indonesian_pii_redaction_enabled",
    label: "Indonesian PII shapes",
    hint: "16-digit and mobile-shaped candidates",
  },
  {
    key: "registry_checks",
    label: "Package registry checks",
    hint: "discloses package names to PyPI/npm",
  },
  {
    key: "traffic_jitter_enabled",
    label: "Bounded traffic jitter",
    hint: "random pre-forward delay; no padding",
  },
];

const CONFIG_PATH = join(homedir(), ".frostgate", "config.yaml");
const TOKEN_PATH = join(homedir(), ".frostgate", "local-token");

function frostgate(args: string[], input?: string): { ok: boolean; stdout: string; stderr: string } {
  const result = spawnSync("frostgate", args, {
    encoding: "utf8",
    input,
    timeout: 30_000,
    windowsHide: true,
  });
  if (result.error !== undefined) {
    return { ok: false, stdout: "", stderr: result.error.message };
  }
  return {
    ok: result.status === 0,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function readSetting(key: string): string | undefined {
  if (!existsSync(CONFIG_PATH)) return undefined;
  const result = frostgate(["config", "get", key]);
  if (!result.ok) return undefined;
  const value = result.stdout.trim();
  return value.length > 0 ? value : undefined;
}

function readBool(key: string): boolean {
  return readSetting(key) === "true";
}

function readJitterBounds(): JitterBounds {
  const min = Number(readSetting("traffic_jitter_min_ms") ?? "0");
  const max = Number(readSetting("traffic_jitter_max_ms") ?? "0");
  return {
    min: Number.isInteger(min) ? min : 0,
    max: Number.isInteger(max) ? max : 0,
  };
}

function providerListed(name: string): boolean {
  const result = frostgate(["provider", "list"]);
  if (!result.ok) return false;
  return result.stdout
    .split("\n")
    .some((line) => line === name || line.startsWith(`${name} (selected)`) || line.startsWith(`${name} |`));
}

function requirePythonCli(): void {
  const result = frostgate(["--help"]);
  if (!result.ok) {
    throw new Error(
      "The Python Frostgate CLI was not found. Install it with `pip install .` and run setup again.",
    );
  }
}

function isDirectory(value: string): boolean {
  try {
    return statSync(value).isDirectory();
  } catch {
    return false;
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildPlanCommands(
  plan: SetupPlan,
  hasConfig: boolean,
  hasProvider = false,
  jitter: JitterBounds = { min: 0, max: 0 },
): string[][] {
  const commands: string[][] = [];
  if (!hasConfig) {
    const initProvider = plan.custom === undefined ? plan.provider : "openrouter";
    commands.push(["init", "--project-root", plan.projectRoot, "--provider", initProvider]);
  }
  if (plan.custom !== undefined) {
    commands.push(
      hasProvider
        ? ["provider", "use", plan.custom.name, "--model", plan.model]
        : ["provider", "add", plan.custom.name, "--url", plan.custom.url, "--model", plan.model],
    );
  } else {
    commands.push(["provider", "use", plan.provider, "--model", plan.model]);
  }
  commands.push(["config", "set", "project_root", JSON.stringify(plan.projectRoot)]);
  for (const [key, value] of Object.entries(plan.toggles)) {
    commands.push(["config", "set", key, value ? "true" : "false"]);
  }
  if (plan.toggles["traffic_jitter_enabled"] === true && jitter.min === 0 && jitter.max === 0) {
    // 25-75 ms matches the bounded values used in the traffic-shaper tests.
    // Max first: min must never exceed the current max during validation.
    commands.push(["config", "set", "traffic_jitter_max_ms", "75"]);
    commands.push(["config", "set", "traffic_jitter_min_ms", "25"]);
  }
  return commands;
}

export function formatSummary(plan: SetupPlan): string[] {
  const provider = plan.custom === undefined ? (providerById(plan.provider)?.name ?? plan.provider) : plan.custom.name;
  const keyLine =
    plan.custom !== undefined
      ? `export FROSTGATE_CUSTOM_${plan.custom.name.toUpperCase().replace(/-/g, "_")}_API_KEY="<your key>"`
      : plan.provider === "ollama"
        ? "No provider key is needed for Ollama."
        : `export ${providerById(plan.provider)?.keyEnv ?? "FROSTGATE_PROVIDER_API_KEY"}="<your key>"`;
  const enabled = TOGGLES.filter((toggle) => plan.toggles[toggle.key] === true).map((toggle) => toggle.label);
  const row = (name: string, value: string): string => `${dim(name.padEnd(12))} ${value}`;
  return [
    row("Provider", provider + (plan.custom === undefined ? "" : ` (${plan.custom.url})`)),
    row("Model", plan.model),
    row("Project", plan.projectRoot),
    row("Port", String(plan.port)),
    row("Agent", plan.agent.name),
    row("Enabled", enabled.length === 0 ? "defaults only" : enabled.join(", ")),
    row("Provider key", keyLine),
    row("Start", `frostgate start --port ${plan.port}`),
  ];
}

export function responsesWarning(plan: SetupPlan): string | undefined {
  if (plan.agent.protocol !== "responses" || plan.provider === "openai") return undefined;
  return "This provider has no native Responses API; /v1/responses returns 501. Select OpenAI, or register a custom provider with `frostgate provider add --responses-url`.";
}

export function formatGuide(plan: SetupPlan): string[] {
  const lines = [bold(`Connect ${plan.agent.name}`), ...buildAgentGuide(plan.agent, plan)];
  const warning = responsesWarning(plan);
  if (warning !== undefined) lines.push("", warning);
  if (plan.toggles["mcp_enabled"] === true) {
    lines.push("", bold("Read-only MCP tools"), ...buildMcpGuide(plan.port, plan.agent.id === "codex"));
  } else {
    lines.push("", dim("MCP is disabled; enable mcp_enabled to use /mcp."));
  }
  lines.push("", dim(plan.agent.note));
  return lines;
}

function currentProvider(): string {
  const stored = readSetting("provider");
  return stored !== undefined && (stored === "ollama" || providerById(stored) !== undefined) ? stored : "openrouter";
}

async function chooseProvider(): Promise<{ provider: ProviderOption | "custom"; custom?: CustomProvider }> {
  const choices = PROVIDERS.map((provider) => ({
    label: provider.name,
    value: provider.id,
    hint: [
      provider.recommended ? "recommended" : "",
      provider.keyEnv === "" ? "local, no key" : provider.keyEnv,
      `${modelChoices(provider.id).length} models`,
    ]
      .filter((item) => item.length > 0)
      .join(" · "),
  }));
  choices.push({
    label: "Custom OpenAI-compatible endpoint",
    value: "__custom__",
    hint: "HTTPS /chat/completions + your own key",
  });
  const initial = currentProvider();
  const initialIndex = choices.findIndex((choice) => choice.value === initial);
  const picked = await promptSelect(
    "Step 1/4 · Choose a provider",
    choices,
    { searchable: false, ...(initialIndex >= 0 ? { initial: initialIndex } : {}) },
  );
  if (picked === undefined) throw new Error("Setup cancelled.");
  if (picked === "__custom__") {
    const custom = await askCustomProvider();
    return { provider: "custom", custom };
  }
  const provider = providerById(picked);
  if (provider === undefined) throw new Error("Unknown provider.");
  return { provider };
}

export function validateCustomUrl(value: string): string | undefined {
  if (value.length > 2048 || /[\u0000-\u001f]/.test(value)) return "The URL is invalid.";
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "Enter a valid HTTPS URL.";
  }
  if (url.protocol !== "https:") return "The endpoint must use HTTPS.";
  if (url.username.length > 0 || url.password.length > 0) {
    return "The URL must not contain credentials.";
  }
  if (url.search.length > 0 || url.hash.length > 0) {
    return "The URL must not contain a query or fragment.";
  }
  if (url.port !== "" && url.port !== "443") {
    return "The endpoint must use the default HTTPS port.";
  }
  const host = url.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test")
  ) {
    return "Use a public hostname; loopback and private suffixes are not accepted.";
  }
  if (!url.pathname.endsWith("/chat/completions")) {
    return "The endpoint must end with /chat/completions.";
  }
  return undefined;
}

async function askCustomProvider(): Promise<CustomProvider> {
  const name = await promptText("Custom provider name (lowercase, e.g. my-gateway)", {
    validate: (value) => {
      if (!/^[a-z][a-z0-9-]{1,31}$/.test(value)) return "Use 2-32 lowercase letters, digits, or dashes.";
      if (providerById(value) !== undefined) return "That name is reserved by a built-in provider.";
      return undefined;
    },
  });
  const url = await promptText("Chat completions URL", { validate: validateCustomUrl });
  return { name, url };
}

async function ollamaTags(): Promise<string[]> {
  try {
    const response = await fetch("http://127.0.0.1:11434/api/tags", {
      signal: AbortSignal.timeout(1500),
    });
    if (!response.ok) return [];
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null || !Array.isArray((body as { models?: unknown }).models)) {
      return [];
    }
    return (body as { models: { name?: unknown }[] }).models
      .map((model) => (typeof model.name === "string" ? model.name : ""))
      .filter((name) => name.length > 0);
  } catch {
    return [];
  }
}

async function chooseModel(provider: ProviderOption | "custom", stored?: string): Promise<string> {
  if (provider === "custom") {
    return await promptText("Model ID for this endpoint", {
      ...(stored !== undefined ? { defaultValue: stored } : {}),
      validate: (value) => (value.length === 0 || value.length > 200 ? "Enter a model ID up to 200 characters." : undefined),
    });
  }
  let models = modelChoices(provider.id)
    .slice()
    .sort((a, b) => Number(b.recommended) - Number(a.recommended));
  if (provider.id === "ollama" && models.length === 0) {
    const local = await ollamaTags();
    models = local.map((id) => ({ id, name: id, recommended: false }));
  }
  const manual = "__manual__";
  const choices = models.map((model) => ({
    label: model.name,
    value: model.id,
    hint: [model.recommended ? "recommended" : "", model.id].filter((item) => item.length > 0).join(" · "),
  }));
  choices.push({ label: "Enter a model ID manually", value: manual, hint: "any ID the provider accepts" });
  const initial = stored !== undefined ? models.findIndex((model) => model.id === stored) : -1;
  const picked = await promptSelect(
    `Step 2/4 · Choose a model for ${provider.name}`,
    choices,
    { searchable: true, pageSize: 12, ...(initial >= 0 ? { initial } : {}) },
  );
  if (picked === undefined) throw new Error("Setup cancelled.");
  if (picked !== manual) return picked;
  return await promptText("Model ID", {
    ...(stored !== undefined ? { defaultValue: stored } : {}),
    validate: (value) => (value.length === 0 || value.length > 200 ? "Enter a model ID up to 200 characters." : undefined),
  });
}

async function configureSettings(): Promise<{ port: number; projectRoot: string; toggles: Record<string, boolean> }> {
  const port = Number(
    await promptText("Step 3/4 · Local proxy port", {
      defaultValue: "8080",
      validate: (value) => {
        const parsed = Number(value);
        return Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535
          ? undefined
          : "Enter an integer between 1 and 65535.";
      },
    }),
  );
  const projectRoot = await promptText("Project root", {
    defaultValue: readSetting("project_root") ?? process.cwd(),
    validate: (value) => (isDirectory(value) ? undefined : "Project root must be an existing directory."),
  });
  const selected = new Set(
    TOGGLES.filter((toggle) => readBool(toggle.key)).map((toggle) => toggle.key),
  );
  const chosen = await promptMultiSelect(
    "Optional security and protocol settings",
    TOGGLES.map((toggle) => ({ label: toggle.label, value: toggle.key, hint: toggle.hint })),
    { selected, pageSize: 9 },
  );
  const toggles: Record<string, boolean> = {};
  for (const toggle of TOGGLES) toggles[toggle.key] = chosen.has(toggle.key);
  return { port, projectRoot, toggles };
}

function which(binary: string): boolean {
  const result = spawnSync("which", [binary], { stdio: "ignore", windowsHide: true });
  return result.status === 0;
}

async function chooseAgent(): Promise<AgentOption> {
  const detected = new Set(
    detectAgentsFromList(process.env.FROSTGATE_HOST_BINARIES, which),
  );
  const choices = AGENTS.map((agent) => ({
    label: agent.name,
    value: agent.id,
    hint: detected.has(agent.id) ? "detected" : "",
  }));
  const initial = AGENTS.findIndex((agent) => detected.has(agent.id));
  const picked = await promptSelect(
    "Step 4/4 · Choose your agent",
    choices,
    { searchable: true, pageSize: 12, ...(initial >= 0 ? { initial } : {}) },
  );
  if (picked === undefined) throw new Error("Setup cancelled.");
  const agent = agentById(picked);
  if (agent === undefined) throw new Error("Unknown agent.");
  return agent;
}

export async function interactiveSetup(): Promise<void> {
  process.stdout.write(`${bold("Frostgate setup")}\n`);
  process.stdout.write(
    `${dim("Writes local policy through the Python CLI. Provider keys are never stored in YAML.")}\n\n`,
  );
  const provider = await chooseProvider();
  const storedModel = readSetting("model");
  const model = await chooseModel(
    provider.provider,
    storedModel !== undefined ? storedModel : undefined,
  );
  const settings = await configureSettings();
  const agent = await chooseAgent();
  if (settings.toggles["mcp_enabled"] !== true) {
    const enableMcp = await promptConfirm("Enable the read-only MCP endpoint", true);
    if (enableMcp) settings.toggles["mcp_enabled"] = true;
  }
  const plan: SetupPlan = {
    provider: provider.provider === "custom" ? (provider.custom?.name ?? "custom") : provider.provider.id,
    model,
    port: settings.port,
    projectRoot: settings.projectRoot,
    toggles: settings.toggles,
    agent,
    ...(provider.custom !== undefined ? { custom: provider.custom } : {}),
  };
  const warning = responsesWarning(plan);
  if (warning !== undefined) process.stdout.write(`\n${warning}\n`);
  process.stdout.write(`\n${bold("Plan")}\n`);
  for (const line of formatSummary(plan)) process.stdout.write(`  ${line}\n`);
  const apply = await promptConfirm("Apply this Frostgate configuration", true);
  if (!apply) {
    process.stdout.write("\nNothing was written. Commands:\n");
    const manual = buildPlanCommands(
      plan,
      existsSync(CONFIG_PATH),
      plan.custom !== undefined && providerListed(plan.custom.name),
      readJitterBounds(),
    );
    for (const command of manual) process.stdout.write(`  frostgate ${command.map(shellQuote).join(" ")}\n`);
    return;
  }
  requirePythonCli();
  const hasConfig = existsSync(CONFIG_PATH);
  const commands = buildPlanCommands(
    plan,
    hasConfig,
    plan.custom !== undefined && providerListed(plan.custom.name),
    readJitterBounds(),
  );
  for (const command of commands) {
    const result = frostgate(command, command[0] === "init" ? "n\n" : undefined);
    if (!result.ok) {
      throw new Error(`frostgate ${command.join(" ")} failed: ${result.stderr.trim() || result.stdout.trim()}`);
    }
  }
  process.stdout.write(`\n${bold("Applied")}\n`);
  process.stdout.write(`  ${dim("Config:")} ${CONFIG_PATH}\n`);
  process.stdout.write(`  ${dim("Token:")} ${TOKEN_PATH}\n`);
  if (plan.custom === undefined && plan.provider !== "ollama") {
    const provider = providerById(plan.provider);
    process.stdout.write(`  ${dim("Set the provider key:")} export ${provider?.keyEnv ?? "FROSTGATE_PROVIDER_API_KEY"}="<your key>"\n`);
  }
  process.stdout.write(`  ${dim("Start:")} frostgate start --port ${plan.port}\n`);
  process.stdout.write(`\n${formatGuide(plan).join("\n")}\n`);
}

export function setupHelp(): string {
  return (
    "Frostgate setup wizard\n\n" +
    "  frostgate-node setup    Choose provider, model, settings, and an agent\n\n" +
    "The wizard writes validated local policy with the Python CLI and prints the\n" +
    "endpoint and token setup for the selected agent. Provider API keys are read\n" +
    "by the service from its environment or OS keyring; they are never written\n" +
    "to Frostgate YAML by this command.\n"
  );
}
