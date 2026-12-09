import assert from "node:assert/strict";
import test from "node:test";
import { AGENTS, buildAgentGuide, buildMcpGuide, detectAgents, detectAgentsFromList, type AgentOption } from "./agents.js";
import { PROVIDERS, modelChoices, modelCount, providerById } from "./providers.js";
import {
  TOGGLES,
  buildPlanCommands,
  formatGuide,
  formatSummary,
  validateCustomUrl,
  type SetupPlan,
} from "./setup.js";

const agent = AGENTS.find((item) => item.id === "claude-code");
if (agent === undefined) throw new Error("claude-code fixture is missing");
const claudeAgent = agent as AgentOption;

function plan(overrides: Partial<SetupPlan> = {}): SetupPlan {
  return {
    provider: "openrouter",
    model: "openrouter/auto",
    port: 8080,
    projectRoot: "/tmp/project",
    toggles: Object.fromEntries(TOGGLES.map((toggle) => [toggle.key, false])),
    agent: claudeAgent,
    ...overrides,
  };
}

test("every supported provider ships a non-empty model catalog", () => {
  for (const provider of PROVIDERS) {
    if (provider.id === "ollama") continue;
    assert.ok(modelCount(provider.id) > 0, `${provider.id} has no models`);
    assert.ok(modelChoices(provider.id).some((model) => model.recommended), `${provider.id} has no recommendation`);
  }
  const total = PROVIDERS.reduce((sum, provider) => sum + modelCount(provider.id), 0);
  assert.equal(total, 706);
});

test("agent catalog contains the 15 documented clients", () => {
  assert.equal(AGENTS.length, 15);
  assert.equal(new Set(AGENTS.map((item) => item.id)).size, 15);
});

test("choosing an agent never enables a native pass-through implicitly", () => {
  for (const agent of AGENTS) {
    assert.equal(
      (agent as { setting?: string }).setting,
      undefined,
      `${agent.id} carries an auto-enable setting`,
    );
  }
});

test("detectAgents reports only installed binaries", () => {
  const installed = new Set(["claude", "aider", "qwen"]);
  assert.deepEqual(detectAgents((binary) => installed.has(binary)), [
    "claude-code",
    "aider",
    "qwen-code",
  ]);
});

test("host-detected binaries override the container path", () => {
  assert.deepEqual(detectAgentsFromList("claude,aider", () => false), ["claude-code", "aider"]);
  assert.deepEqual(detectAgentsFromList(undefined, (binary) => binary === "qwen"), ["qwen-code"]);
});

test("plan commands initialize, select, and persist settings", () => {
  const value = plan();
  const commands = buildPlanCommands(value, false);
  assert.deepEqual(commands[0], ["init", "--project-root", "/tmp/project", "--provider", "openrouter"]);
  assert.deepEqual(commands[1], ["provider", "use", "openrouter", "--model", "openrouter/auto"]);
  assert.ok(commands.some((command) => command[1] === "set" && command[2] === "project_root"));
  assert.equal(commands.length, 3 + TOGGLES.length);
});

test("custom provider plans use provider add", () => {
  const commands = buildPlanCommands(
    plan({
      provider: "my-gateway",
      custom: { name: "my-gateway", url: "https://gateway.example/v1/chat/completions" },
    }),
    true,
  );
  assert.deepEqual(commands[0], [
    "provider",
    "add",
    "my-gateway",
    "--url",
    "https://gateway.example/v1/chat/completions",
    "--model",
    "openrouter/auto",
  ]);
});

test("an existing custom provider is reused instead of added twice", () => {
  const commands = buildPlanCommands(
    plan({
      provider: "my-gateway",
      custom: { name: "my-gateway", url: "https://gateway.example/v1/chat/completions" },
    }),
    true,
    true,
  );
  assert.deepEqual(commands[0], ["provider", "use", "my-gateway", "--model", "openrouter/auto"]);
});

test("summary names the key variable and never prints a key", () => {
  const lines = formatSummary(plan()).join("\n");
  assert.match(lines, /FROSTGATE_OPENROUTER_API_KEY/);
  assert.match(lines, /frostgate start --port 8080/);
  assert.doesNotMatch(lines, /sk-/);
});

test("agent guides use the selected port and token file", () => {
  const claude = buildAgentGuide(claudeAgent, { port: 9090, model: "claude-test", provider: "openrouter" }).join("\n");
  assert.match(claude, /ANTHROPIC_BASE_URL="http:\/\/127\.0\.0\.1:9090"/);
  assert.match(claude, /~\/\.frostgate\/local-token/);
  const mcp = buildMcpGuide(9090, true).join("\n");
  assert.match(mcp, /127\.0\.0\.1:9090\/mcp/);
  assert.match(mcp, /bearer_token_env_var/);
});

test("custom summary shows the derived custom key variable", () => {
  const value = plan({
    provider: "my-gateway",
    custom: { name: "my-gateway", url: "https://gateway.example/v1/chat/completions" },
  });
  assert.match(formatSummary(value).join("\n"), /FROSTGATE_CUSTOM_MY_GATEWAY_API_KEY/);
});

test("full guide includes agent and MCP sections", () => {
  const guide = formatGuide(
    plan({ toggles: { ...plan().toggles, native_anthropic_enabled: true, mcp_enabled: true } }),
  ).join("\n");
  assert.match(guide, /Connect Claude Code/);
  assert.match(guide, /Read-only MCP tools/);
  assert.doesNotMatch(guide, /Enable native_anthropic_enabled/);
});

test("the guide does not advertise MCP when it is disabled", () => {
  const guide = formatGuide(plan()).join("\n");
  assert.doesNotMatch(guide, /127\.0\.0\.1:8080\/mcp/);
  assert.match(guide, /MCP is disabled/);
});

test("codex warns when the provider cannot serve native Responses", () => {
  const codex = AGENTS.find((item) => item.id === "codex");
  if (codex === undefined) throw new Error("codex fixture is missing");
  const guide = formatGuide(plan({ agent: codex })).join("\n");
  assert.match(guide, /no native Responses API/);
});

test("codex is not warned when OpenAI is selected", () => {
  const codex = AGENTS.find((item) => item.id === "codex");
  if (codex === undefined) throw new Error("codex fixture is missing");
  const guide = formatGuide(plan({ agent: codex, provider: "openai" })).join("\n");
  assert.doesNotMatch(guide, /no native Responses API/);
});

test("provider lookup rejects unknown ids", () => {
  assert.equal(providerById("openai")?.name, "OpenAI");
  assert.equal(providerById("nope"), undefined);
});

test("enabling traffic jitter supplies bounds when none are set", () => {
  const commands = buildPlanCommands(
    plan({ toggles: { ...plan().toggles, traffic_jitter_enabled: true } }),
    true,
    false,
    { min: 0, max: 0 },
  );
  const minIndex = commands.findIndex((command) => command[2] === "traffic_jitter_min_ms");
  const maxIndex = commands.findIndex((command) => command[2] === "traffic_jitter_max_ms");
  assert.ok(maxIndex >= 0, "max bound should be written");
  assert.ok(minIndex >= 0, "min bound should be written");
  assert.ok(maxIndex < minIndex, "max must be written before min to pass validation");
});

test("existing traffic jitter bounds are preserved", () => {
  const commands = buildPlanCommands(
    plan({ toggles: { ...plan().toggles, traffic_jitter_enabled: true } }),
    true,
    false,
    { min: 10, max: 20 },
  );
  assert.equal(commands.some((command) => command[2] === "traffic_jitter_min_ms"), false);
});

test("custom endpoint validation matches the Python CLI rules", () => {
  assert.equal(validateCustomUrl("https://gateway.example/v1/chat/completions"), undefined);
  for (const bad of [
    "http://gateway.example/v1/chat/completions",
    "https://gateway.example/v1",
    "https://gateway.example/v1/chat/completions/",
    "https://user:pass@gateway.example/v1/chat/completions",
    "https://gateway.example/v1/chat/completions?key=1",
    "https://gateway.example:8443/v1/chat/completions",
    "https://localhost/v1/chat/completions",
    "https://box.local/v1/chat/completions",
    "https://box.internal/v1/chat/completions",
    "https://box.test/v1/chat/completions",
    "not a url",
  ]) {
    assert.notEqual(validateCustomUrl(bad), undefined, `${bad} should be rejected`);
  }
});
