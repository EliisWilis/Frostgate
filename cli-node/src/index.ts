#!/usr/bin/env node
import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";

const argv = process.argv.slice(2);
const command = argv[0] ?? "";

interface Options {
  port: number;
  model?: string;
  system?: string;
  json: boolean;
  agent: boolean;
}

interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function parseOptions(args: string[]): { options: Options; rest: string[] } {
  let port = 8080;
  let model: string | undefined;
  let system: string | undefined;
  let json = false;
  let agent = false;
  const rest: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--port" || arg?.startsWith("--port=")) {
      const value = arg === "--port" ? args[index + 1] : arg.slice("--port=".length);
      if (arg === "--port") index += 1;
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        throw new Error("Port must be an integer between 1 and 65535.");
      }
      port = parsed;
    } else if (arg === "--model" || arg?.startsWith("--model=")) {
      model = arg === "--model" ? args[index + 1] : arg.slice("--model=".length);
      if (arg === "--model") index += 1;
      if (!model) throw new Error("Model name cannot be empty.");
    } else if (arg === "--system" || arg?.startsWith("--system=")) {
      system = arg === "--system" ? args[index + 1] : arg.slice("--system=".length);
      if (arg === "--system") index += 1;
      if (!system) throw new Error("System prompt cannot be empty.");
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--agent") {
      agent = true;
    } else if (arg !== undefined) {
      rest.push(arg);
    }
  }
  const options: Options = { port, json, agent };
  if (model !== undefined) options.model = model;
  if (system !== undefined) options.system = system;
  return { options, rest };
}

function printHelp(): void {
  process.stdout.write(
    "Frostgate terminal client\n\n" +
      "Commands:\n" +
      "  frostgate-node                       Start the interactive client\n" +
      "  frostgate-node chat [options] [text] Send one chat message, or start interactive mode\n" +
      "  frostgate-node agent [options] text  Use the opt-in read-only agent endpoint\n" +
      "  frostgate-node models [--port N]     Query local /v1/models\n" +
      "  frostgate-node capabilities          Show the local capability document\n" +
      "  frostgate-node init [options]        Create local policy and auth token\n" +
      "  frostgate-node start [options]       Start the local proxy\n" +
      "  frostgate-node config list|get|set   Inspect or update policy settings\n" +
      "  frostgate-node doctor                Print a metadata-only diagnostic report\n" +
      "  frostgate-node audit [options]       Show metadata-only audit events\n" +
      "  frostgate-node mcp [options]         Serve read-only MCP tools over STDIO\n" +
      "  frostgate-node provider ...          Register, select, or list providers\n" +
      "  frostgate-node git scan [options]    Scan local Git diffs for secrets\n" +
      "  frostgate-node snapshot ...          Create, list, or roll back snapshots\n" +
      "  frostgate-node provenance ...        Manage output-provenance keys\n" +
      "  frostgate-node honey-token ...       Manage honey-token canary keys\n" +
      "  frostgate-node help                  Show this help\n\n" +
      "Options for chat and agent:\n" +
      "  --port N        Local proxy port (default 8080)\n" +
      "  --model NAME    Model ID for chat; defaults to the configured model\n" +
      "  --system TEXT   Optional system prompt\n" +
      "  --json          Print the raw JSON response\n" +
      "  --agent         Use the read-only agent endpoint in interactive mode\n\n" +
      "Interactive commands: /help, /models, /capabilities, /agent TEXT, /model NAME, /clear, /exit\n\n" +
      "Provider keys stay in the Python service. This client only reads the local Frostgate token.\n",
  );
}

async function runPythonCli(subargs: string[]): Promise<number> {
  const child = spawn("frostgate", subargs, { stdio: "inherit", windowsHide: true });
  return await new Promise<number>((resolve, reject) => {
    child.once("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") {
        reject(new Error("Python CLI was not found. Install Frostgate with `pip install .` first."));
        return;
      }
      reject(new Error("Could not start the Frostgate Python service."));
    });
    child.once("exit", (code, signal) => {
      resolve(code ?? (signal ? 1 : 0));
    });
  });
}

async function readLocalToken(): Promise<string> {
  const path = process.env.FROSTGATE_TOKEN_FILE ?? join(homedir(), ".frostgate", "local-token");
  let file: Awaited<ReturnType<typeof open>> | undefined;
  try {
    file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const info = await file.stat();
    // Owner and permission bits only exist on POSIX; Windows has no process.getuid and
    // reports synthetic mode bits, so only the regular-file and size checks apply there.
    const uid = process.getuid?.();
    const posixPrivate = uid === undefined || ((info.mode & 0o077) === 0 && info.uid === uid);
    if (!info.isFile() || !posixPrivate || info.size > 512) {
      throw new Error("Local token file must be a private regular file owned by the current user.");
    }
    const token = (await file.readFile({ encoding: "utf8" })).trim();
    if (token.length < 32 || token.length > 512) {
      throw new Error("Local token file has an invalid format.");
    }
    return token;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Local token")) throw error;
    throw new Error("Local token file could not be read. Run `frostgate init` first.");
  } finally {
    await file?.close();
  }
}

function errorMessage(body: unknown): string | undefined {
  if (!isRecord(body)) return undefined;
  if (isRecord(body.error) && typeof body.error.message === "string") return body.error.message;
  if (typeof body.detail === "string") return body.detail;
  if (typeof body.error === "string") return body.error;
  return undefined;
}

async function requestJson(path: string, init: RequestInit, port: number): Promise<unknown> {
  const token = await readLocalToken();
  const headers = new Headers(init.headers);
  headers.set("authorization", `Bearer ${token}`);
  headers.set("accept", "application/json");
  let response: Response;
  try {
    response = await fetch(`http://127.0.0.1:${port}${path}`, {
      ...init,
      headers,
      signal: AbortSignal.timeout(120_000),
      redirect: "error",
    });
  } catch {
    throw new Error("Could not connect to the local proxy. Start it with `frostgate start`.");
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Error(`Local proxy returned HTTP ${response.status} with an invalid JSON response.`);
  }
  if (!response.ok) {
    throw new Error(errorMessage(body) ?? `Local proxy returned HTTP ${response.status}.`);
  }
  return body;
}

async function capabilities(port: number): Promise<Record<string, unknown>> {
  const body = await requestJson("/v1/frostgate/capabilities", { method: "GET" }, port);
  if (!isRecord(body)) throw new Error("Local proxy returned an invalid capabilities response.");
  return body;
}

async function models(port: number): Promise<string[]> {
  const body = await requestJson("/v1/models", { method: "GET" }, port);
  if (!isRecord(body) || !Array.isArray(body.data)) {
    throw new Error("Local proxy returned an invalid models response.");
  }
  const found: string[] = [];
  for (const model of body.data) {
    if (isRecord(model) && typeof model.id === "string") found.push(model.id);
  }
  return found;
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

async function showModels(options: Options): Promise<void> {
  const found = await models(options.port);
  if (options.json) {
    printJson({ data: found.map((id) => ({ id, object: "model" })) });
    return;
  }
  process.stdout.write("Configured models:\n");
  for (const id of found) process.stdout.write(`  ${id}\n`);
}

async function showCapabilities(options: Options): Promise<void> {
  const body = await capabilities(options.port);
  if (options.json) {
    printJson(body);
    return;
  }
  const provider = typeof body.provider === "string" ? body.provider : "unknown";
  const model = typeof body.model === "string" ? body.model : "unknown";
  process.stdout.write(`Provider: ${provider}\nModel: ${model}\n`);
  if (isRecord(body.security) && isRecord(body.security.agentic)) {
    process.stdout.write(`Agentic mode: ${body.security.agentic.enabled === true ? "enabled" : "disabled"}\n`);
  }
}

function assistantText(body: unknown): string {
  if (!isRecord(body) || !Array.isArray(body.choices) || body.choices.length === 0) return "";
  const choice = body.choices[0];
  if (!isRecord(choice) || !isRecord(choice.message)) return "";
  const content = choice.message.content;
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (isRecord(part) && typeof part.text === "string" ? part.text : ""))
      .filter((part) => part.length > 0)
      .join("\n");
  }
  return "";
}

async function resolveModel(options: Options): Promise<string> {
  if (options.model) return options.model;
  const body = await capabilities(options.port);
  if (typeof body.model === "string" && body.model.length > 0) return body.model;
  throw new Error("No model is configured. Pass --model or configure one in Frostgate.");
}

// The server accepts at most 100 messages per request.
const MAX_REQUEST_MESSAGES = 100;

function trimHistory(history: ChatMessage[], reserved: number): void {
  const limit = Math.max(0, MAX_REQUEST_MESSAGES - reserved);
  if (history.length <= limit) return;
  // Drop the oldest messages in whole user/assistant pairs so turns stay aligned.
  let excess = history.length - limit;
  if (excess % 2 !== 0) excess += 1;
  history.splice(0, Math.min(excess, history.length));
}

async function runChat(prompt: string, options: Options, history: ChatMessage[]): Promise<void> {
  const model = await resolveModel(options);
  trimHistory(history, (options.system ? 1 : 0) + 1);
  const messages: ChatMessage[] = [];
  if (options.system) messages.push({ role: "system", content: options.system });
  messages.push(...history, { role: "user", content: prompt });
  const body = await requestJson(
    "/v1/chat/completions",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model, messages, stream: false }),
    },
    options.port,
  );
  if (options.json) {
    printJson(body);
    return;
  }
  const text = assistantText(body);
  if (text.length === 0) {
    process.stdout.write("No assistant text was returned.\n");
    return;
  }
  process.stdout.write(`${text}\n`);
  history.push({ role: "user", content: prompt }, { role: "assistant", content: text });
}

async function runAgent(input: string, options: Options): Promise<void> {
  const body = await requestJson(
    "/v1/frostgate/agent",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input }),
    },
    options.port,
  );
  if (options.json) {
    printJson(body);
    return;
  }
  if (!isRecord(body) || typeof body.output !== "string") {
    throw new Error("Local proxy returned an invalid agent response.");
  }
  process.stdout.write(`${body.output}\n`);
}

function printInteractiveHelp(): void {
  process.stdout.write(
    "Commands:\n" +
      "  /help                 Show this help\n" +
      "  /models               List configured models\n" +
      "  /capabilities         Show provider, model, and agentic state\n" +
      "  /agent TEXT           Run the read-only agent endpoint\n" +
      "  /model NAME           Change the chat model for this session\n" +
      "  /clear                Clear conversation history\n" +
      "  /exit                 Exit\n",
  );
}

async function interactive(options: Options): Promise<void> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const history: ChatMessage[] = [];
  process.stdout.write("Frostgate interactive client. Type /help for commands, /exit to quit.\n");
  try {
    for (;;) {
      let line: string;
      try {
        line = await rl.question("frostgate> ");
      } catch {
        break;
      }
      const input = line.trim();
      if (input.length === 0) continue;
      if (input === "/exit" || input === "/quit") break;
      if (input === "/help") {
        printInteractiveHelp();
        continue;
      }
      if (input === "/clear") {
        history.length = 0;
        process.stdout.write("Conversation cleared.\n");
        continue;
      }
      if (input === "/models") {
        await showModels(options);
        continue;
      }
      if (input === "/capabilities") {
        await showCapabilities(options);
        continue;
      }
      if (input.startsWith("/agent ")) {
        await runAgent(input.slice("/agent ".length).trim(), options);
        continue;
      }
      if (input === "/agent") {
        process.stdout.write("Usage: /agent TEXT\n");
        continue;
      }
      if (input.startsWith("/model ")) {
        options.model = input.slice("/model ".length).trim();
        process.stdout.write(`Model set to ${options.model}.\n`);
        continue;
      }
      if (input === "/model") {
        process.stdout.write(`Current model: ${options.model ?? "configured default"}\n`);
        continue;
      }
      if (input.startsWith("/")) {
        process.stdout.write("Unknown command. Type /help.\n");
        continue;
      }
      try {
        if (options.agent) {
          await runAgent(input, options);
        } else {
          await runChat(input, options, history);
        }
      } catch (error) {
        process.stderr.write(`${error instanceof Error ? error.message : "Request failed."}\n`);
      }
    }
  } finally {
    rl.close();
  }
}

const delegated = new Set([
  "init",
  "start",
  "audit",
  "provider",
  "doctor",
  "mcp",
  "git",
  "snapshot",
  "provenance",
  "honey-token",
  "config",
]);

try {
  if (command === "help" || command === "--help" || command === "-h") {
    printHelp();
  } else if (command === "") {
    await interactive(parseOptions([]).options);
  } else if (command === "models") {
    await showModels(parseOptions(argv.slice(1)).options);
  } else if (command === "capabilities") {
    await showCapabilities(parseOptions(argv.slice(1)).options);
  } else if (command === "chat") {
    const { options, rest } = parseOptions(argv.slice(1));
    const prompt = rest.join(" ").trim();
    if (prompt.length === 0) await interactive(options);
    else await runChat(prompt, options, []);
  } else if (command === "agent") {
    const { options, rest } = parseOptions(argv.slice(1));
    const input = rest.join(" ").trim();
    if (input.length === 0) throw new Error("Usage: frostgate-node agent [options] TEXT");
    await runAgent(input, options);
  } else if (delegated.has(command)) {
    const code = await runPythonCli(argv);
    process.exitCode = code;
  } else {
    printHelp();
    process.exitCode = 2;
  }
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : "Frostgate command failed."}\n`);
  process.exitCode = 1;
}
