import { CATALOG } from "./catalog.js";

export interface ProviderOption {
  id: string;
  name: string;
  endpoint: string;
  keyEnv: string;
  note: string;
  recommended: boolean;
}

export const PROVIDERS: ProviderOption[] = [
  {
    id: "openrouter",
    name: "OpenRouter",
    endpoint: "https://openrouter.ai/api/v1",
    keyEnv: "FROSTGATE_OPENROUTER_API_KEY",
    note: "One key, many models; Frostgate's default.",
    recommended: true,
  },
  {
    id: "openai",
    name: "OpenAI",
    endpoint: "https://api.openai.com/v1",
    keyEnv: "FROSTGATE_OPENAI_API_KEY",
    note: "Direct OpenAI platform key.",
    recommended: false,
  },
  {
    id: "google",
    name: "Google AI",
    endpoint: "https://generativelanguage.googleapis.com/v1beta/openai",
    keyEnv: "FROSTGATE_GOOGLE_API_KEY",
    note: "Gemini models through the OpenAI-compatible endpoint.",
    recommended: false,
  },
  {
    id: "groq",
    name: "Groq",
    endpoint: "https://api.groq.com/openai/v1",
    keyEnv: "FROSTGATE_GROQ_API_KEY",
    note: "Low-latency hosted open models.",
    recommended: false,
  },
  {
    id: "cerebras",
    name: "Cerebras",
    endpoint: "https://api.cerebras.ai/v1",
    keyEnv: "FROSTGATE_CEREBRAS_API_KEY",
    note: "Hosted open models on Cerebras hardware.",
    recommended: false,
  },
  {
    id: "ollama",
    name: "Ollama (local)",
    endpoint: "http://127.0.0.1:11434/v1",
    keyEnv: "",
    note: "No provider key; the model stays on this machine.",
    recommended: false,
  },
];

export function providerById(id: string): ProviderOption | undefined {
  return PROVIDERS.find((provider) => provider.id === id);
}

export function modelChoices(provider: string): { id: string; name: string; recommended: boolean }[] {
  const entry = CATALOG[provider];
  if (!entry) return [];
  return entry.models.map((model) => ({
    id: model.id,
    name: model.name,
    recommended: model.recommended === true,
  }));
}

export function modelCount(provider: string): number {
  return CATALOG[provider]?.models.length ?? 0;
}
