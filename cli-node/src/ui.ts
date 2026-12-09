import { createInterface } from "node:readline/promises";
import { emitKeypressEvents } from "node:readline";
import { stdin, stdout } from "node:process";

export interface Choice<T> {
  label: string;
  value: T;
  hint?: string;
}

const enabled = (): boolean => stdout.isTTY === true;

function style(code: string, text: string): string {
  return enabled() ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export const bold = (text: string): string => style("1", text);
export const dim = (text: string): string => style("2", text);
export const cyan = (text: string): string => style("36", text);

let keypressReady = false;

function prepareKeys(): void {
  if (!keypressReady) {
    emitKeypressEvents(stdin);
    keypressReady = true;
  }
}

export async function promptText(
  label: string,
  options: { defaultValue?: string; validate?: (value: string) => string | undefined } = {},
): Promise<string> {
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    for (;;) {
      const suffix = options.defaultValue === undefined ? "" : dim(` [${options.defaultValue}]`);
      const raw = (await rl.question(`${label}${suffix}: `)).trim();
      const value = raw.length > 0 ? raw : (options.defaultValue ?? "");
      const problem = options.validate?.(value);
      if (problem !== undefined) {
        stdout.write(`${problem}\n`);
        continue;
      }
      return value;
    }
  } finally {
    rl.close();
  }
}

export async function promptConfirm(label: string, defaultValue = true): Promise<boolean> {
  const answer = await promptText(`${label} ${defaultValue ? "[Y/n]" : "[y/N]"}`, {
    validate: (value) => {
      if (value === "") return undefined;
      if (/^(y|yes|n|no)$/i.test(value)) return undefined;
      return "Answer y or n.";
    },
  });
  if (answer === "") return defaultValue;
  return /^y/i.test(answer);
}

function draw(lines: string[], state: { drawn: number }): void {
  if (state.drawn > 0) stdout.write(`\x1b[${state.drawn}A`);
  const total = Math.max(state.drawn, lines.length);
  for (let index = 0; index < total; index += 1) {
    stdout.write("\x1b[2K");
    if (index < lines.length) stdout.write(lines[index] ?? "");
    stdout.write("\n");
  }
  state.drawn = lines.length;
}

function erase(state: { drawn: number }): void {
  if (state.drawn === 0) return;
  stdout.write(`\x1b[${state.drawn}A`);
  for (let index = 0; index < state.drawn; index += 1) stdout.write("\x1b[2K\n");
  stdout.write(`\x1b[${state.drawn}A`);
  state.drawn = 0;
}

function visible<T>(choices: Choice<T>[], selected: number, size: number): Choice<T>[] {
  const start = Math.max(0, Math.min(selected - Math.floor(size / 2), choices.length - size));
  return choices.slice(start, start + size);
}

export async function promptSelect<T>(
  title: string,
  choices: Choice<T>[],
  options: { searchable?: boolean; pageSize?: number; initial?: number } = {},
): Promise<T | undefined> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive setup needs a terminal. Run `frostgate-node setup` in a terminal.");
  }
  prepareKeys();
  const pageSize = options.pageSize ?? 10;
  const state = { drawn: 0 };
  const previousRaw = stdin.isRaw;
  stdin.setRawMode(true);
  stdin.resume();

  return await new Promise<T | undefined>((resolve, reject) => {
    let query = "";
    let selected = Math.max(0, Math.min(options.initial ?? 0, choices.length - 1));
    const matches = (): Choice<T>[] => {
      const needle = query.trim().toLowerCase();
      if (needle.length === 0) return choices;
      return choices.filter((choice) =>
        `${choice.label} ${choice.hint ?? ""}`.toLowerCase().includes(needle),
      );
    };
    const finish = (value: T | undefined): void => {
      stdin.off("keypress", onKey);
      stdin.setRawMode(previousRaw ?? false);
      stdin.pause();
      erase(state);
      if (value !== undefined) {
        const found = choices.find((choice) => choice.value === value);
        stdout.write(`${dim("Selected:")} ${found?.label ?? String(value)}\n`);
      }
      resolve(value);
    };
    const render = (): void => {
      const list = matches();
      if (selected >= list.length) selected = Math.max(0, list.length - 1);
      const lines = [`${bold(title)}`, ""];
      if (options.searchable) lines.push(`${dim("Search:")} ${query}`);
      for (const [offset, choice] of visible(list, selected, pageSize).entries()) {
        const absolute = Math.max(0, Math.min(selected - Math.floor(pageSize / 2), list.length - pageSize)) + offset;
        const marker = absolute === selected ? cyan(">") : " ";
        const hint = choice.hint === undefined ? "" : `  ${dim(choice.hint)}`;
        const label = absolute === selected ? bold(choice.label) : choice.label;
        lines.push(`${marker} ${label}${hint}`);
      }
      if (list.length === 0) lines.push(dim("  No matches. Backspace to widen the search."));
      lines.push("", dim("up/down move  enter select  type to search  esc cancel"));
      draw(lines, state);
    };
    const onKey = (text: string | undefined, key: { name?: string; ctrl?: boolean; sequence?: string }): void => {
      if (key.ctrl === true && key.name === "c") {
        stdin.setRawMode(previousRaw ?? false);
        stdin.pause();
        erase(state);
        reject(new Error("Setup cancelled."));
        return;
      }
      if (key.name === "escape") {
        finish(undefined);
        return;
      }
      if (key.name === "up") {
        selected = Math.max(0, selected - 1);
      } else if (key.name === "down") {
        selected = Math.min(matches().length - 1, selected + 1);
      } else if (key.name === "return") {
        const choice = matches()[selected];
        if (choice !== undefined) finish(choice.value);
        return;
      } else if (key.name === "backspace") {
        query = query.slice(0, -1);
        selected = 0;
      } else if (options.searchable && text !== undefined && text.length > 0 && !key.ctrl) {
        query += text;
        selected = 0;
      }
      render();
    };
    stdin.on("keypress", onKey);
    render();
  });
}

export async function promptMultiSelect<T>(
  title: string,
  choices: Choice<T>[],
  options: { pageSize?: number; selected?: Set<T> } = {},
): Promise<Set<T>> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive setup needs a terminal. Run `frostgate-node setup` in a terminal.");
  }
  prepareKeys();
  const pageSize = options.pageSize ?? 10;
  const state = { drawn: 0 };
  const previousRaw = stdin.isRaw;
  stdin.setRawMode(true);
  stdin.resume();
  const chosen = new Set<T>(options.selected ?? []);

  return await new Promise<Set<T>>((resolve, reject) => {
    let selected = 0;
    const finish = (): void => {
      stdin.off("keypress", onKey);
      stdin.setRawMode(previousRaw ?? false);
      stdin.pause();
      erase(state);
      resolve(chosen);
    };
    const render = (): void => {
      const lines = [`${bold(title)}`, ""];
      for (const [offset, choice] of visible(choices, selected, pageSize).entries()) {
        const absolute = Math.max(0, Math.min(selected - Math.floor(pageSize / 2), choices.length - pageSize)) + offset;
        const marker = absolute === selected ? cyan(">") : " ";
        const check = chosen.has(choice.value) ? "[x]" : "[ ]";
        const hint = choice.hint === undefined ? "" : `  ${dim(choice.hint)}`;
        lines.push(`${marker} ${check} ${choice.label}${hint}`);
      }
      lines.push("", dim("up/down move  space toggle  enter confirm  esc cancel"));
      draw(lines, state);
    };
    const onKey = (text: string | undefined, key: { name?: string; ctrl?: boolean }): void => {
      if (key.ctrl === true && key.name === "c") {
        stdin.setRawMode(previousRaw ?? false);
        stdin.pause();
        erase(state);
        reject(new Error("Setup cancelled."));
        return;
      }
      if (key.name === "escape") {
        finish();
        return;
      }
      if (key.name === "up") selected = Math.max(0, selected - 1);
      else if (key.name === "down") selected = Math.min(choices.length - 1, selected + 1);
      else if (key.name === "space" || text === " ") {
        const choice = choices[selected];
        if (choice !== undefined) {
          if (chosen.has(choice.value)) chosen.delete(choice.value);
          else chosen.add(choice.value);
        }
      } else if (key.name === "return") {
        finish();
        return;
      }
      render();
    };
    stdin.on("keypress", onKey);
    render();
  });
}
