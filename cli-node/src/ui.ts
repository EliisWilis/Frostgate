import { createInterface } from "node:readline/promises";
import { emitKeypressEvents } from "node:readline";
import { stdin, stdout } from "node:process";

export interface Choice<T> {
  label: string;
  value: T;
  hint?: string;
}

export interface Step {
  index: number;
  total: number;
}

const enabled = (): boolean => stdout.isTTY === true;
const unicode = (): boolean => process.env.TERM !== "dumb";

function style(code: string, text: string): string {
  return enabled() ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export const bold = (text: string): string => style("1", text);
export const dim = (text: string): string => style("2", text);
export const cyan = (text: string): string => style("36", text);
export const green = (text: string): string => style("32", text);
export const red = (text: string): string => style("31", text);

interface Glyphs {
  mark: string;
  dot: string;
  dotOff: string;
  pointer: string;
  check: string;
  up: string;
  down: string;
  enter: string;
  h: string;
  tl: string;
  tr: string;
  bl: string;
  br: string;
  v: string;
}

function glyphs(): Glyphs {
  if (!unicode()) {
    return {
      mark: "*",
      dot: "*",
      dotOff: "o",
      pointer: ">",
      check: "+",
      up: "up",
      down: "down",
      enter: "enter",
      h: "-",
      tl: "+",
      tr: "+",
      bl: "+",
      br: "+",
      v: "|",
    };
  }
  return {
    mark: "◆",
    dot: "●",
    dotOff: "○",
    pointer: "›",
    check: "✓",
    up: "↑",
    down: "↓",
    enter: "⏎",
    h: "─",
    tl: "╭",
    tr: "╮",
    bl: "╰",
    br: "╯",
    v: "│",
  };
}

export function visibleWidth(text: string): number {
  return text.replace(/\x1b\[[0-9;]*m/g, "").length;
}

function truncate(text: string, width: number): string {
  if (visibleWidth(text) <= width) return text;
  const plain = text.replace(/\x1b\[[0-9;]*m/g, "");
  if (width <= 1) return plain.slice(0, Math.max(0, width));
  return `${plain.slice(0, width - 1)}…`;
}

function padRight(text: string, width: number): string {
  return `${text}${" ".repeat(Math.max(0, width - visibleWidth(text)))}`;
}

function padBetween(left: string, right: string, width: number): string {
  const gap = Math.max(1, width - visibleWidth(left) - visibleWidth(right));
  return `${left}${" ".repeat(gap)}${right}`;
}

export function layoutWidth(): number {
  const columns = stdout.columns ?? 80;
  return Math.max(48, Math.min(84, columns - 2));
}

export function panel(body: string[], width = layoutWidth()): string[] {
  const g = glyphs();
  const inner = width - 4;
  const top = `${g.tl}${g.h.repeat(width - 2)}${g.tr}`;
  const bottom = `${g.bl}${g.h.repeat(width - 2)}${g.br}`;
  const rows = body.map((line) => `${g.v} ${padRight(truncate(line, inner), inner)} ${g.v}`);
  return [top, ...rows, bottom];
}

export function divider(width = layoutWidth()): string {
  return dim(glyphs().h.repeat(width));
}

export function progressDots(index: number, total: number): string {
  const g = glyphs();
  return Array.from({ length: total }, (_, position) =>
    position < index ? cyan(g.dot) : dim(g.dotOff),
  ).join(" ");
}

function stepHeader(step: Step, title: string, subtitle?: string): string[] {
  const g = glyphs();
  const width = layoutWidth();
  const left = `${cyan(g.mark)} ${bold("frostgate")} ${dim("setup")}`;
  const lines = [
    padBetween(left, progressDots(step.index, step.total), width),
    dim(g.h.repeat(width)),
    "",
    bold(title),
  ];
  if (subtitle !== undefined) lines.push(dim(truncate(subtitle, width)));
  lines.push("");
  return lines;
}

function simpleHeader(title: string, subtitle?: string): string[] {
  const lines = [bold(title)];
  if (subtitle !== undefined) lines.push(dim(truncate(subtitle, layoutWidth())));
  lines.push("");
  return lines;
}

function hideCursor(): void {
  if (enabled()) stdout.write("\x1b[?25l");
}

function showCursor(): void {
  if (enabled()) stdout.write("\x1b[?25h");
}

let keypressReady = false;

function prepareKeys(): void {
  if (!keypressReady) {
    emitKeypressEvents(stdin);
    keypressReady = true;
  }
}

export interface TextOptions {
  defaultValue?: string;
  validate?: (value: string) => string | undefined;
  step?: Step;
  subtitle?: string;
  hint?: string;
}

export async function promptText(label: string, options: TextOptions = {}): Promise<string> {
  const g = glyphs();
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    if (options.step !== undefined) {
      for (const line of stepHeader(options.step, label, options.subtitle)) stdout.write(`${line}\n`);
    } else {
      stdout.write(`${bold(label)}\n`);
      if (options.hint !== undefined) stdout.write(`${dim(options.hint)}\n`);
      stdout.write("\n");
    }
    if (options.defaultValue !== undefined) {
      stdout.write(`${dim("default")}  ${dim(options.defaultValue)}\n\n`);
    }
    for (;;) {
      const raw = (await rl.question(`${cyan(g.pointer)} `)).trim();
      const value = raw.length > 0 ? raw : (options.defaultValue ?? "");
      const problem = options.validate?.(value);
      if (problem !== undefined) {
        stdout.write(`${red("!")} ${problem}\n\n`);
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
  options: {
    searchable?: boolean;
    pageSize?: number;
    initial?: number;
    step?: Step;
    subtitle?: string;
  } = {},
): Promise<T | undefined> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive setup needs a terminal. Run `frostgate-node setup` in a terminal.");
  }
  const g = glyphs();
  prepareKeys();
  const pageSize = options.pageSize ?? 10;
  const width = layoutWidth();
  const state = { drawn: 0 };
  const previousRaw = stdin.isRaw;
  stdin.setRawMode(true);
  stdin.resume();
  hideCursor();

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
      showCursor();
      erase(state);
      if (value !== undefined) {
        const found = choices.find((choice) => choice.value === value);
        stdout.write(`${green(g.check)} ${found?.label ?? String(value)}\n`);
      }
      resolve(value);
    };
    const render = (): void => {
      const list = matches();
      if (selected >= list.length) selected = Math.max(0, list.length - 1);
      const rows: string[] = [];
      if (options.searchable) {
        const count = list.length === 0 ? "0 / 0" : `${selected + 1} / ${list.length}`;
        rows.push(
          padBetween(
            `${dim("⌕")} ${query.length === 0 ? dim("type to filter") : query}`,
            dim(count),
            width - 4,
          ),
        );
        rows.push("");
      }
      for (const [offset, choice] of visible(list, selected, pageSize).entries()) {
        const absolute = Math.max(0, Math.min(selected - Math.floor(pageSize / 2), list.length - pageSize)) + offset;
        const isSelected = absolute === selected;
        const marker = isSelected ? cyan(g.pointer) : " ";
        rows.push(`${marker} ${isSelected ? bold(choice.label) : choice.label}`);
      }
      if (list.length === 0) rows.push(dim("  no matches · backspace to widen the search"));
      const target = pageSize + (options.searchable ? 2 : 0);
      while (rows.length < target) rows.push("");
      const hint = list[selected]?.hint;
      const lines = [
        ...(options.step === undefined
          ? simpleHeader(title, options.subtitle)
          : stepHeader(options.step, title, options.subtitle)),
        ...panel(rows, width),
        "",
        hint === undefined ? "" : `  ${dim(truncate(hint, width - 2))}`,
        dim(
          `${g.up}${g.down} move  ·  ${g.enter} select  ·  ${
            options.searchable ? "type to search  ·  " : ""
          }esc cancel`,
        ),
      ];
      draw(lines, state);
    };
    const onKey = (text: string | undefined, key: { name?: string; ctrl?: boolean; sequence?: string }): void => {
      if (key.ctrl === true && key.name === "c") {
        stdin.setRawMode(previousRaw ?? false);
        stdin.pause();
        showCursor();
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
  options: { pageSize?: number; selected?: Set<T>; subtitle?: string; step?: Step } = {},
): Promise<Set<T>> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Interactive setup needs a terminal. Run `frostgate-node setup` in a terminal.");
  }
  const g = glyphs();
  prepareKeys();
  const pageSize = options.pageSize ?? 10;
  const width = layoutWidth();
  const state = { drawn: 0 };
  const previousRaw = stdin.isRaw;
  stdin.setRawMode(true);
  stdin.resume();
  hideCursor();
  const chosen = new Set<T>(options.selected ?? []);

  return await new Promise<Set<T>>((resolve, reject) => {
    let selected = 0;
    const finish = (): void => {
      stdin.off("keypress", onKey);
      stdin.setRawMode(previousRaw ?? false);
      stdin.pause();
      showCursor();
      erase(state);
      resolve(chosen);
    };
    const render = (): void => {
      const rows: string[] = [];
      for (const [offset, choice] of visible(choices, selected, pageSize).entries()) {
        const absolute = Math.max(0, Math.min(selected - Math.floor(pageSize / 2), choices.length - pageSize)) + offset;
        const isSelected = absolute === selected;
        const marker = isSelected ? cyan(g.pointer) : " ";
        const check = chosen.has(choice.value) ? green("[x]") : dim("[ ]");
        rows.push(`${marker} ${check} ${isSelected ? bold(choice.label) : choice.label}`);
      }
      while (rows.length < pageSize) rows.push("");
      const hint = choices[selected]?.hint;
      const lines = [
        ...(options.step === undefined
          ? simpleHeader(title, options.subtitle)
          : stepHeader(options.step, title, options.subtitle)),
        ...panel(rows, width),
        "",
        hint === undefined ? "" : `  ${dim(truncate(hint, width - 2))}`,
        dim(`${g.up}${g.down} move  ·  space toggle  ·  ${g.enter} confirm  ·  esc cancel`),
      ];
      draw(lines, state);
    };
    const onKey = (text: string | undefined, key: { name?: string; ctrl?: boolean }): void => {
      if (key.ctrl === true && key.name === "c") {
        stdin.setRawMode(previousRaw ?? false);
        stdin.pause();
        showCursor();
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
