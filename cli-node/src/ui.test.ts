import assert from "node:assert/strict";
import test from "node:test";
import { panel, progressDots, visibleWidth } from "./ui.js";

test("panel keeps a fixed visible width and truncates long rows", () => {
  const lines = panel(["OpenRouter", "x".repeat(200)], 48);
  assert.equal(lines.length, 4);
  for (const line of lines) assert.equal(visibleWidth(line), 48);
  assert.match(lines[0] ?? "", /^(╭|\+)/);
  assert.match(lines[3] ?? "", /(╯|\+)$/);
});

test("progress dots mark completed steps", () => {
  const parts = progressDots(2, 4)
    .replace(/\x1b\[[0-9;]*m/g, "")
    .split(" ");
  assert.equal(parts.length, 4);
  assert.equal(parts[0], parts[1]);
  assert.notEqual(parts[0], parts[2]);
});
