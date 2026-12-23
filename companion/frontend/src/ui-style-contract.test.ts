// @ts-expect-error Node built-ins are available to Vitest but not in the browser TS types.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const style = readFileSync("src/style.css", "utf8");
const controls = readFileSync("src/controls.css", "utf8");
const overviewLedger = readFileSync("src/overview-ledger.css", "utf8");

it("keeps common surfaces still and chart data geometry stable", () => {
  expect(style).not.toContain(".panel {\n  animation:");
  expect(style).not.toContain("gentle-enter");
  expect(style).not.toContain("command-dialog[open]");
  expect(style).not.toContain("x 180ms");
  expect(style).not.toContain("width 180ms");
  expect(style).not.toContain("y 180ms");
  expect(style).not.toContain("height 180ms");
  expect(style).toContain(".metric-bar {\n  transition: fill var(--fk-fast) ease;");
});

it("retains reduced-motion feedback without a universal transition reset", () => {
  expect(style).not.toContain("transition: none !important");
  expect(style).not.toContain("*:before");
  expect(controls).toContain('.select-option[data-active="true"]');
  expect(controls).toContain("@media (prefers-reduced-motion: reduce)");
  expect(controls).toContain("--fk-fast: 140ms");
});

it("gates hover treatment to fine pointers", () => {
  expect(style).toContain("@media (hover: hover) and (pointer: fine)");
  expect(controls).toContain("@media (hover: hover) and (pointer: fine)");
});

it("keeps sidebar hover on a dark surface with readable light text", () => {
  const hoverRule = style.split(".sidebar nav a:hover {")[1].split("}")[0];
  expect(hoverRule).toContain("background: var(--fk-canvas);");
  expect(hoverRule).toContain("color: var(--fk-ink);");
  expect(hoverRule).not.toContain("background: var(--fk-ink);");
});

it("keeps multiple attention reasons visually separated while allowing wraps", () => {
  expect(overviewLedger).toMatch(
    /\.overview-primary \.attention-ledger-copy small \{[^}]*display: flex;[^}]*flex-wrap: wrap;[^}]*gap: var\(--space-1\) var\(--space-2\);/s,
  );
});
