import { describe, expect, it } from "vitest";
import fixture from "./demo-fixture.json";
import {
  bytes,
  drift,
  health,
  parseFleet,
  percent,
  processRows,
  snapshotAdapter,
} from "./data";
import { vi } from "vitest";
const copy = () => structuredClone(fixture);
describe("snapshot data boundary", () => {
  it("preserves unavailable values and genuine zero", () => {
    const f = parseFleet(copy());
    expect(f.assets[5].asset.cpu_percent).toBeNull();
    expect(percent(null)).toBe("Not measured");
    expect(percent(0)).toBe("0.0%");
    expect(bytes(null)).toBe("Not measured");
  });
  it("marks stale assets separately from last reported health", () => {
    const f = parseFleet(copy());
    expect(f.assets[3].asset.health).toBe("ready");
    expect(health(f.assets[3], f.served_at)).toBe("stale");
    expect(drift(f.assets[1].plugins[0])).toBe(true);
  });
  it("uses explicit parent identity without inferring ownership from PPID", () => {
    const f = copy();
    f.assets[0].processes[1].parent_id = null;
    expect(
      processRows(parseFleet(f).assets[0]).find((r) => r.process.pid === 200)
        ?.depth,
    ).toBe(0);
  });
  it.each([
    "duplicate",
    "cycle",
    "orphan",
    "plugin",
    "future",
    "version",
    "nan",
    "provenance",
    "fractional",
    "large-generation",
    "cpu",
    "event-time",
    "invalid-date",
  ])("rejects %s", (kind) => {
    const f = copy();
    const a = f.assets[0];
    if (kind === "duplicate") f.assets.push(a);
    if (kind === "cycle") a.processes[0].parent_id = a.processes[1].id;
    if (kind === "orphan") a.processes[0].parent_id = "missing";
    if (kind === "plugin") a.processes[1].plugin_ids = ["missing"];
    if (kind === "future") a.observed_at = f.served_at + 100;
    if (kind === "version") a.schema_version = 9;
    if (kind === "nan") a.asset.cpu_percent = NaN;
    if (kind === "provenance") a.source = "";
    if (kind === "fractional") a.processes[0].pid = 1.5;
    if (kind === "large-generation") a.plugins[0].desired_generation = 2 ** 54;
    if (kind === "event-time") a.events[0].at = f.served_at + 1000;
    if (kind === "invalid-date") f.served_at = 1e20;
    if (kind === "cpu") a.asset.cpu_percent = 101;
    expect(() => parseFleet(f)).toThrow();
  });
  it("does not infer unknown current generation as zero", () => {
    const f = copy();
    (
      f.assets[0].plugins[0] as { current_generation: number | null }
    ).current_generation = null;
    expect(parseFleet(f).assets[0].plugins[0].current_generation).toBeNull();
  });
  it("bounds record counts", () => {
    const f = copy();
    f.assets = Array(129).fill(f.assets[0]);
    expect(() => parseFleet(f)).toThrow();
  });
  it("strips unrecognized fields", () => {
    const f = { ...copy(), token: "secret" };
    expect(parseFleet(f)).not.toHaveProperty("token");
  });
  it("rejects service failures instead of silently showing demo data", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({ ok: false, status: 503 }),
    );
    await expect(snapshotAdapter.load()).rejects.toThrow("503");
    vi.unstubAllGlobals();
  });
});
