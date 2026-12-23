import { describe, expect, it } from "vitest";
import { parseFleet, health } from "./data";
import { simulate } from "./demo";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture);
describe("guided fixture stories", () => {
  it("does not mutate sources and every stage meets the snapshot contract", () => {
    const before = structuredClone(fleet);
    for (const scenario of ["rollout", "connection"] as const)
      for (let step = 0; step < 4; step++)
        expect(() => parseFleet(simulate(fleet, scenario, step))).not.toThrow();
    expect(fleet).toEqual(before);
  });
  it("never transforms actual file-backed observations", () => {
    const snapshot = { ...fleet, mode: "snapshot" as const };
    expect(simulate(snapshot, "rollout", 2)).toBe(snapshot);
  });
  it("shows divergence and convergence without claiming readiness from generations alone", () => {
    const stage = (n: number) =>
      simulate(fleet, "rollout", n).assets.find(
        (a) => a.asset.id === "atlas-bm-02",
      )!;
    expect(stage(0).plugins[0].current_generation).toBe(8);
    expect(stage(1).plugins[0]).toMatchObject({
      desired_generation: 9,
      current_generation: 8,
      state: "starting",
    });
    expect(stage(3).plugins[0]).toMatchObject({
      desired_generation: 9,
      current_generation: 9,
      state: "ready",
    });
  });
  it("keeps the silent source clock frozen until collection recovers", () => {
    const fresh = simulate(fleet, "connection", 0),
      silent = simulate(fleet, "connection", 2),
      recovered = simulate(fleet, "connection", 3);
    const asset = (f: typeof fleet) =>
      f.assets.find((a) => a.asset.id === "nebula-vm-02")!;
    expect(asset(fresh).observed_at).toBe(asset(silent).observed_at);
    expect(health(asset(silent), silent.served_at)).toBe("stale");
    expect(health(asset(recovered), recovered.served_at)).toBe("ready");
  });
});
