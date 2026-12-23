import type { Fleet } from "./data";
import { indiaFleet, indiaStages } from "./india-demo";
export type Scenario = "snapshot" | "rollout" | "connection" | "india";
export const scenarios = {
  india: {
    title: "India · datacentre incident",
    description:
      "A fictional seven-minute incident across twelve self-hosted bare-metal servers: demand, failover, collection gaps and recovery.",
    steps: indiaStages,
  },
  snapshot: {
    title: "Snapshot tour",
    description: "Explore the original fixture at your own pace.",
    steps: ["Original collection"],
  },
  rollout: {
    title: "Follow a rollout",
    description:
      "Watch desired and current generations diverge, then converge.",
    steps: [
      "Steady state",
      "New generation desired",
      "Awaiting readiness",
      "Generation converged",
    ],
  },
  connection: {
    title: "A silent agent",
    description:
      "See why a last-known ready state becomes a stale observation.",
    steps: [
      "Fresh collection",
      "Heartbeat delayed",
      "Observation stale",
      "Collection restored",
    ],
  },
} as const;
export const offsets = [0, 45, 180, 240];
// Pure fixture transformation. Never applied to real file-backed snapshots.
export function simulate(
  fleet: Fleet,
  scenario: Scenario,
  step: number,
): Fleet {
  if (fleet.mode !== "demo" || scenario === "snapshot") return fleet;
  if (scenario === "india") return indiaFleet(fleet, step);
  const index = Math.max(0, Math.min(3, Math.floor(step)));
  const result = structuredClone(fleet),
    offset = offsets[index];
  result.served_at += offset;
  result.assets.forEach((a) => {
    a.observed_at += offset;
    a.events.forEach((e) => (e.at += offset));
    a.source = `Synthetic ${scenarios[scenario].title} scenario · step ${index + 1} / 4`;
  });
  if (scenario === "rollout") {
    const a = result.assets.find((a) => a.asset.id === "atlas-bm-02");
    if (!a) return result;
    const p = a.plugins.find((p) => p.id === "receipt-api");
    if (!p) return result;
    p.desired_generation = index === 0 ? 8 : 9;
    p.current_generation = index === 3 ? 9 : 8;
    p.state = index === 0 || index === 3 ? "ready" : "starting";
    a.asset.health = index === 0 || index === 3 ? "ready" : "degraded";
    a.asset.cpu_percent = [28.4, 54.2, 67.2, 32.8][index];
    a.processes
      .filter((p) => p.plugin_ids.includes("receipt-api"))
      .forEach(
        (p) => (p.state = index === 0 || index === 3 ? "running" : "starting"),
      );
    a.events = [
      {
        at: a.observed_at,
        level: index === 1 || index === 2 ? "warning" : "info",
        message: `Simulation: ${scenarios.rollout.steps[index]}. Receipt API current ${p.current_generation}, desired ${p.desired_generation}.`,
      },
    ];
  } else {
    const a = result.assets.find((a) => a.asset.id === "nebula-vm-02");
    if (!a) return result;
    a.asset.health = "ready";
    a.observed_at = fleet.served_at - 12 + (index === 3 ? offset : 0);
    a.events = [
      {
        at: a.observed_at,
        level: "info",
        message:
          index === 3
            ? "Simulation: agent collection restored."
            : "Simulation: last successful agent collection.",
      },
    ];
  }
  return result;
}
