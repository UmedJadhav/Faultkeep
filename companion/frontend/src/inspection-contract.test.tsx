import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import App from "./App";
import { parseFleet } from "./data";

declare const __INSPECTION_ENVELOPE__: unknown;
it.skipIf(!__INSPECTION_ENVELOPE__)(
  "renders the actual owned-process probe through the served snapshot contract",
  async () => {
    const fleet = parseFleet(__INSPECTION_ENVELOPE__);
    const asset = fleet.assets[0];
    expect(fleet.mode).toBe("snapshot");
    expect(asset.processes).toHaveLength(1);
    expect(asset.processes[0].plugin_ids).toEqual(["probe-child"]);
    expect(asset.asset.health).toBe("unknown");
    expect(
      asset.metrics.some(
        (m) =>
          m.name === "faultkeep_agent_observed_owned_processes" &&
          m.value === 1,
      ),
    ).toBe(true);
    location.hash = `#assets/${encodeURIComponent(asset.asset.id)}/processes`;
    render(<App adapter={{ load: async () => fleet }} />);
    expect(
      await screen.findByRole("link", { name: "probe-child" }),
    ).toBeVisible();
    expect(screen.getByText("LOCAL SNAPSHOTS")).toBeVisible();
    expect(screen.queryByText("DEMO WORKSPACE")).not.toBeInTheDocument();
  },
);
