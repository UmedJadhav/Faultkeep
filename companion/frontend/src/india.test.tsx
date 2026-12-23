import { selectOption } from "./test-select";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";
import { parseFleet, isStale } from "./data";
import fixture from "./demo-fixture.json";
import { indiaFleet, indiaHistory, indiaStages } from "./india-demo";
import { IndiaWalkthrough } from "./IndiaWalkthrough";
const base = parseFleet(fixture);
it("previews chart samples without rewinding and clears previews on context changes", () => {
  const onStep = vi.fn();
  const { rerender } = render(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 5)}
      step={5}
      onStep={onStep}
    />,
  );
  const sample = screen.getByRole("button", {
    name: new RegExp(`Replay ${indiaStages[0]}:`),
  });
  fireEvent.focus(sample);
  expect(
    screen.getByRole("status", { name: "Inspected synthetic sample" }),
  ).toHaveTextContent(indiaStages[0]);
  expect(onStep).not.toHaveBeenCalled();
  fireEvent.keyDown(sample, { key: "Enter" });
  expect(onStep).toHaveBeenCalledWith(0);
  rerender(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 3)}
      step={3}
      onStep={onStep}
    />,
  );
  expect(
    screen.getByRole("status", { name: "Inspected synthetic sample" }),
  ).toHaveTextContent(indiaStages[3]);
});
it("keeps schematic and chart mark geometry fixed while exposing selection state", () => {
  render(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 2)}
      step={2}
      onStep={() => {}}
    />,
  );
  const map = screen.getByRole("group", {
    name: /schematic not geographic scale/,
  });
  const pins = within(map).getAllByRole("button");
  expect(
    pins.every(
      (pin) => pin.querySelector("circle")?.getAttribute("r") === "13",
    ),
  ).toBe(true);
  expect(
    pins.find((pin) => pin.getAttribute("aria-pressed") === "true"),
  ).toHaveClass("selected");
  const current = screen.getByRole("button", {
    name: new RegExp(`Replay ${indiaStages[2]}:`),
  });
  expect(current).toHaveAttribute("aria-pressed", "true");
  expect(current.querySelectorAll("circle")[1]).toHaveAttribute("r", "5");
});
it("varies regional baselines reproducibly and keeps the incident pressure coherent", () => {
  const baseline = indiaFleet(base, 0);
  const means = ["mum", "blr", "del", "maa"].map((site) => {
    const rows = baseline.assets.filter((a) => a.asset.id.startsWith(site));
    return (
      rows.reduce((sum, row) => sum + row.asset.cpu_percent!, 0) / rows.length
    );
  });
  expect(new Set(means).size).toBeGreaterThan(2);
  expect(baseline).toEqual(indiaFleet(base, 0));
  for (let stage = 0; stage < 6; stage++) {
    expect(
      indiaFleet(base, stage).assets.every(
        (a) => a.asset.cpu_percent! >= 0 && a.asset.cpu_percent! <= 100,
      ),
    ).toBe(true);
  }
  const surge = indiaFleet(base, 1);
  const metric = (asset: (typeof baseline.assets)[number], name: string) =>
    asset.metrics.find((m) => m.name === name)!.value!;
  baseline.assets
    .filter((a) => a.asset.id.startsWith("mum"))
    .forEach((before) => {
      const after = surge.assets.find((a) => a.asset.id === before.asset.id)!;
      expect(after.asset.cpu_percent!).toBeGreaterThan(
        before.asset.cpu_percent!,
      );
      for (const name of [
        "demo_http_requests_per_second",
        "demo_http_latency_p95_ms",
        "demo_queue_depth",
      ])
        expect(metric(after, name)).toBeGreaterThan(metric(before, name));
    });
});
it("excludes missing CPU from city means and reports missing rack values", () => {
  const fleet = indiaFleet(base, 0);
  const mumbai = fleet.assets.filter((a) => a.asset.id.startsWith("mum-"));
  mumbai[0].asset.cpu_percent = 0;
  mumbai[1].asset.cpu_percent = 80;
  mumbai[2].asset.cpu_percent = null;
  const { rerender } = render(
    <IndiaWalkthrough base={base} fleet={fleet} step={0} onStep={() => {}} />,
  );
  const cities = screen.getByRole("group", { name: "India datacentres" });
  expect(
    within(cities).getByRole("button", { name: /Mumbai/ }),
  ).toHaveTextContent("40% CPU");
  expect(
    within(cities).getByRole("button", { name: /Mumbai/ }),
  ).toHaveTextContent("2/3 CPU readings");
  expect(screen.getByText(/CPU unavailable/)).toBeVisible();
  mumbai.forEach((asset) => {
    asset.asset.cpu_percent = null;
  });
  rerender(
    <IndiaWalkthrough base={base} fleet={fleet} step={0} onStep={() => {}} />,
  );
  expect(
    within(cities).getByRole("button", { name: /Mumbai/ }),
  ).toHaveTextContent("Unavailable CPU");
  expect(
    within(cities).getByRole("button", { name: /Mumbai/ }),
  ).toHaveTextContent("0/3 CPU readings");
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
it("sizes the history to its panel so narrow screens retain readable axes", () => {
  const disconnect = vi.fn();
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe = vi.fn();
      disconnect = disconnect;
    },
  );
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({
    width: 310,
  } as DOMRect);
  const { unmount } = render(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 5)}
      step={5}
      onStep={() => {}}
    />,
  );
  const graph = screen.getByRole("group", {
    name: "Synthetic scenario history",
  });
  expect(graph).toHaveAttribute("viewBox", "0 0 310 205");
  expect(within(graph).getByText("+200s")).toBeInTheDocument();
  expect(within(graph).queryByText("+100s")).not.toBeInTheDocument();
  expect(within(graph).getAllByRole("button")).toHaveLength(6);
  unmount();
  expect(disconnect).toHaveBeenCalled();
});
it("exposes error, queue and temperature history with accurate units and retained values", () => {
  render(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 5)}
      step={5}
      onStep={() => {}}
    />,
  );
  for (const [metric, label] of [
    ["demo_http_error_percent", "Mean node error rate · %"],
    ["demo_queue_depth", "Mean node queue depth · requests"],
    ["demo_rack_inlet_temperature_celsius", "Mean rack inlet temperature · °C"],
  ]) {
    selectOption(
      screen.getByRole("combobox", { name: "India signal" }),
      metric,
    );
    expect(
      screen.getByText(label, { selector: ".india-signal-unit" }),
    ).toBeVisible();
    const history = indiaHistory(base, 5, "mum", metric);
    for (const sample of history) {
      expect(
        screen.getByRole("button", {
          name: `Replay ${indiaStages[sample.step]}: ${sample.value!.toFixed(1)}`,
        }),
      ).toBeInTheDocument();
    }
    expect(history.every((p) => p.value !== null)).toBe(true);
    expect(history[1].value).toBeGreaterThan(history[0].value!);
    expect(history[5].value).toBeLessThan(history[1].value!);
  }
});
it("preserves regional coverage, stale provenance and absent metrics without zero substitution", () => {
  const memory = indiaHistory(base, 2, "blr", "host_memory_percent")[2];
  const nodes = indiaFleet(base, 2).assets.filter((a) =>
    a.asset.id.startsWith("blr-"),
  );
  const available = nodes.filter((a) => a.asset.memory_used_bytes !== null);
  expect(memory.available).toBe(2);
  expect(memory.total).toBe(3);
  expect(memory.value).toBeCloseTo(
    available.reduce(
      (sum, a) =>
        sum + (a.asset.memory_used_bytes! / a.asset.memory_bytes!) * 100,
      0,
    ) / 2,
  );
  const gap = indiaHistory(base, 3, "maa", "demo_http_latency_p95_ms")[3];
  expect(gap.stale).toBe(1);
  expect(gap.oldest_at).toBe(base.served_at + 105 - 8);
  expect(indiaHistory(base, 0, "mum", "absent")[0]).toMatchObject({
    value: null,
    available: 0,
    total: 3,
    oldest_at: null,
  });
  render(
    <IndiaWalkthrough
      base={base}
      fleet={indiaFleet(base, 2)}
      step={2}
      onStep={() => {}}
    />,
  );
  fireEvent.click(screen.getByRole("button", { name: /Bengaluru.*CPU/ }));
  selectOption(
    screen.getByRole("combobox", { name: "India signal" }),
    "host_memory_percent",
  );
  expect(screen.getByLabelText("Regional signal coverage")).toHaveTextContent(
    "2/3 nodes contribute · 0 stale included · 1 unavailable",
  );
});
it("keeps six deterministic bounded stages valid and never changes measured snapshots", () => {
  const original = structuredClone(base);
  for (let stage = 0; stage < 6; stage++) {
    const fleet = parseFleet(indiaFleet(base, stage));
    expect(fleet.assets).toHaveLength(12);
    expect(
      fleet.assets.every(
        (a) => a.asset.kind === "bm" && a.source.includes("SYNTHETIC"),
      ),
    ).toBe(true);
    expect(fleet.assets.flatMap((a) => a.processes)).toHaveLength(36);
    expect(fleet).toEqual(indiaFleet(base, stage));
  }
  expect(base).toEqual(original);
  const measured = { ...base, mode: "snapshot" as const };
  expect(indiaFleet(measured, 5)).toBe(measured);
});
it("freezes the whole stale observation, preserves missing samples, and converges at recovery", () => {
  const earlier = indiaFleet(base, 2),
    gap = indiaFleet(base, 3);
  const old = gap.assets.find((a) => a.asset.id === "maa-metal-01")!;
  expect(old).toEqual(earlier.assets.find((a) => a.asset.id === old.asset.id));
  expect(isStale(old, gap.served_at)).toBe(true);
  expect(
    indiaFleet(base, 2).assets.find((a) => a.asset.id === "blr-metal-03")!.asset
      .memory_used_bytes,
  ).toBeNull();
  expect(
    indiaFleet(base, 4).assets.some((a) =>
      a.plugins.some((p) => p.current_generation !== p.desired_generation),
    ),
  ).toBe(true);
  expect(
    indiaFleet(base, 5).assets.every((a) =>
      a.plugins.every((p) => p.current_generation === p.desired_generation),
    ),
  ).toBe(true);
  const history = indiaHistory(base, 5, "mum", "demo_http_requests_total");
  expect(history).toHaveLength(6);
  expect(history.every((p) => p.value !== null)).toBe(true);
  expect(history.every((p, i) => !i || p.value! >= history[i - 1].value!)).toBe(
    true,
  );
});
it("preserves incident history through recovery and keeps counters monotonic on every rack", () => {
  for (let stage = 1; stage < 6; stage++) {
    const previous = indiaFleet(base, stage - 1);
    const next = indiaFleet(base, stage);
    for (const asset of next.assets) {
      const before = previous.assets.find(
        (a) => a.asset.id === asset.asset.id,
      )!;
      expect(asset.events.slice(0, before.events.length)).toEqual(
        before.events,
      );
      const counter = (a: typeof asset) =>
        a.metrics.find((m) => m.name === "demo_http_requests_total")!.value;
      expect(counter(asset)).toBeGreaterThanOrEqual(counter(before));
      expect(asset.observed_at).toBeGreaterThanOrEqual(before.observed_at);
      expect(
        asset.asset.memory_used_bytes === null ||
          asset.asset.memory_used_bytes <= asset.asset.memory_bytes!,
      ).toBe(true);
    }
  }
  const recovered = indiaFleet(base, 5);
  const memoryNode = recovered.assets.find(
    (a) => a.asset.id === "blr-metal-03",
  )!;
  expect(memoryNode.asset.memory_used_bytes).not.toBeNull();
  expect(
    memoryNode.events.some((e) =>
      e.message.includes("Memory sample unavailable"),
    ),
  ).toBe(true);
  const rolloutNode = recovered.assets.find(
    (a) => a.asset.id === "blr-metal-01",
  )!;
  expect(rolloutNode.events.at(-2)?.message).toContain(
    "retained replica remains on 10",
  );
  expect(rolloutNode.events.at(-1)?.message).toContain(
    "generation 11 is now ready",
  );
});
it("changes only replaced checkout identities and keeps retained workers stable during rollout", () => {
  const before = indiaFleet(base, 3),
    rolling = indiaFleet(base, 4),
    recovered = indiaFleet(base, 5);
  for (const old of before.assets) {
    const during = rolling.assets.find((a) => a.asset.id === old.asset.id)!;
    const after = recovered.assets.find((a) => a.asset.id === old.asset.id)!;
    const checkout = (a: typeof old) =>
      a.processes.find((p) => p.name === "checkout-api")!;
    const worker = (a: typeof old) =>
      a.processes.find((p) => p.name === "settlement-worker")!;
    expect(worker(after).id).toBe(worker(old).id);
    expect(worker(after).uptime_seconds).toBeGreaterThan(
      worker(old).uptime_seconds!,
    );
    if (old.asset.id.startsWith("blr-")) {
      expect(checkout(after).id).not.toBe(checkout(old).id);
      expect(checkout(after).pid).not.toBe(checkout(old).pid);
      expect(checkout(after).uptime_seconds).toBeGreaterThan(0);
      expect(checkout(after).uptime_seconds).toBeLessThan(
        checkout(old).uptime_seconds!,
      );
      expect(checkout(after).parent_id).toBe(old.processes[0].id);
      if (old.asset.id === "blr-metal-01") {
        expect(checkout(during).id).toBe(checkout(old).id);
        expect(checkout(during).state).toBe("running");
        expect(during.plugins[0].current_generation).toBe(10);
        expect(during.plugins[0].desired_generation).toBe(11);
      } else {
        expect(checkout(during).id).toBe(checkout(after).id);
      }
    } else {
      expect(checkout(after).id).toBe(checkout(old).id);
      expect(after.plugins[0].current_generation).toBe(10);
    }
  }
});
it("supports region, metric, window, time and asset inspection controls", async () => {
  location.hash = "#overview";
  render(<App adapter={{ load: async () => base }} />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Try a guided demo" }),
  );
  selectOption(screen.getByLabelText("Demo scenario"), "india");
  const walkthrough = await screen.findByRole("region", {
    name: "Synthetic India datacentre walkthrough",
  });
  fireEvent.change(screen.getByLabelText("India story time"), {
    target: { value: "5" },
  });
  fireEvent.click(
    within(screen.getByRole("group", { name: "India datacentres" })).getByRole(
      "button",
      { name: /Bengaluru/ },
    ),
  );
  selectOption(
    screen.getByLabelText("India signal"),
    "demo_http_requests_per_second",
  );
  selectOption(screen.getByLabelText("India time window"), "recent");
  expect(
    within(walkthrough).getAllByRole("button", { name: /^Replay/ }),
  ).toHaveLength(3);
  expect(
    within(walkthrough).getByRole("link", { name: /blr-metal-01/ }),
  ).toHaveAttribute("href", "#assets/blr-metal-01/overview");
  fireEvent.click(screen.getByRole("button", { name: "Exit simulation" }));
  expect(
    screen.queryByRole("region", {
      name: "Synthetic India datacentre walkthrough",
    }),
  ).not.toBeInTheDocument();
});
it("pauses story work while hidden and stops at the sixth stage", async () => {
  vi.useFakeTimers();
  let hidden = false;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  location.hash = "#overview";
  render(<App adapter={{ load: async () => base }} />);
  await act(async () => {});
  fireEvent.click(screen.getByRole("button", { name: "Try a guided demo" }));
  selectOption(screen.getByLabelText("Demo scenario"), "india");
  fireEvent.click(screen.getByRole("button", { name: "Play story" }));
  act(() => {
    hidden = true;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await act(async () => {
    vi.advanceTimersByTime(24000);
  });
  expect(screen.getByLabelText("India story time")).toHaveValue("0");
  act(() => {
    hidden = false;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await act(async () => {
    vi.advanceTimersByTime(20000);
  });
  expect(screen.getByLabelText("India story time")).toHaveValue("5");
  expect(screen.getByRole("button", { name: "Play story" })).toBeDisabled();
});
