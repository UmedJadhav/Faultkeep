import { selectOption } from "./test-select";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ObservabilityCharts } from "./ObservabilityCharts";
// @ts-expect-error Vite loads raw CSS in Vitest; the browser TS config omits the ?raw module declaration.
import chartStyles from "./observability-ledger.css?raw";
import {
  domain,
  hostMeasures,
  chartCaps,
  measures,
  resourcePoints,
  samples,
} from "./chart-data";
import { parseFleet } from "./data";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture);
describe("D3 data semantics", () => {
  it("does not substitute nulls with zero or mix capacity with utilization", () => {
    expect(samples(fleet.assets, hostMeasures[0])).toHaveLength(5);
    expect(samples(fleet.assets, hostMeasures[1])[0].value).toBe(38);
    expect(resourcePoints(fleet.assets)).toHaveLength(13);
  });
  it("keeps label sets separate and preserves duplicate explicit samples", () => {
    const a = structuredClone(fleet.assets[0]);
    a.metrics = [
      { name: "custom", labels: 'queue="a"', value: 0 },
      { name: "custom", labels: 'queue="b"', value: -3 },
      { name: "custom", labels: 'queue="a"', value: 4 },
    ];
    const options = measures([a]).filter((m) => m.name === "custom");
    expect(options).toHaveLength(2);
    expect(
      samples(
        [a],
        options.find((m) => m.labels === 'queue="a"')!,
      ).map((p) => p.value),
    ).toEqual([0, 4]);
  });
  it("includes a zero origin for signed and all-zero scales", () => {
    expect(domain([-4, 2])).toEqual([-4, 2]);
    expect(domain([-4, -2])).toEqual([-4, 0]);
    expect(domain([0, 0])).toEqual([0, 1]);
    expect(domain([])).toEqual([0, 1]);
  });
  it("treats a metric label set as an exact identity", () => {
    const a = structuredClone(fleet.assets[0]);
    a.metrics = [
      { name: "requests_total", labels: 'instance="a"', value: 4 },
      { name: "requests_total", labels: 'instance="b"', value: 9 },
    ];
    const options = measures([a]).filter((m) => m.name === "requests_total");
    expect(options.map((m) => m.labels)).toEqual([
      'instance="a"',
      'instance="b"',
    ]);
    expect(samples([a], options[0]).map((sample) => sample.value)).toEqual([4]);
    expect(samples([a], options[1]).map((sample) => sample.value)).toEqual([9]);
  });
  it("keeps plotted caps explicit without discarding available samples", async () => {
    const expanded = Array.from({ length: chartCaps.samples + 3 }, (_, i) => {
      const asset = structuredClone(fleet.assets[0]);
      asset.asset.id = `sample-${i}`;
      asset.asset.name = `sample-${i}`;
      return asset;
    });
    render(<ObservabilityCharts assets={expanded} now={fleet.served_at} />);
    expect(screen.getByText(/20 plotted · 23 supplied samples/)).toBeVisible();
    const details = screen
      .getByText(/20 plotted · 23 supplied samples/)
      .closest("details")!;
    details.setAttribute("open", "");
    expect(
      within(details).getByText(
        /3 supplied sample\(s\) omitted by the plotting cap/,
      ),
    ).toBeVisible();
  });
  it("does not transition chart geometry", () => {
    expect(chartStyles).not.toMatch(
      /transition(?:-property)?\s*:[^;}]*?(?:^|,)\s*(?:x|y|width|height|r)\b/m,
    );
  });
});
describe("interactive D3 charts", () => {
  it("selects a bar with keyboard and provides a source link and timestamp", () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    const chart = screen.getByRole("group", {
        name: "Host CPU utilization comparison chart",
      }),
      bar = within(chart).getByRole("button", { name: "atlas-bm-02: 67.2 %" });
    fireEvent.keyDown(bar, { key: "Enter" });
    expect(bar).toHaveAttribute("aria-pressed", "true");
    expect(
      screen.getByRole("link", { name: "Inspect source" }),
    ).toHaveAttribute("href", "#assets/atlas-bm-02/observability");
    expect(screen.getByRole("status")).toHaveTextContent(
      "2026-09-29 09:59:47 UTC",
    );
  });
  it("shows plotted and available counts and opens a mark with touch-style click", () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    expect(screen.getByText(/5 plotted · 5 supplied samples/)).toBeVisible();
    const chart = screen.getByRole("group", {
      name: "Host CPU utilization comparison chart",
    });
    const mark = within(chart).getByRole("button", {
      name: "nebula-vm-02: 41.3 %, stale",
    });
    fireEvent.click(mark, { detail: 1 });
    expect(mark).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("status")).toHaveTextContent(
      "Stale collection · 2026-09-29 09:51:54 UTC",
    );
  });
  it("filters stale data across charts and changes metric units", async () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    const user = userEvent.setup();
    await user.click(screen.getByLabelText("Include stale sources"));
    const chart = screen.getByRole("group", {
      name: "Host CPU utilization comparison chart",
    });
    expect(within(chart).getAllByRole("button")).toHaveLength(4);
    await selectOption(screen.getByLabelText("Chart metric"), "memory");
    const memory = screen.getByRole("group", {
      name: "Host memory used comparison chart",
    });
    expect(
      within(memory).getByRole("button", { name: "atlas-bm-01: 38 GiB" }),
    ).toBeInTheDocument();
  });
  it("shows empty measurements rather than drawing nonexistent marks", async () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    await selectOption(screen.getByLabelText("Chart asset"), "orion-vm-01");
    expect(
      screen.getByText("No measured samples for this selection"),
    ).toBeVisible();
    await userEvent.click(
      screen.getByRole("button", { name: /^Process resources/ }),
    );
    expect(
      screen.getByText("No paired CPU and memory measurements"),
    ).toBeVisible();
    await userEvent.click(
      screen.getByRole("button", { name: /^Events over time/ }),
    );
    expect(screen.getByText("No events match these filters")).toBeVisible();
  });
  it("filters event times and severity, then reveals the event message", async () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /^Events over time/ }));
    await selectOption(screen.getByLabelText("Event time window"), "300");
    expect(
      within(
        screen.getByRole("group", { name: "Collected events timeline" }),
      ).getAllByRole("button"),
    ).toHaveLength(8);
    await selectOption(screen.getByLabelText("Event severity"), "warning");
    const marks = within(
      screen.getByRole("group", { name: "Collected events timeline" }),
    ).getAllByRole("button");
    expect(marks).toHaveLength(1);
    fireEvent.pointerEnter(marks[0]);
    expect(screen.getByRole("status")).toHaveTextContent(
      "Generation 8 awaiting readiness",
    );
  });
  it("discloses event timestamps separately from collection provenance", async () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    await userEvent.click(
      screen.getByRole("button", { name: /^Events over time/ }),
    );
    const chart = screen.getByRole("group", {
      name: "Collected events timeline",
    });
    const mark = within(chart).getAllByRole("button")[0];
    fireEvent.keyDown(mark, { key: " " });
    const detail = screen.getByRole("status");
    expect(detail).toHaveTextContent("UTC");
    expect(detail).toHaveTextContent("Collected");
    expect(detail).toHaveTextContent(
      "Deterministic demo fixture / companion/model.py (synthetic)",
    );
    expect(screen.getByText(/plotted · .* matching events/)).toBeVisible();
  });
  it("groups coincident resource points without inventing coordinates", () => {
    render(<ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />);
    fireEvent.click(screen.getByRole("button", { name: /^Process resources/ }));
    const mark = within(
      screen.getByRole("group", {
        name: "Process CPU and resident memory scatterplot",
      }),
    ).getByRole("button", { name: /5 process sample\(s\), CPU 0.8%/ });
    fireEvent.focus(mark);
    expect(
      within(screen.getByRole("status")).getAllByRole("link"),
    ).toHaveLength(5);
  });
});

it("does not silently substitute CPU when a restart changes the selected metric instance", async () => {
  const metric = "local_demo_http_requests_total";
  const oldLabels = 'instance="old"',
    newLabels = 'instance="new"';
  const original = [
    {
      ...fleet.assets[0],
      metrics: [{ name: metric, labels: oldLabels, value: 900 }],
    },
  ];
  const { rerender } = render(
    <ObservabilityCharts assets={original} now={fleet.served_at} />,
  );
  selectOption(
    screen.getByRole("combobox", { name: "Chart metric" }),
    JSON.stringify([metric, oldLabels]),
  );
  const replacement = [
    {
      ...original[0],
      metrics: [{ name: metric, labels: newLabels, value: 3 }],
    },
  ];
  rerender(<ObservabilityCharts assets={replacement} now={fleet.served_at} />);
  expect(
    screen.getByText(/The selected metric and label set are no longer/),
  ).toBeVisible();
  expect(
    screen.queryByRole("group", {
      name: "Host CPU utilization comparison chart",
    }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByText("No measured samples for this selection"),
  ).toBeVisible();
  selectOption(
    screen.getByRole("combobox", { name: "Chart metric" }),
    JSON.stringify([metric, newLabels]),
  );
  expect(
    screen.queryByText(/The selected metric and label set are no longer/),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: /atlas-bm-01: 3 sample value/ }),
  ).toBeInTheDocument();
});
it("recovers explicitly when a refreshed snapshot removes the selected asset", async () => {
  const { rerender } = render(
    <ObservabilityCharts assets={fleet.assets} now={fleet.served_at} />,
  );
  await selectOption(screen.getByLabelText("Chart asset"), "atlas-bm-02");
  rerender(
    <ObservabilityCharts
      assets={fleet.assets.filter((a) => a.asset.id !== "atlas-bm-02")}
      now={fleet.served_at}
    />,
  );
  expect(screen.getByLabelText("Chart asset")).toHaveValue("atlas-bm-02");
  fireEvent.click(screen.getByLabelText("Chart asset"));
  expect(
    screen.getByRole("option", { name: "Unavailable asset: atlas-bm-02" }),
  ).toBeInTheDocument();
  expect(
    screen.getByText("The selected asset is no longer in this snapshot."),
  ).toBeVisible();
  expect(
    screen.getByText("No measured samples for this selection"),
  ).toBeVisible();
  await userEvent.click(
    screen.getByRole("button", { name: "Show all assets" }),
  );
  expect(screen.getByLabelText("Chart asset")).toHaveValue("all");
  expect(
    screen.queryByText("The selected asset is no longer in this snapshot."),
  ).not.toBeInTheDocument();
  expect(
    within(
      screen.getByRole("group", {
        name: "Host CPU utilization comparison chart",
      }),
    ).getAllByRole("button"),
  ).toHaveLength(4);
});
