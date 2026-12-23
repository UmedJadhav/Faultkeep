// Contract fixtures only: these tests do not establish authenticated backend integration.
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { ControllerInspection } from "./ControllerInspection";
import ControllerApp from "./ControllerApp";
import { selectOption } from "./test-select";
import { ControllerError, type ControllerAdapter } from "./controller-data";
import {
  freshness,
  parseManifest,
  parseRecords,
  uint64,
  recordsQuery,
  type InspectionTarget,
} from "./controller-inspection-data";
const target: InspectionTarget = {
  kind: "project_placement",
  project_id: "project-a",
  placement_id: "placement-a",
};
const manifest = {
  inspection_version: 1,
  scope: target,
  availability: "available",
  reason: null,
  observation: {
    id: "obs-1",
    source_kind: "accepted_execution_receipt",
    collected_at_ms: null,
    reported_at_ms: 1791110000000,
    time_quality: "unknown",
    authority_status: "current",
    collection_status: "unknown",
    reason_codes: ["not_collected"],
  },
  subject: {
    kind: "placement",
    id: "placement-a",
    service_id: "service-a",
    desired_revision_id: "revision-a",
    observed_revision_id: "revision-a",
    desired_placement_generation: "18446744073709551615",
    observed_placement_generation: "18446744073709551615",
    reported_state: "ready",
  },
  sections: {
    processes: {
      availability: "available",
      coverage: "unknown",
      reason: null,
    },
  },
};
const row = {
  id: "process-a",
  name: "Owned execution",
  state: "observed_execution",
  started_at_ms: null,
  uptime_seconds: null,
  cpu_percent: null,
  rss_bytes: null,
  ownership_kind: "accepted_placement_execution",
  evidence: {
    revision_id: "revision-a",
    placement_generation: "18446744073709551615",
    archive_sha256: "a".repeat(64),
    executable_sha256: "b".repeat(64),
  },
};
const page = {
  inspection_version: 1,
  scope: target,
  observation_id: "obs-1",
  section: "processes",
  authority_status: "current",
  coverage: "unknown",
  rows: [row],
  next: null,
  partial: false,
};
const parse = (v: unknown, after: string | null = null) =>
  parseRecords(v, target, "obs-1", "processes", after);

it("matches project receipt projection with opaque references and unknown collection coverage", () => {
  const observationId = `execution-${"c".repeat(64)}`;
  const projected = parseManifest(
    {
      ...manifest,
      observation: {
        ...manifest.observation,
        id: observationId,
        authority_status: "superseded",
      },
    },
    target,
  );
  expect(projected.observation).toMatchObject({
    collection_status: "unknown",
    reason_codes: ["not_collected"],
    collected_at_ms: null,
  });
  const records = parseRecords(
    {
      ...page,
      observation_id: observationId,
      rows: [{ ...row, id: `process-${"d".repeat(64)}` }],
    },
    target,
    observationId,
    "processes",
    null,
  );
  expect(records.coverage).toBe("unknown");
  expect(records.rows[0]).toMatchObject({
    state: "observed_execution",
    started_at_ms: null,
    uptime_seconds: null,
    cpu_percent: null,
    rss_bytes: null,
  });
  expect(
    parseManifest(
      {
        ...manifest,
        availability: "unavailable",
        reason: "no_execution_receipt",
        observation: null,
        subject: {
          ...manifest.subject,
          observed_revision_id: null,
          observed_placement_generation: null,
          reported_state: null,
        },
        sections: {
          processes: {
            availability: "unavailable",
            coverage: "unknown",
            reason: "no_execution_receipt",
          },
        },
      },
      target,
    ).availability,
  ).toBe("unavailable");
  expect(() =>
    parseRecords(
      { ...page, observation_id: observationId },
      target,
      `execution-${"e".repeat(64)}`,
      "processes",
      null,
    ),
  ).toThrow();
});

// Mirrors companion_inspection.rs projection; not a captured transport response.
const platformTarget = { kind: "platform_asset", node_id: "node-a" } as const;
const platformManifest = {
  inspection_version: 1,
  scope: platformTarget,
  availability: "available",
  reason: null,
  observation: {
    id: "obs-1",
    source_kind: "accepted_node_inspection",
    collected_at_ms: 100,
    reported_at_ms: 200,
    time_quality: "unknown",
    authority_status: "superseded",
    collection_status: "partial",
    reason_codes: ["clock_untrusted", "sampling_incomplete"],
    sample_sequence: "18446744073709551615",
    authority: {
      cluster_incarnation: "cluster-a",
      node_boot_id: "boot-a",
      agent_incarnation: "agent-a",
      node_session_epoch: "1",
      controller_epoch: "2",
    },
  },
  subject: {
    kind: "asset",
    id: "node-a",
    name: "node-a",
    asset_kind: "bm",
    health: "unknown",
    address: null,
    zone: null,
    os: null,
    agent_version: null,
    node_state: "suspect",
    cpu_count: null,
    cpu_percent: null,
    memory_bytes: "18446744073709551615",
    memory_used_bytes: null,
    uptime_seconds: null,
  },
  sections: {
    processes: { availability: "available", coverage: "partial", reason: null },
    plugins: { availability: "available", coverage: "partial", reason: null },
    metrics: {
      availability: "unavailable",
      coverage: "unknown",
      reason: "not_collected",
    },
    events: {
      availability: "unavailable",
      coverage: "unknown",
      reason: "not_collected",
    },
  },
};
it("matches the reviewed Rust platform manifest without treating acceptance as fresh collection", () => {
  const result = parseManifest(platformManifest, platformTarget);
  expect(result.subject).toMatchObject({
    health: "unknown",
    cpu_percent: null,
    memory_bytes: "18446744073709551615",
  });
  expect(result.observation).toMatchObject({
    authority_status: "superseded",
    sample_sequence: "18446744073709551615",
  });
  expect(freshness(result, 201)).toBe("Sample freshness unknown");
  expect(
    parseManifest(
      {
        ...platformManifest,
        availability: "unavailable",
        reason: "not_published",
        observation: null,
      },
      platformTarget,
    ).observation,
  ).toBeNull();
});
it.each(["bm", "vm", "unknown"])(
  "renders operator-declared %s without inferring health or classification",
  async (kind) => {
    render(
      <ControllerInspection
        target={platformTarget}
        adapter={{
          read: async () => ({
            ...platformManifest,
            subject: { ...platformManifest.subject, asset_kind: kind },
          }),
        }}
        token="test"
        onDenied={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const label = await screen.findByText("Operator-declared asset kind", {
      selector: "dt",
    });
    expect(
      within(label.parentElement!).getByText(kind, { selector: "dd" }),
    ).toBeVisible();
    const health = screen.getByText("health", { selector: "dt" });
    expect(within(health.parentElement!).getByText("unknown")).toBeVisible();
  },
);
it("rejects observation provenance that contradicts the inspection scope", () => {
  expect(() =>
    parseManifest(
      {
        ...manifest,
        observation: {
          ...manifest.observation,
          source_kind: "accepted_node_inspection",
        },
      },
      target,
    ),
  ).toThrow();
  expect(() =>
    parseManifest(
      {
        ...platformManifest,
        observation: {
          ...platformManifest.observation,
          source_kind: "accepted_execution_receipt",
        },
      },
      platformTarget,
    ),
  ).toThrow();
});
it("enforces UTF-8 display and event bounds while preserving valid Unicode", () => {
  expect(
    parse({ ...page, rows: [{ ...row, name: "é".repeat(128) }] }).rows,
  ).toHaveLength(1);
  expect(() =>
    parse({ ...page, rows: [{ ...row, name: "é".repeat(129) }] }),
  ).toThrow();
  const event = {
    id: "event-a",
    at_ms: null,
    level: "info",
    code: "test",
    message: "é".repeat(512),
  };
  const events = {
    ...page,
    scope: platformTarget,
    section: "events",
    rows: [event],
  };
  expect(
    parseRecords(events, platformTarget, "obs-1", "events", null).rows,
  ).toHaveLength(1);
  expect(() =>
    parseRecords(
      { ...events, rows: [{ ...event, message: "é".repeat(513) }] },
      platformTarget,
      "obs-1",
      "events",
      null,
    ),
  ).toThrow();
});
it("rejects oversized encoded rows even when individual fields and relationship counts fit", () => {
  const process = {
    id: "process-a",
    name: "a".repeat(256),
    state: "observed_execution",
    started_at_ms: null,
    uptime_seconds: null,
    cpu_percent: null,
    rss_bytes: null,
    ownership_kind: "retained_supervisor_child",
    pid: 1,
    ppid: null,
    parent_id: null,
    launch_generation: "1",
    plugin_ids: Array.from(
      { length: 32 },
      (_, i) => `${String(i).padStart(2, "0")}${"a".repeat(254)}`,
    ),
  };
  expect(() =>
    parseRecords(
      { ...page, scope: platformTarget, rows: [process] },
      platformTarget,
      "obs-1",
      "processes",
      null,
    ),
  ).toThrow(/8 KiB/);
  expect(
    parseRecords(
      {
        ...page,
        scope: platformTarget,
        rows: [{ ...process, plugin_ids: process.plugin_ids.slice(0, 20) }],
      },
      platformTarget,
      "obs-1",
      "processes",
      null,
    ).rows,
  ).toHaveLength(1);
});
it("renders uncollected platform sections without issuing unsupported queries", async () => {
  const read = vi
    .fn<ControllerAdapter["read"]>()
    .mockResolvedValue(platformManifest);
  render(
    <ControllerInspection
      target={platformTarget}
      adapter={{ read }}
      token="test"
      onDenied={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  await screen.findByText(/Sample freshness unknown/);
  expect(screen.getByText("superseded authority · partial collection")).toBeVisible();
  expect(screen.getByText("Evidence source", { selector: "dt" })).toBeVisible();
  expect(screen.getByText("Collected at", { selector: "dt" }).parentElement?.querySelector("dd")).toHaveTextContent("1970-01-01T00:00:00.100Z");
  expect(screen.getByText("Accepted by controller", { selector: "dt" })).toBeVisible();
  expect(screen.getByText(/not measurement time/)).toBeVisible();
  expect(screen.getByText(/metrics: unavailable.*not collected/)).toBeVisible();
  fireEvent.click(screen.getByRole("combobox", { name: "Inspection section" }));
  expect(screen.getByRole("option", { name: "metrics" })).toHaveAttribute(
    "aria-disabled",
    "true",
  );
  expect(screen.getByRole("option", { name: "events" })).toHaveAttribute(
    "aria-disabled",
    "true",
  );
  expect(read).toHaveBeenCalledTimes(1);
});

it.each([false, true])(
  "gates inspection entry points on advertised capability: %s",
  async (capable) => {
    const read = vi.fn<ControllerAdapter["read"]>(async (q) => {
      if (q.kind === "session")
        return {
          actor: "alice",
          platform_admin: false,
          ...(capable ? { inspection_version: 1 } : {}),
        };
      if (q.kind === "projects")
        return {
          rows: [{ id: "project-a", name: "Project A" }],
          next: null,
          partial: false,
        };
      if (q.kind === "placements")
        return {
          rows: [
            {
              id: "placement-a",
              service_id: "service-a",
              revision_id: "revision-a",
              replica_ordinal: 0,
              generation: "1",
            },
          ],
          next: null,
          partial: false,
        };
      if (q.kind === "placement_inspection") return manifest;
      return { rows: [], next: null, partial: false };
    });
    render(<ControllerApp adapter={{ read }} />);
    fireEvent.change(screen.getByLabelText("Access token"), {
      target: { value: "test" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    await screen.findByText("alice");
    selectOption(
      screen.getByLabelText("Inspection scope"),
      "project:project-a",
    );
    await screen.findByText("placement-a");
    if (capable) {
      fireEvent.click(screen.getByRole("button", { name: "placement-a" }));
      await screen.findByText(/Sample freshness unknown/);
      fireEvent.click(screen.getByRole("button", { name: "Close inspection" }));
      expect(screen.getByRole("button", { name: "placement-a" })).toHaveFocus();
      fireEvent.click(screen.getByRole("button", { name: "placement-a" }));
      await screen.findByText(/Sample freshness unknown/);
      fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
      expect(
        screen.queryByLabelText("Inspection details"),
      ).not.toBeInTheDocument();
    } else {
      expect(
        screen.queryByRole("button", { name: "placement-a" }),
      ).not.toBeInTheDocument();
      expect(screen.getByText(/workspace shows metadata only/)).toBeVisible();
      expect(
        read.mock.calls.some(([q]) => q.kind === "placement_inspection"),
      ).toBe(false);
    }
  },
);

it("accepts platform multicore CPU and counters without exposing them in a project schema", () => {
  const platform = { kind: "platform_asset", node_id: "node-a" } as const;
  const process = {
    id: "launch-a",
    name: "plugin-a",
    state: "observed",
    started_at_ms: null,
    uptime_seconds: 12,
    cpu_percent: 225.5,
    rss_bytes: "9007199254740993",
    pid: 42,
    ppid: null,
    parent_id: null,
    plugin_ids: ["plugin-a"],
    launch_generation: "7",
    ownership_kind: "retained_supervisor_child",
  };
  const result = { ...page, scope: platform, rows: [process] };
  expect(
    parseRecords(result, platform, "obs-1", "processes", null).rows[0],
  ).toMatchObject({ cpu_percent: 225.5, rss_bytes: "9007199254740993" });
  expect(() =>
    parseRecords(
      { ...result, rows: [{ ...process, cpu_percent: Infinity }] },
      platform,
      "obs-1",
      "processes",
      null,
    ),
  ).toThrow();
  expect(() =>
    parseRecords(
      { ...result, rows: Array.from({ length: 101 }, () => process) },
      platform,
      "obs-1",
      "processes",
      null,
    ),
  ).toThrow();
  const plugin = {
    id: "plugin-a",
    plugin_id: "plugin-a",
    state: "ready",
    desired_generation: "7",
    current_generation: "7",
    restarts_total: "9007199254740993",
    exits_total: null,
  };
  expect(
    parseRecords(
      { ...result, section: "plugins", rows: [plugin] },
      platform,
      "obs-1",
      "plugins",
      null,
    ).rows[0],
  ).toEqual(plugin);
});
it("preserves exact uint64 and missing resource measurements in receipt evidence", () => {
  expect(uint64.parse("18446744073709551615")).toBe("18446744073709551615");
  expect(uint64.safeParse("18446744073709551616").success).toBe(false);
  expect(uint64.safeParse("01").success).toBe(false);
  expect(parse(page).rows[0]).toMatchObject({
    cpu_percent: null,
    rss_bytes: null,
  });
  expect(freshness(parseManifest(manifest, target))).toBe(
    "Sample freshness unknown",
  );
});
it("rejects cross-scope, cross-observation, extra host fields and non-progressing pages", () => {
  expect(() =>
    parseManifest(
      { ...manifest, scope: { ...target, project_id: "foreign" } },
      target,
    ),
  ).toThrow();
  expect(() => parse({ ...page, observation_id: "obs-2" })).toThrow();
  for (const field of [
    "pid",
    "ppid",
    "node_id",
    "address",
    "os",
    "runtime_os",
    "zone",
    "plugin_ids",
  ])
    expect(() =>
      parse({ ...page, rows: [{ ...row, [field]: "private" }] }),
    ).toThrow();
  expect(() => parse({ ...page, rows: [row, row] })).toThrow();
  expect(() => parse(page, row.id)).toThrow();
  expect(() => parse({ ...page, partial: true })).toThrow();
  expect(() => recordsQuery(target, "obs-1", "plugins", null)).toThrow();
});
it("distinguishes stale, skewed and future collection times", () => {
  const value = parseManifest(manifest, target);
  value.observation!.time_quality = "trusted";
  value.observation!.collected_at_ms = 1000;
  expect(freshness(value, 122000)).toBe("Stale sample");
  expect(freshness(value, 2000)).toBe("Recent sample");
  expect(freshness(value, 0)).toBe("Sample freshness unknown");
  value.observation!.time_quality = "skewed";
  expect(freshness(value, 2000)).toBe("Sample freshness unknown");
});
it("loads records only on demand, expires pinned pages and refreshes without mixing observations", async () => {
  const read = vi
    .fn<ControllerAdapter["read"]>()
    .mockResolvedValueOnce(manifest)
    .mockResolvedValueOnce({ ...page, partial: true, next: row.id })
    .mockRejectedValueOnce(
      new ControllerError("expired", "Observation expired"),
    )
    .mockResolvedValueOnce({
      ...manifest,
      observation: { ...manifest.observation, id: "obs-2" },
    });
  render(
    <ControllerInspection
      target={target}
      adapter={{ read }}
      token="test"
      onDenied={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  await screen.findByText(/Sample freshness unknown/);
  expect(read).toHaveBeenCalledTimes(1);
  fireEvent.click(
    screen.getByRole("button", { name: "Load processes / first page" }),
  );
  await screen.findByText(/Owned execution/, { selector: "summary" });
  expect(read.mock.calls[1][0]).toMatchObject({
    observation_id: "obs-1",
    limit: 100,
  });
  fireEvent.click(screen.getByRole("button", { name: "Next processes" }));
  await screen.findByRole("alert");
  expect(screen.getByRole("alert")).toHaveFocus();
  expect(screen.getByRole("button", { name: "Next processes" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Refresh inspection" }));
  await waitFor(() =>
    expect(
      screen.queryByText(/Owned execution/, { selector: "summary" }),
    ).not.toBeInTheDocument(),
  );
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: "Load processes / first page" }),
    ).toBeEnabled(),
  );
});
it("moves keyboard focus to replacement page results when the final next button becomes disabled", async () => {
  const read = vi
    .fn<ControllerAdapter["read"]>()
    .mockResolvedValueOnce(manifest)
    .mockResolvedValueOnce({ ...page, partial: true, next: row.id })
    .mockResolvedValueOnce({
      ...page,
      rows: [{ ...row, id: "process-b", name: "Second execution" }],
    });
  render(
    <ControllerInspection
      target={target}
      adapter={{ read }}
      token="test"
      onDenied={vi.fn()}
      onClose={vi.fn()}
    />,
  );
  await screen.findByText(/Sample freshness unknown/);
  const user = userEvent.setup();
  screen.getByRole("button", { name: "Load processes / first page" }).focus();
  await user.keyboard("{Enter}");
  await waitFor(() =>
    expect(
      screen.getByText(/processes on this page/, { selector: "[role='status']" }),
    ).toHaveFocus(),
  );
  screen.getByRole("button", { name: "Next processes" }).focus();
  await user.keyboard("{Enter}");
  await screen.findByText(/Second execution/, { selector: "summary" });
  expect(screen.getByText(/processes on this page/, { selector: "[role='status']" })).toHaveFocus();
  expect(screen.getByText(/processes on this page/, { selector: "[role='status']" })).toHaveTextContent(
    "Earlier records are not shown",
  );
  expect(
    screen.queryByText(/Owned execution/, { selector: "summary" }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Next processes" })).toBeDisabled();
  expect(read.mock.calls[2][0]).toMatchObject({
    observation_id: "obs-1",
    after: "process-a",
    limit: 100,
  });
});
it("aborts on unmount and clears evidence on credential denial", async () => {
  const denied = vi.fn();
  const read = vi
    .fn<ControllerAdapter["read"]>()
    .mockResolvedValueOnce(manifest)
    .mockResolvedValueOnce({ ...page, partial: true, next: row.id })
    .mockRejectedValueOnce(new ControllerError("denied", "Revoked"));
  const ui = render(
    <ControllerInspection
      target={target}
      adapter={{ read }}
      token="test"
      onDenied={denied}
      onClose={vi.fn()}
    />,
  );
  await screen.findByText(/Sample freshness unknown/);
  fireEvent.click(
    screen.getByRole("button", { name: "Load processes / first page" }),
  );
  await screen.findByText(/Owned execution/, { selector: "summary" });
  fireEvent.click(screen.getByRole("button", { name: "Next processes" }));
  await waitFor(() => expect(denied).toHaveBeenCalledTimes(1));
  expect(
    screen.queryByText(/Sample freshness unknown/),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByText(/Owned execution/, { selector: "summary" }),
  ).not.toBeInTheDocument();
  ui.unmount();
  expect(read.mock.calls[2][2].aborted).toBe(true);
});
