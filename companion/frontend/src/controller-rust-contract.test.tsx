// Supply JSON captured by the Rust SQL/TLS test, never a handwritten fixture.
// This checks a captured transport boundary plus frontend rendering, not browser TLS.
import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { z } from "./schema";
import { ControllerInspection } from "./ControllerInspection";
import type { ControllerAdapter } from "./controller-data";
import {
  parseManifest,
  parseRecords,
  type InspectionTarget,
} from "./controller-inspection-data";
import { selectOption } from "./test-select";

declare const __COMPANION_PROJECTIONS__: unknown;
declare const __COMPANION_CAPTURE_MODE__: string;
const envelope = z.strictObject({
  schema_version: z.literal(1),
  request_id: z.string().min(1).max(256),
  served_at_ms: z.number().int().nonnegative().max(8_640_000_000_000_000),
  source: z.literal("authenticated_controller"),
  result: z.unknown(),
});
const fixtureSchema = z.strictObject({
  fixture_version: z.literal(1),
  platform: z.strictObject({
    manifest: envelope,
    processes: envelope,
    plugins: envelope,
  }),
  project: z.strictObject({ manifest: envelope, processes: envelope }),
  agent_platform: z
    .strictObject({
      manifest: envelope,
      processes: envelope,
      plugins: envelope,
    })
    .optional(),
});
function parseCaptureFixture(value: unknown, mode = "auto") {
  if (!["auto", "required", "legacy"].includes(mode))
    throw new Error("Unknown companion capture mode");
  const fixture = fixtureSchema.parse(value);
  if (mode !== "legacy" && !fixture.agent_platform)
    throw new Error(
      "Actual producer metadata evidence requires agent_platform",
    );
  return fixture;
}

// Structural gate fixtures only, not producer or metadata evidence.
const gateEnvelope = {
  schema_version: 1,
  request_id: "gate-test",
  served_at_ms: 1,
  source: "authenticated_controller",
  result: {},
};
const gatePlatform = {
  manifest: gateEnvelope,
  processes: gateEnvelope,
  plugins: gateEnvelope,
};
const legacyGateFixture = {
  fixture_version: 1,
  platform: gatePlatform,
  project: { manifest: gateEnvelope, processes: gateEnvelope },
};
it("requires actual-agent capture in strict integration mode", () => {
  expect(() => parseCaptureFixture(legacyGateFixture, "required")).toThrow(
    /requires agent_platform/,
  );
  expect(() => parseCaptureFixture(null, "required")).toThrow();
  expect(() => parseCaptureFixture(legacyGateFixture)).toThrow(
    /requires agent_platform/,
  );
});
it("accepts the complete actual-agent capture envelope in strict mode", () => {
  expect(
    parseCaptureFixture(
      { ...legacyGateFixture, agent_platform: gatePlatform },
      "required",
    ).agent_platform,
  ).toBeDefined();
});
it("allows missing agent evidence only with explicit legacy capture mode", () => {
  expect(
    parseCaptureFixture(legacyGateFixture, "legacy").agent_platform,
  ).toBeUndefined();
});
it("rejects malformed agent evidence and invalid capture modes", () => {
  for (const mode of ["auto", "required", "legacy"])
    expect(() =>
      parseCaptureFixture(
        { ...legacyGateFixture, agent_platform: { manifest: gateEnvelope } },
        mode,
      ),
    ).toThrow();
  expect(() => parseCaptureFixture(legacyGateFixture, "typo")).toThrow(
    /Unknown/,
  );
});

function capture() {
  const fixture = parseCaptureFixture(
    __COMPANION_PROJECTIONS__,
    __COMPANION_CAPTURE_MODE__,
  );
  for (const group of [
    fixture.platform,
    fixture.project,
    ...(fixture.agent_platform ? [fixture.agent_platform] : []),
  ])
    for (const response of Object.values(group))
      expect(
        new TextEncoder().encode(JSON.stringify(response)).byteLength,
      ).toBeLessThanOrEqual(256 * 1024);
  const platformTarget = z
    .strictObject({ kind: z.literal("platform_asset"), node_id: z.string() })
    .parse(
      z.object({ scope: z.unknown() }).parse(fixture.platform.manifest.result)
        .scope,
    );
  const projectTarget = z
    .strictObject({
      kind: z.literal("project_placement"),
      project_id: z.string(),
      placement_id: z.string(),
    })
    .parse(
      z.object({ scope: z.unknown() }).parse(fixture.project.manifest.result)
        .scope,
    );
  const platform = parseManifest(
    fixture.platform.manifest.result,
    platformTarget,
  );
  const project = parseManifest(fixture.project.manifest.result, projectTarget);
  expect(platform.availability).toBe("available");
  expect(project.availability).toBe("available");
  const processes = parseRecords(
    fixture.platform.processes.result,
    platformTarget,
    platform.observation!.id,
    "processes",
    null,
  );
  const plugins = parseRecords(
    fixture.platform.plugins.result,
    platformTarget,
    platform.observation!.id,
    "plugins",
    null,
  );
  const execution = parseRecords(
    fixture.project.processes.result,
    projectTarget,
    project.observation!.id,
    "processes",
    null,
  );
  return {
    fixture,
    platformTarget,
    projectTarget,
    platform,
    project,
    processes,
    plugins,
    execution,
  };
}

it.skipIf(
  !__COMPANION_PROJECTIONS__ && __COMPANION_CAPTURE_MODE__ !== "required",
)(
  "validates actual Rust SQL/TLS projection envelopes, exact numbers, nullable measurements and project redaction",
  () => {
    const { platform, project, processes, plugins, execution } = capture();
    expect(platform.observation?.source_kind).toBe("accepted_node_inspection");
    expect(platform.observation?.time_quality).not.toBe("trusted");
    expect(platform.subject.kind).toBe("asset");
    expect(processes.rows.length).toBeGreaterThan(0);
    expect(plugins.rows.length).toBeGreaterThan(0);
    const counters: string[] = [];
    for (const row of plugins.rows) {
      if (!("plugin_id" in row)) throw new Error("Expected plugin projection");
      counters.push(
        ...[
          row.current_generation,
          row.desired_generation,
          row.restarts_total,
          row.exits_total,
        ].filter((v): v is string => v !== null),
      );
    }
    expect(
      counters.some((v) => BigInt(v) > BigInt(Number.MAX_SAFE_INTEGER)),
    ).toBe(true);
    expect(
      processes.rows.some(
        (row) =>
          "cpu_percent" in row &&
          (row.cpu_percent !== null || row.rss_bytes !== null),
      ),
    ).toBe(true);
    expect(Object.values(platform.subject).some((v) => v === null)).toBe(true);
    expect(project.observation).toMatchObject({
      source_kind: "accepted_execution_receipt",
      collected_at_ms: null,
      time_quality: "unknown",
      collection_status: "unknown",
      reason_codes: ["not_collected"],
    });
    expect(execution.coverage).toBe("unknown");
    expect(execution.rows.length).toBeGreaterThan(0);
    for (const row of execution.rows) {
      expect(row).toMatchObject({
        state: "observed_execution",
        started_at_ms: null,
        uptime_seconds: null,
        cpu_percent: null,
        rss_bytes: null,
        ownership_kind: "accepted_placement_execution",
      });
    }
    const forbidden = new Set([
      "address",
      "zone",
      "os",
      "runtime_os",
      "pid",
      "ppid",
      "node_id",
      "node_boot_id",
      "boot_id",
      "agent_incarnation",
      "cluster_incarnation",
      "node_session_epoch",
      "session_epoch",
      "controller_epoch",
      "authority",
      "executable_entry",
      "command",
      "environment",
      "path",
      "parent_id",
      "plugin_ids",
    ]);
    function assertRedacted(value: unknown) {
      if (Array.isArray(value)) value.forEach(assertRedacted);
      else if (value && typeof value === "object")
        for (const [key, child] of Object.entries(value)) {
          expect(forbidden.has(key), `Project projection exposed ${key}`).toBe(
            false,
          );
          assertRedacted(child);
        }
    }
    assertRedacted(project);
    assertRedacted(execution.rows);
  },
);

it.skipIf(
  !__COMPANION_PROJECTIONS__ && __COMPANION_CAPTURE_MODE__ !== "required",
)(
  "renders captured Rust platform process/plugin and project execution projections",
  async () => {
    const data = capture();
    const read = vi.fn<ControllerAdapter["read"]>(async (query) => {
      if (query.kind === "platform_asset_inspection")
        return data.fixture.platform.manifest.result;
      if (query.kind === "platform_inspection_records") {
        expect(query.node_id).toBe(data.platformTarget.node_id);
        expect(query.observation_id).toBe(data.platform.observation!.id);
        if (query.section === "processes")
          return data.fixture.platform.processes.result;
        if (query.section === "plugins")
          return data.fixture.platform.plugins.result;
      }
      if (query.kind === "placement_inspection")
        return data.fixture.project.manifest.result;
      if (query.kind === "placement_inspection_records") {
        expect(query.project_id).toBe(data.projectTarget.project_id);
        expect(query.placement_id).toBe(data.projectTarget.placement_id);
        expect(query.observation_id).toBe(data.project.observation!.id);
        return data.fixture.project.processes.result;
      }
      throw new Error(`Unexpected capture replay query: ${query.kind}`);
    });
    const mount = (target: InspectionTarget) =>
      render(
        <ControllerInspection
          target={target}
          adapter={{ read }}
          token="capture-replay-only"
          onDenied={vi.fn()}
          onClose={vi.fn()}
        />,
      );
    const platform = mount(data.platformTarget);
    await screen.findByText(/Sample freshness unknown/);
    fireEvent.click(
      screen.getByRole("button", { name: "Load processes / first page" }),
    );
    const process = data.processes.rows[0];
    if (!("name" in process) || !("state" in process))
      throw new Error("Expected process row");
    const processSummary = await screen.findByText(
      `${process.name} · ${process.state}`,
      { selector: "summary" },
    );
    fireEvent.click(processSummary);
    const processDetail = within(processSummary.closest("details")!);
    expect(
      processDetail.getByText(process.id, { selector: "dd" }),
    ).toBeVisible();
    if (!("cpu_percent" in process))
      throw new Error("Expected measured process");
    for (const value of [
      process.cpu_percent,
      process.rss_bytes,
      process.uptime_seconds,
    ])
      expect(
        processDetail
          .getAllByText(value === null ? "Unavailable" : String(value), {
            selector: "dd",
          })
          .some(
            (element) =>
              element.textContent ===
              (value === null ? "Unavailable" : String(value)),
          ),
      ).toBe(true);
    selectOption(
      screen.getByRole("combobox", { name: "Inspection section" }),
      "plugins",
    );
    const plugin = data.plugins.rows[0];
    if (!("plugin_id" in plugin)) throw new Error("Expected plugin row");
    const pluginSummary = await screen.findByText(
      `${plugin.plugin_id} · ${plugin.state}`,
      { selector: "summary" },
    );
    fireEvent.click(pluginSummary);
    const pluginDetail = within(pluginSummary.closest("details")!);
    for (const value of [
      plugin.desired_generation,
      plugin.current_generation,
      plugin.restarts_total,
      plugin.exits_total,
    ])
      expect(
        pluginDetail
          .getAllByText(value ?? "Unavailable", { selector: "dd" })
          .some((element) => element.textContent === (value ?? "Unavailable")),
      ).toBe(true);
    platform.unmount();
    if (data.fixture.agent_platform) {
      const source = data.fixture.agent_platform;
      const target: InspectionTarget = {
        kind: "platform_asset",
        node_id: "probe-node",
      };
      const manifest = parseManifest(source.manifest.result, target);
      expect(manifest.subject).toMatchObject({
        address: "192.0.2.10",
        zone: "test-zone-1",
        asset_kind: "unknown",
      });
      expect("os" in manifest.subject && manifest.subject.os).toMatch(
        /^[a-z0-9_]{1,32}$/,
      );
      for (const section of ["processes", "plugins"] as const)
        parseRecords(
          source[section].result,
          target,
          manifest.observation!.id,
          section,
          null,
        );
      const agent = render(
        <ControllerInspection
          target={target}
          adapter={{ read: async () => source.manifest.result }}
          token="capture-replay-only"
          onDenied={vi.fn()}
          onClose={vi.fn()}
        />,
      );
      await screen.findByText("test-zone-1", { selector: "dd" });
      expect(screen.getByText("192.0.2.10", { selector: "dd" })).toBeVisible();
      expect(
        screen.getByText("Agent runtime OS family", { selector: "dt" }),
      ).toBeVisible();
      expect(screen.getByText(/may belong to an older session/)).toBeVisible();
      agent.unmount();
    }
    mount(data.projectTarget);
    await screen.findByText(/Sample freshness unknown/);
    fireEvent.click(
      screen.getByRole("button", { name: "Load processes / first page" }),
    );
    const execution = data.execution.rows[0];
    if (!("name" in execution)) throw new Error("Expected execution row");
    const executionSummary = await screen.findByText(
      `${execution.name} · observed_execution`,
      { selector: "summary" },
    );
    fireEvent.click(executionSummary);
    const executionDetail = within(executionSummary.closest("details")!);
    expect(
      executionDetail.getAllByText("Unavailable", { selector: "dd" }),
    ).toHaveLength(4);
    expect(
      screen.queryByText("pid", { selector: "dt" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("node id", { selector: "dt" }),
    ).not.toBeInTheDocument();
  },
);
