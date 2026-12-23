import { z } from "./schema";
import { ControllerError, parseControllerPage } from "./controller-data";

const id = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9_.:-]+$/);
const encodedBytes = (value: string) =>
  new TextEncoder().encode(value).byteLength;
const boundedText = (bytes: number) =>
  z
    .string()
    .max(bytes)
    .refine(
      (value) => encodedBytes(value) <= bytes,
      `Text exceeds ${bytes} UTF-8 bytes`,
    );
const text = boundedText(256);
const code = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9_]+$/);
export const uint64 = z
  .string()
  .regex(/^(0|[1-9][0-9]{0,19})$/)
  .refine(
    (v) => v.length < 20 || (v.length === 20 && v <= "18446744073709551615"),
  );
const measurement = z.number().finite().nonnegative().nullable();
const time = z
  .number()
  .int()
  .nonnegative()
  .max(8_640_000_000_000_000)
  .nullable();
const coverage = z.enum(["complete", "partial", "unknown"]);
const authority = z.enum(["current", "superseded", "unknown"]);
export const sectionNames = [
  "processes",
  "plugins",
  "metrics",
  "events",
] as const;
export type InspectionSection = (typeof sectionNames)[number];
export type InspectionTarget =
  | { kind: "project_placement"; project_id: string; placement_id: string }
  | { kind: "platform_asset"; node_id: string };
export type InspectionQuery =
  | { kind: "placement_inspection"; project_id: string; placement_id: string }
  | { kind: "platform_asset_inspection"; node_id: string }
  | {
      kind: "placement_inspection_records";
      project_id: string;
      placement_id: string;
      observation_id: string;
      section: "processes";
      after: string | null;
      limit: number;
    }
  | {
      kind: "platform_inspection_records";
      node_id: string;
      observation_id: string;
      section: InspectionSection;
      after: string | null;
      limit: number;
    };
const projectScope = z.strictObject({
  kind: z.literal("project_placement"),
  project_id: id,
  placement_id: id,
});
const platformScope = z.strictObject({
  kind: z.literal("platform_asset"),
  node_id: id,
});
const scope = z.discriminatedUnion("kind", [projectScope, platformScope]);
const section = z.strictObject({
  availability: z.enum(["available", "unavailable"]),
  coverage,
  reason: code.nullable(),
});
const observationFields = {
  id,
  source_kind: z.enum([
    "accepted_execution_receipt",
    "accepted_node_inspection",
  ]),
  collected_at_ms: time,
  reported_at_ms: time,
  time_quality: z.enum(["trusted", "skewed", "unknown"]),
  authority_status: authority,
  collection_status: coverage,
  reason_codes: z.array(code).max(32),
};
const projectObservation = z.strictObject(observationFields);
const platformObservation = z.strictObject({
  ...observationFields,
  sample_sequence: uint64,
  authority: z.strictObject({
    cluster_incarnation: id,
    node_boot_id: id,
    agent_incarnation: id,
    node_session_epoch: uint64,
    controller_epoch: uint64,
  }),
});
const placement = z.strictObject({
  kind: z.literal("placement"),
  id,
  service_id: id,
  desired_revision_id: id,
  observed_revision_id: id.nullable(),
  desired_placement_generation: uint64,
  observed_placement_generation: uint64.nullable(),
  reported_state: code.nullable(),
});
const asset = z.strictObject({
  kind: z.literal("asset"),
  id,
  name: text.nullable(),
  asset_kind: z.enum(["bm", "vm", "unknown"]),
  health: code,
  address: text.nullable(),
  zone: text.nullable(),
  os: text.nullable(),
  agent_version: text.nullable(),
  cpu_count: z.number().int().positive().safe().nullable(),
  cpu_percent: z.number().finite().min(0).max(100).nullable(),
  memory_bytes: uint64.nullable(),
  memory_used_bytes: uint64.nullable(),
  uptime_seconds: measurement,
  node_state: code.optional(),
});
const common = {
  inspection_version: z.literal(1),
  availability: z.enum(["available", "unavailable"]),
  reason: code.nullable(),
};
export const manifestSchema = z
  .union([
    z.strictObject({
      ...common,
      scope: projectScope,
      observation: projectObservation.nullable(),
      subject: placement,
      sections: z.strictObject({ processes: section }),
    }),
    z.strictObject({
      ...common,
      scope: platformScope,
      observation: platformObservation.nullable(),
      subject: asset,
      sections: z.strictObject({
        processes: section,
        plugins: section,
        metrics: section,
        events: section,
      }),
    }),
  ])
  .superRefine((v, ctx) => {
    if (
      v.observation &&
      v.observation.source_kind !==
        (v.scope.kind === "platform_asset"
          ? "accepted_node_inspection"
          : "accepted_execution_receipt")
    )
      ctx.addIssue({
        code: "custom",
        message: "Observation source does not match scope",
      });
    if (
      (v.availability === "available") !== (v.observation !== null) ||
      (v.availability === "available" ? v.reason !== null : v.reason === null)
    )
      ctx.addIssue({
        code: "custom",
        message: "Inconsistent observation availability",
      });
    if (
      v.subject.id !==
      (v.scope.kind === "platform_asset"
        ? v.scope.node_id
        : v.scope.placement_id)
    )
      ctx.addIssue({ code: "custom", message: "Mismatched subject" });
  });
export type InspectionManifest = z.infer<typeof manifestSchema>;
const processFields = {
  id,
  name: text,
  state: code,
  started_at_ms: time,
  uptime_seconds: measurement,
  cpu_percent: measurement,
  rss_bytes: uint64.nullable(),
};
export const projectProcessSchema = z.strictObject({
  ...processFields,
  ownership_kind: z.literal("accepted_placement_execution"),
  evidence: z.strictObject({
    revision_id: id,
    placement_generation: uint64,
    archive_sha256: z.string().regex(/^[a-f0-9]{64}$/),
    executable_sha256: z.string().regex(/^[a-f0-9]{64}$/),
  }),
});
export const platformProcessSchema = z.strictObject({
  ...processFields,
  ownership_kind: z.literal("retained_supervisor_child"),
  pid: z.number().int().positive().max(4294967295),
  ppid: z.number().int().nonnegative().max(4294967295).nullable(),
  parent_id: id.nullable(),
  plugin_ids: z.array(id).max(32),
  launch_generation: uint64.nullable(),
});
export const pluginSchema = z.strictObject({
  id,
  plugin_id: id,
  state: code,
  desired_generation: uint64.nullable(),
  current_generation: uint64.nullable(),
  restarts_total: uint64.nullable(),
  exits_total: uint64.nullable(),
});
const metricSchema = z.strictObject({
  id,
  name: text,
  value: z.number().finite().nullable(),
  unit: text.nullable(),
  labels: z
    .record(text, text)
    .refine(
      (v) =>
        Object.keys(v).length <= 16 &&
        new TextEncoder().encode(JSON.stringify(v)).length <= 512,
    ),
});
const eventSchema = z.strictObject({
  id,
  at_ms: time,
  level: code,
  code,
  message: boundedText(1024),
});
export type InspectionRow =
  | z.infer<typeof projectProcessSchema>
  | z.infer<typeof platformProcessSchema>
  | z.infer<typeof pluginSchema>
  | z.infer<typeof metricSchema>
  | z.infer<typeof eventSchema>;
function assertScope(actual: InspectionTarget, expected: InspectionTarget) {
  if (
    actual.kind !== expected.kind ||
    (actual.kind === "platform_asset" && expected.kind === "platform_asset"
      ? actual.node_id !== expected.node_id
      : actual.kind === "project_placement" &&
        expected.kind === "project_placement" &&
        (actual.project_id !== expected.project_id ||
          actual.placement_id !== expected.placement_id))
  )
    throw new ControllerError(
      "invalid",
      "Inspection scope did not match the request.",
    );
}
export function parseManifest(value: unknown, target: InspectionTarget) {
  const result = manifestSchema.parse(value);
  assertScope(result.scope, target);
  return result;
}
export function manifestQuery(target: InspectionTarget): InspectionQuery {
  return target.kind === "platform_asset"
    ? { kind: "platform_asset_inspection", node_id: target.node_id }
    : {
        kind: "placement_inspection",
        project_id: target.project_id,
        placement_id: target.placement_id,
      };
}
export function recordsQuery(
  target: InspectionTarget,
  observation_id: string,
  section: InspectionSection,
  after: string | null,
): InspectionQuery {
  if (target.kind === "platform_asset")
    return {
      kind: "platform_inspection_records",
      node_id: target.node_id,
      observation_id,
      section,
      after,
      limit: 100,
    };
  if (section !== "processes")
    throw new ControllerError(
      "invalid",
      "Project inspection supports owned process evidence only.",
    );
  return {
    kind: "placement_inspection_records",
    project_id: target.project_id,
    placement_id: target.placement_id,
    observation_id,
    section,
    after,
    limit: 100,
  };
}
export function parseRecords(
  value: unknown,
  target: InspectionTarget,
  observation_id: string,
  selected: InspectionSection,
  after: string | null,
) {
  const rowSchema =
    selected === "processes"
      ? target.kind === "platform_asset"
        ? platformProcessSchema
        : projectProcessSchema
      : selected === "plugins"
        ? pluginSchema
        : selected === "metrics"
          ? metricSchema
          : eventSchema;
  const result = z
    .strictObject({
      inspection_version: z.literal(1),
      scope,
      observation_id: id,
      section: z.enum(sectionNames),
      authority_status: authority,
      coverage,
      rows: z
        .array(rowSchema)
        .max(100)
        .refine(
          (rows) =>
            rows.every((row) => encodedBytes(JSON.stringify(row)) <= 8 * 1024),
          "Inspection row exceeds 8 KiB",
        ),
      next: id.nullable(),
      partial: z.boolean(),
    })
    .parse(value);
  assertScope(result.scope, target);
  if (
    result.observation_id !== observation_id ||
    result.section !== selected ||
    (target.kind === "project_placement" && selected !== "processes")
  )
    throw new ControllerError(
      "invalid",
      "Inspection records did not match the selected observation.",
    );
  const page = parseControllerPage(z.custom<InspectionRow>(), result, after);
  return {
    ...page,
    authority_status: result.authority_status,
    coverage: result.coverage,
  };
}
export type InspectionPage = ReturnType<typeof parseRecords>;
export function freshness(manifest: InspectionManifest, now = Date.now()) {
  const o = manifest.observation;
  if (
    !o ||
    o.time_quality !== "trusted" ||
    o.collected_at_ms === null ||
    o.collected_at_ms > now
  )
    return "Sample freshness unknown";
  return now - o.collected_at_ms > 120000 ? "Stale sample" : "Recent sample";
}
