import { z } from "./schema";
const text = z.string().max(256);
const id = text.min(1);
const number = z.number().finite().nonnegative();
const optional = number.nullable();
const epoch = number.max(8_640_000_000_000);
const integer = number.int().max(Number.MAX_SAFE_INTEGER);
const plugin = z.object({
  id,
  state: text,
  desired_generation: integer.nullable(),
  current_generation: integer.nullable(),
});
const process = z.object({
  id,
  name: text,
  state: text,
  started_at: text,
  pid: integer.nullable(),
  ppid: integer.nullable(),
  parent_id: id.nullable(),
  cpu_percent: optional,
  rss_bytes: optional,
  uptime_seconds: optional,
  plugin_ids: z.array(id).max(128),
  ownership: text.min(1),
});
const snapshot = z.object({
  schema_version: z.literal(1),
  collection_scope: z.enum(["faultkeep", "local-demo"]).default("faultkeep"),
  observed_at: epoch,
  source: text.min(1),
  asset: z.object({
    id,
    name: text,
    kind: z.enum(["bm", "vm", "unknown"]),
    address: text,
    zone: text,
    os: text,
    agent_version: text,
    health: text,
    cpu_count: optional,
    memory_bytes: optional,
    cpu_percent: number.max(100).nullable(),
    memory_used_bytes: optional,
    uptime_seconds: optional,
  }),
  processes: z.array(process).max(2048),
  plugins: z.array(plugin).max(2048),
  metrics: z
    .array(
      z.object({
        name: text,
        value: z.number().finite(),
        labels: z.string().max(512),
      }),
    )
    .max(4096),
  events: z
    .array(z.object({ at: epoch, level: text, message: z.string().max(1024) }))
    .max(200),
});
export const envelope = z.object({
  mode: z.enum(["demo", "snapshot"]),
  served_at: epoch,
  assets: z.array(snapshot).max(128),
  errors: z.array(z.string().max(512)).max(129),
});
export type Fleet = z.infer<typeof envelope>;
export type Asset = z.infer<typeof snapshot>;
export type Process = z.infer<typeof process>;
export type Plugin = z.infer<typeof plugin>;
export function parseFleet(raw: unknown): Fleet {
  const fleet = envelope.parse(raw);
  const unique = (ids: string[]) => new Set(ids).size === ids.length;
  if (!unique(fleet.assets.map((a) => a.asset.id)))
    throw new Error("Duplicate asset identity");
  for (const a of fleet.assets) {
    if (a.events.some((e) => e.at > a.observed_at + 60))
      throw new Error("Future event timestamp");
    if (a.observed_at > fleet.served_at + 60)
      throw new Error("Future collection timestamp");
    if (
      !unique(a.processes.map((p) => p.id)) ||
      !unique(a.plugins.map((p) => p.id))
    )
      throw new Error("Duplicate entity identity");
    const processes = new Map(a.processes.map((p) => [p.id, p]));
    const plugins = new Set(a.plugins.map((p) => p.id));
    for (const p of a.processes) {
      if (p.plugin_ids.some((id) => !plugins.has(id)))
        throw new Error("Unknown plugin relationship");
      const seen = new Set([p.id]);
      let parent = p.parent_id;
      while (parent !== null) {
        if (seen.has(parent) || !processes.has(parent))
          throw new Error("Invalid process hierarchy");
        seen.add(parent);
        parent = processes.get(parent)!.parent_id;
      }
    }
  }
  return fleet;
}
export interface DataAdapter {
  load(signal?: AbortSignal): Promise<Fleet>;
}
export const snapshotAdapter: DataAdapter = {
  async load(signal) {
    const response = await fetch("/api/snapshot", {
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(10000)])
        : AbortSignal.timeout(10000),
      headers: { Accept: "application/json" },
    });
    if (!response.ok)
      throw new Error(`Snapshot service returned HTTP ${response.status}.`);
    // Stream with a bound so a broken service cannot allocate an unbounded body.
    const reader = response.body?.getReader();
    if (!reader) throw new Error("Snapshot service returned an empty body.");
    const decoder = new TextDecoder();
    let body = "";
    let bytes = 0;
    try {
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        bytes += chunk.value.byteLength;
        if (bytes > 16 * 1024 * 1024)
          throw new Error("Snapshot response exceeds 16 MiB.");
        body += decoder.decode(chunk.value, { stream: true });
      }
      body += decoder.decode();
      return parseFleet(JSON.parse(body));
    } catch (error) {
      await reader.cancel();
      throw error;
    }
  },
};
export const isStale = (a: Asset, now: number) => now - a.observed_at > 120;
export const health = (a: Asset, now: number) =>
  isStale(a, now) ? "stale" : a.asset.health;
export const drift = (p: Plugin) =>
  p.current_generation !== null &&
  p.desired_generation !== null &&
  p.current_generation !== p.desired_generation;
export const bytes = (n: number | null) =>
  n === null
    ? "Not measured"
    : n < 1024
      ? `${n} B`
      : n < 1024 ** 2
        ? `${(n / 1024).toFixed(1)} KiB`
        : n < 1024 ** 3
          ? `${(n / 1024 ** 2).toFixed(1)} MiB`
          : `${(n / 1024 ** 3).toFixed(1)} GiB`;
export const duration = (n: number | null) =>
  n === null
    ? "Not measured"
    : n >= 86400
      ? `${Math.floor(n / 86400)}d ${Math.floor((n % 86400) / 3600)}h`
      : n >= 3600
        ? `${Math.floor(n / 3600)}h ${Math.floor((n % 3600) / 60)}m`
        : `${Math.floor(n / 60)}m ${Math.floor(n % 60)}s`;
export const timestamp = (n: number) =>
  new Date(n * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
export const percent = (n: number | null) =>
  n === null ? "Not measured" : `${n.toFixed(1)}%`;
export function processRows(a: Asset): { process: Process; depth: number }[] {
  const children = new Map<string | null, Process[]>();
  a.processes.forEach((p) =>
    children.set(p.parent_id, [...(children.get(p.parent_id) ?? []), p]),
  );
  const rows: { process: Process; depth: number }[] = [];
  const stack = (children.get(null) ?? [])
    .map((process) => ({ process, depth: 0 }))
    .reverse();
  while (stack.length) {
    const row = stack.pop()!;
    rows.push(row);
    const next = children.get(row.process.id) ?? [];
    for (let i = next.length - 1; i >= 0; i--)
      stack.push({ process: next[i], depth: row.depth + 1 });
  }
  return rows;
}
