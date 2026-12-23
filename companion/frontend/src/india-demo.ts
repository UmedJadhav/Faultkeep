import type { Asset, Fleet } from "./data";
import { isStale } from "./data";

export const indiaStages = [
  "Regional baseline",
  "Mumbai traffic surge",
  "Bengaluru takes load",
  "Chennai collection gap",
  "Rolling recovery",
  "Traffic settles",
] as const;
export const indiaOffsets = [0, 45, 105, 240, 300, 420];
export const indiaSites = [
  {
    id: "mum",
    city: "Mumbai",
    zone: "India · Mumbai · DC-01",
    rack: "M",
    x: 115,
    y: 135,
    color: "#7755ba",
  },
  {
    id: "blr",
    city: "Bengaluru",
    zone: "India · Bengaluru · DC-02",
    rack: "B",
    x: 170,
    y: 240,
    color: "#1e8d86",
  },
  {
    id: "del",
    city: "Delhi NCR",
    zone: "India · Delhi NCR · DC-03",
    rack: "D",
    x: 185,
    y: 55,
    color: "#bf8435",
  },
  {
    id: "maa",
    city: "Chennai",
    zone: "India · Chennai · DC-04",
    rack: "C",
    x: 225,
    y: 250,
    color: "#577bbe",
  },
] as const;
export const indiaNotes = [
  "Four self-hosted datacentres. Compare the ordinary differences between racks before the traffic change.",
  "A fictional checkout campaign raises Mumbai demand. CPU, queue depth and tail latency rise together; most requests still succeed.",
  "Traffic shifts toward Bengaluru. Mumbai pressure eases, while one Bengaluru memory sampler becomes unavailable. Missing is not zero.",
  "One Chennai collector stops reporting. Its entire last observation freezes while the story clock advances; last-known ready becomes stale.",
  "Collection returns. Bengaluru rolls checkout generation 11 forward, with one replica still starting. Generation agreement alone is not readiness.",
  "The rollout converges and traffic settles. Regional variance remains; counters retain accumulated work. Replay to compare the same incident deterministically.",
];

export function indiaAssetId(site: string, node = 0) {
  return `${site}-metal-${String(node + 1).padStart(2, "0")}`;
}
function point(site: number, node: number, step: number) {
  const loads = [
    [31, 87, 58, 45, 39, 33],
    [28, 38, 73, 65, 55, 36],
    [24, 29, 35, 31, 28, 25],
    [30, 33, 36, 34, 35, 31],
  ];
  // Stable fixture noise: replay stays reproducible without making regions
  // copies of one another or every signal an exact multiple of CPU.
  const noise = (salt: number) => {
    let seed =
      Math.imul(site + 1, 73856093) ^
      Math.imul(node + 1, 19349663) ^
      Math.imul(step + 1, 83492791) ^
      salt;
    seed = Math.imul(seed ^ (seed >>> 16), 0x45d9f3b);
    return ((seed ^ (seed >>> 16)) >>> 0) / 0xffffffff;
  };
  const variance = Math.round(noise(17) * 8) - 4;
  const cpu = loads[site][step] + variance;
  const rps = Math.round(
    (cpu * 34 + 90 * node) *
      (0.94 + noise(53) * 0.12) *
      (step === 4 && site === 1 && node === 0 ? 0.8 : 1),
  );
  const latency = Math.round(
    27 + cpu * 0.72 + Math.max(0, cpu - 55) * 4.2 + node * 3 + noise(97) * 8,
  );
  return {
    cpu,
    rps,
    latency,
    queue: Math.max(0, Math.round((cpu - 42) * 2.8)),
    errors: cpu > 75 ? 1.8 + node * 0.15 : cpu > 55 ? 0.45 : 0.08,
  };
}

/** Fictional, deterministic, bounded observations. Never applied to measured mode. */
export function indiaFleet(base: Fleet, requested: number): Fleet {
  if (base.mode !== "demo") return base;
  const step = Number.isFinite(requested)
    ? Math.min(5, Math.max(0, Math.floor(requested)))
    : 0;
  const start = base.served_at;
  const assets: Asset[] = indiaSites.flatMap((site, s) =>
    Array.from({ length: 3 }, (_, n) => {
      const gap = step === 3 && s === 3 && n === 0;
      const sampleStep = gap ? 2 : step;
      const p = point(s, n, sampleStep),
        id = indiaAssetId(site.id, n),
        at = start + indiaOffsets[sampleStep] - 8 - n;
      const rolling = s === 1 && n === 0 && sampleStep === 4;
      const generation = s === 1 && sampleStep >= 4 ? 11 : 10;
      const checkoutReplaced = generation === 11 && !rolling;
      const replacementAt =
        n === 0 ? indiaOffsets[5] - 20 : indiaOffsets[4] - 20;
      const memoryMissing = sampleStep === 2 && s === 1 && n === 2;
      let requests = 1_000_000 + n * 4300 + s * 7000;
      for (let t = 1; t <= sampleStep; t++)
        requests +=
          point(s, n, t - 1).rps * (indiaOffsets[t] - indiaOffsets[t - 1]);
      const processId = `synthetic:${id}:launch-1`;
      const children = ["checkout-api", "settlement-worker"].map(
        (plugin, i) => ({
          id: `${processId}:${i + 1}${i === 0 && checkoutReplaced ? ":generation-11" : ""}`,
          name: plugin,
          pid:
            5000 +
            s * 100 +
            n * 10 +
            i +
            (i === 0 && checkoutReplaced ? 1000 : 0),
          ppid: 4900 + s * 100 + n * 10,
          parent_id: processId,
          state: "running",
          started_at:
            i === 0 && checkoutReplaced
              ? `Synthetic replacement · story +${replacementAt}s`
              : "Synthetic launch · 08:30 IST",
          cpu_percent: Math.round(p.cpu * 32 * (i === 0 ? 0.62 : 0.18)),
          rss_bytes: memoryMissing
            ? null
            : Math.round((2.5 + p.cpu / 25 + i) * 1024 ** 3),
          uptime_seconds:
            i === 0 && checkoutReplaced
              ? at - start - replacementAt
              : 7200 + indiaOffsets[sampleStep],
          plugin_ids: [plugin],
          ownership: `Synthetic supervisor association · ${id} · ${i === 0 && checkoutReplaced ? "fictional replacement, generation 11" : "fictional retained launch 1"}`,
        }),
      );
      return {
        schema_version: 1,
        collection_scope: "faultkeep",
        observed_at: at,
        source: `SYNTHETIC India datacentre walkthrough · ${site.city} · stage ${sampleStep + 1}/6 · not live telemetry`,
        asset: {
          id,
          name: `${site.id}-metal-${String(n + 1).padStart(2, "0")}`,
          kind: "bm",
          address: `192.0.2.${s * 10 + n + 1}`,
          zone: site.zone,
          os: "Linux · synthetic",
          agent_version: "demo",
          health: rolling || p.cpu > 75 ? "degraded" : "ready",
          cpu_count: 32,
          memory_bytes: 128 * 1024 ** 3,
          cpu_percent: p.cpu,
          memory_used_bytes: memoryMissing
            ? null
            : Math.round((36 + p.cpu * 0.43 + n * 3) * 1024 ** 3),
          uptime_seconds: 86400 * (12 + n) + indiaOffsets[sampleStep],
        },
        plugins: [
          {
            id: "checkout-api",
            state: rolling ? "starting" : "ready",
            desired_generation: generation,
            current_generation: rolling ? 10 : generation,
          },
          {
            id: "settlement-worker",
            state: "ready",
            desired_generation: 6,
            current_generation: 6,
          },
        ],
        processes: [
          {
            id: processId,
            name: "faultkeep-agent",
            pid: 4900 + s * 100 + n * 10,
            ppid: 1,
            parent_id: null,
            state: "running",
            started_at: "Synthetic boot · 12 days ago",
            cpu_percent: 1.2 + n * 0.3,
            rss_bytes: 96 * 1024 ** 2,
            uptime_seconds: 86400 * (12 + n) + indiaOffsets[sampleStep],
            plugin_ids: [],
            ownership: "Synthetic retained supervisor process · fixture only",
          },
          ...children,
        ],
        metrics: [
          {
            name: "demo_http_requests_per_second",
            value: p.rps,
            labels: 'service="checkout"',
          },
          {
            name: "demo_http_requests_total",
            value: requests,
            labels: 'service="checkout"',
          },
          {
            name: "demo_http_latency_p95_ms",
            value: p.latency,
            labels: 'service="checkout"',
          },
          {
            name: "demo_http_error_percent",
            value: p.errors,
            labels: 'service="checkout"',
          },
          {
            name: "demo_queue_depth",
            value: p.queue,
            labels: 'queue="checkout"',
          },
          {
            name: "demo_rack_inlet_temperature_celsius",
            value: Math.round((23 + p.cpu * 0.075 + n * 0.4) * 10) / 10,
            labels: `rack="${site.rack}${n + 1}"`,
          },
        ],
        events: Array.from({ length: sampleStep + 1 }, (_, t) => ({
          at: start + indiaOffsets[t] - 8 - n,
          level:
            (t === 1 && s === 0) || (t === 4 && s === 1 && n === 0)
              ? "warning"
              : "info",
          message: `Synthetic · ${site.city} · ${indiaStages[t]}. ${t === 1 && s === 0 ? "Demand surge; queue and tail latency elevated." : t === 2 && s === 1 && n === 2 ? "Memory sample unavailable; no zero substituted." : t === 4 && s === 1 && n === 0 ? "Checkout generation 11 requested; retained replica remains on 10." : t === 5 && s === 1 && n === 0 ? "Checkout generation 11 is now ready; rollout converged." : "Bounded scenario observation recorded."}`,
        })),
      } satisfies Asset;
    }),
  );
  return {
    mode: "demo",
    served_at: start + indiaOffsets[step],
    assets,
    errors:
      step === 3
        ? [
            "Synthetic collection interruption: Chennai metal-01 retains its earlier complete observation.",
          ]
        : [],
  };
}

export function indiaHistory(
  base: Fleet,
  step: number,
  site: string,
  metric: string,
) {
  return Array.from({ length: step + 1 }, (_, i) => {
    const fleet = indiaFleet(base, i);
    const assets = fleet.assets.filter((a) =>
      a.asset.id.startsWith(site + "-"),
    );
    const observations = assets.map((asset) => ({
      asset,
      value:
        metric === "host_memory_percent"
          ? asset.asset.memory_used_bytes !== null &&
            asset.asset.memory_bytes !== null &&
            asset.asset.memory_bytes > 0
            ? (asset.asset.memory_used_bytes / asset.asset.memory_bytes) * 100
            : undefined
          : asset.metrics.find((m) => m.name === metric)?.value,
    }));
    const available = observations.filter(
      (p): p is { asset: Asset; value: number } => p.value !== undefined,
    );
    return {
      step: i,
      time: indiaOffsets[i],
      value: available.length
        ? available.reduce((sum, p) => sum + p.value, 0) / available.length
        : null,
      available: available.length,
      total: assets.length,
      stale: available.filter((p) => isStale(p.asset, fleet.served_at)).length,
      oldest_at: available.length
        ? Math.min(...available.map((p) => p.asset.observed_at))
        : null,
    };
  });
}
