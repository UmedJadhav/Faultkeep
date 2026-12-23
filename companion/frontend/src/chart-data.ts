import { extent } from "d3";
import type { Asset } from "./data";
export type Measure = {
  key: string;
  label: string;
  unit: string;
  name?: string;
  labels?: string;
};
export const chartCaps = {
  samples: 20,
  processes: 500,
  events: 100,
  lanes: 12,
} as const;
export type MetricSample = {
  id: string;
  asset: Asset;
  value: number;
  metricKey: string;
  observedAt: number;
};
export type ResourceSample = {
  asset: Asset;
  process: Asset["processes"][number];
  cpu: number;
  memory: number;
  observedAt: number;
};
export const hostMeasures: Measure[] = [
  { key: "cpu", label: "Host CPU utilization", unit: "%" },
  { key: "memory", label: "Host memory used", unit: "GiB" },
  { key: "uptime", label: "Host uptime", unit: "hours" },
];
export function measures(assets: Asset[]): Measure[] {
  const metrics = new Map<string, Measure>();
  for (const a of assets)
    for (const m of a.metrics) {
      const key = JSON.stringify([m.name, m.labels]);
      metrics.set(key, {
        key,
        label: m.name + (m.labels ? ` {${m.labels}}` : ""),
        name: m.name,
        labels: m.labels,
        unit: "sample value",
      });
    }
  return [
    ...hostMeasures,
    ...Array.from(metrics.values()).sort((a, b) =>
      a.label.localeCompare(b.label),
    ),
  ];
}
export function samples(assets: Asset[], measure: Measure): MetricSample[] {
  return assets.flatMap((a) => {
    const raw =
      measure.key === "cpu"
        ? a.asset.cpu_percent
        : measure.key === "memory"
          ? a.asset.memory_used_bytes === null
            ? null
            : a.asset.memory_used_bytes / 1024 ** 3
          : measure.key === "uptime"
            ? a.asset.uptime_seconds === null
              ? null
              : a.asset.uptime_seconds / 3600
            : undefined;
    if (raw !== undefined)
      return raw === null
        ? []
        : [
            {
              id: JSON.stringify([a.asset.id, measure.key]),
              asset: a,
              value: raw,
              metricKey: measure.key,
              observedAt: a.observed_at,
            },
          ];
    return a.metrics.flatMap((m, i) =>
      m.name === measure.name && m.labels === measure.labels
        ? [
            {
              id: JSON.stringify([a.asset.id, i]),
              asset: a,
              value: m.value,
              metricKey: measure.key,
              observedAt: a.observed_at,
            },
          ]
        : [],
    );
  });
}
export function domain(values: number[]): [number, number] {
  const [min = 0, max = 0] = extent(values);
  return min === 0 && max === 0 ? [0, 1] : [Math.min(0, min), Math.max(0, max)];
}
export function resourcePoints(assets: Asset[]): ResourceSample[] {
  return assets.flatMap((a) =>
    a.processes.flatMap((p) =>
      p.cpu_percent === null || p.rss_bytes === null
        ? []
        : [
            {
              asset: a,
              process: p,
              cpu: p.cpu_percent,
              memory: p.rss_bytes / 1024 ** 2,
              observedAt: a.observed_at,
            },
          ],
    ),
  );
}
