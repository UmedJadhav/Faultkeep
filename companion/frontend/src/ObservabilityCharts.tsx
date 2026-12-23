import { Select } from "./Select";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { format, group, scaleBand, scaleLinear, scaleUtc, utcFormat } from "d3";
import { ArrowUpRight, BarChart3 } from "lucide-react";
import type { Asset } from "./data";
import { isStale, timestamp } from "./data";
import {
  chartCaps,
  domain,
  measures,
  resourcePoints,
  samples,
} from "./chart-data";
import { Empty, Panel, Source } from "./components";
import { link } from "./navigation";
import "./observability-ledger.css";
const number = format(",.3~g");
const labelLimit = (width: number) =>
  width < 380 ? 10 : width < 520 ? 15 : 22;
function shortLabel(value: string, width: number) {
  const limit = labelLimit(width);
  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value;
}
function useChartSize() {
  const ref = useRef<HTMLDivElement>(null),
    [width, setWidth] = useState(760);
  useLayoutEffect(() => {
    const node = ref.current;
    if (!node || typeof ResizeObserver === "undefined") return;
    setWidth(Math.max(300, Math.round(node.getBoundingClientRect().width)));
    let frame = 0;
    let next = width;
    const observer = new ResizeObserver(([entry]) => {
      next = Math.max(300, Math.round(entry.contentRect.width));
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        setWidth((old) => (old === next ? old : next));
      });
    });
    observer.observe(node);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, []);
  return {
    ref,
    WIDTH: width,
    LEFT: width < 500 ? 112 : 145,
    RIGHT: width - 54,
  };
}
function keyActivate(e: React.KeyboardEvent, action: () => void) {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    action();
  }
}
function ChartHint() {
  return (
    <p className="chart-hint">
      Focus a mark with Tab, then press Enter or Space; tap or click also opens
      its evidence. Coincident marks can be inspected one at a time.
    </p>
  );
}
function MetricComparison({ assets, now }: { assets: Asset[]; now: number }) {
  const { ref, WIDTH, LEFT, RIGHT } = useChartSize();
  const [pointerSelection, setPointerSelection] = useState(false);
  const options = useMemo(() => measures(assets), [assets]);
  const [choice, setChoice] = useState("cpu"),
    [sort, setSort] = useState("value"),
    [selected, setSelected] = useState("");
  const matchedMeasure = options.find((m) => m.key === choice);
  const measure = matchedMeasure ?? {
    key: choice,
    label: "Unavailable metric selection",
    unit: "sample value",
    name: undefined,
    labels: undefined,
  };
  const all = useMemo(
    () =>
      samples(assets, measure).sort((a, b) =>
        sort === "value"
          ? b.value - a.value
          : a.asset.asset.name.localeCompare(b.asset.asset.name),
      ),
    [assets, measure, sort],
  );
  const rows = useMemo(() => all.slice(0, chartCaps.samples), [all]),
    current = rows.find((r) => r.id === selected);
  const missing = useMemo(() => {
    const measured = new Set(all.map((r) => r.asset.asset.id));
    return assets.filter((a) => !measured.has(a.asset.id));
  }, [assets, all]);
  const height = Math.max(150, rows.length * 38 + 65),
    x = scaleLinear()
      .domain(domain(rows.map((r) => r.value)))
      .nice()
      .range([LEFT, RIGHT]);
  const y = scaleBand()
    .domain(rows.map((r) => r.id))
    .range([15, height - 50])
    .padding(0.35);
  return (
    <Panel
      title="Metric explorer"
      subtitle="Compare collected samples across assets. Different collection times are preserved."
    >
      <div ref={ref} className="chart-controls">
        <label>
          Measure
          <Select
            aria-label="Chart metric"
            value={measure.key}
            onChange={(e) => {
              setChoice(e.target.value);
              setSelected("");
            }}
          >
            {!matchedMeasure && (
              <option value={choice}>
                Unavailable metric (previous selection)
              </option>
            )}
            {options.map((m) => (
              <option key={m.key} value={m.key}>
                {m.label}
              </option>
            ))}
          </Select>
        </label>
        <label>
          Order
          <Select
            aria-label="Chart sort"
            value={sort}
            onChange={(e) => setSort(e.target.value)}
          >
            <option value="value">Highest value first</option>
            <option value="name">Asset name</option>
          </Select>
        </label>
      </div>
      {!matchedMeasure && (
        <div className="chart-detail" role="status">
          <p>
            The selected metric and label set are no longer in this snapshot. A
            restart may have created a new instance. Choose a current metric; no
            series are merged or substituted.
          </p>
          <button
            onClick={() => {
              setChoice("cpu");
              setSelected("");
            }}
          >
            Use host CPU
          </button>
        </div>
      )}
      <p className="chart-caption">
        <b>{measure.label}</b> · {measure.unit}
        {measure.name?.endsWith("_total")
          ? " · cumulative counter, not a rate"
          : ""}
      </p>
      {rows.length ? (
        <>
          <ChartHint />
          <div className="chart-scroll">
            <svg
              className={`d3-chart${pointerSelection ? " pointer-origin" : ""}`}
              viewBox={`0 0 ${WIDTH} ${height}`}
              role="group"
              aria-label={`${measure.label} comparison chart`}
            >
              <title>
                {measure.label} by asset ({measure.unit})
              </title>
              {x.ticks(WIDTH < 500 ? 3 : 5).map((t) => (
                <g key={t} className="chart-axis">
                  <line x1={x(t)} x2={x(t)} y1={8} y2={height - 42} />
                  <text x={x(t)} y={height - 22} textAnchor="middle">
                    {number(t)}
                  </text>
                </g>
              ))}
              <line
                className="zero-axis"
                x1={x(0)}
                x2={x(0)}
                y1={8}
                y2={height - 42}
              />
              {rows.map((r) => (
                <g
                  key={r.id}
                  role="button"
                  tabIndex={0}
                  aria-label={`${r.asset.asset.name}: ${number(r.value)} ${measure.unit}${isStale(r.asset, now) ? ", stale" : ""}`}
                  aria-pressed={current?.id === r.id}
                  className={`chart-mark ${isStale(r.asset, now) ? "stale-mark" : ""}`}
                  onPointerDown={() => setPointerSelection(true)}
                  onPointerEnter={() => {
                    setPointerSelection(true);
                    setSelected(r.id);
                  }}
                  onFocus={() => {
                    setPointerSelection(false);
                    setSelected(r.id);
                  }}
                  onClick={(e) => {
                    setPointerSelection(e.detail > 0);
                    setSelected(r.id);
                  }}
                  onKeyDown={(e) => keyActivate(e, () => setSelected(r.id))}
                >
                  <rect
                    className="mark-hit"
                    x={4}
                    y={y(r.id)! - 7}
                    width={WIDTH - 8}
                    height={34}
                  />
                  <text
                    className="asset-axis"
                    x={LEFT - 13}
                    y={y(r.id)! + y.bandwidth() / 2 + 4}
                    textAnchor="end"
                  >
                    {shortLabel(r.asset.asset.name, WIDTH)}
                    {isStale(r.asset, now) ? " *" : ""}
                  </text>
                  <rect
                    className="metric-bar"
                    x={Math.min(x(0), x(r.value))}
                    y={y(r.id)}
                    width={Math.max(1, Math.abs(x(r.value) - x(0)))}
                    height={y.bandwidth()}
                    rx={3}
                  />
                  <text
                    className="mark-value"
                    x={RIGHT + 12}
                    y={y(r.id)! + y.bandwidth() / 2 + 4}
                  >
                    {number(r.value)}
                  </text>
                </g>
              ))}
              <text
                className="axis-title"
                x={(LEFT + RIGHT) / 2}
                y={height - 3}
                textAnchor="middle"
              >
                {measure.unit}
              </text>
            </svg>
          </div>
        </>
      ) : (
        <Empty title="No measured samples for this selection" />
      )}
      <div className="chart-legend" aria-label="Metric chart legend">
        <span>
          <i className="legend-swatch measured" />
          Measured sample
        </span>
        <span>
          <i className="legend-swatch stale" />
          Stale source
        </span>
        <span>
          <i className="legend-zero" />
          Zero baseline
        </span>
      </div>
      <details className="chart-footnote">
        <summary>
          {rows.length} plotted · {all.length} supplied samples ·{" "}
          {missing.length} assets without a sample · Details
        </summary>
        <div>
          Plotting {rows.length} of {all.length} supplied samples (cap:{" "}
          {chartCaps.samples}); {Math.max(0, all.length - rows.length)} supplied
          sample(s) omitted by the plotting cap. {missing.length} asset(s)
          without this measurement
          {missing.length
            ? `: ${missing.map((a) => a.asset.name).join(", ")}`
            : ""}
          . Stale sources are marked amber; values remain the collected values.
        </div>
      </details>
      {current ? (
        <div className="chart-detail" role="status">
          <div>
            <b>{current.asset.asset.name}</b>
            <strong>
              {number(current.value)} <small>{measure.unit}</small>
            </strong>
          </div>
          <Source asset={current.asset} now={now} />
          <a href={link(current.asset.asset.id, "observability")}>
            Inspect source <ArrowUpRight size={14} />
          </a>
        </div>
      ) : (
        <div className="chart-detail muted">
          Select a bar to inspect its value, source and collection time.
        </div>
      )}
    </Panel>
  );
}
function EventTimeline({ assets, now }: { assets: Asset[]; now: number }) {
  const { ref, WIDTH, LEFT, RIGHT } = useChartSize();
  const [pointerSelection, setPointerSelection] = useState(false);
  const [windowSize, setWindowSize] = useState("all"),
    [level, setLevel] = useState("all"),
    [selected, setSelected] = useState("");
  const all = useMemo(
    () =>
      assets
        .flatMap((a) =>
          a.events.map((event, i) => ({
            asset: a,
            event,
            id: JSON.stringify([a.asset.id, i]),
          })),
        )
        .filter(
          (r) =>
            (windowSize === "all" || r.event.at >= now - Number(windowSize)) &&
            (level === "all" || r.event.level === level),
        )
        .sort((a, b) => b.event.at - a.event.at),
    [assets, windowSize, level, now],
  );
  const availableLanes = useMemo(
    () => Array.from(new Set(all.map((r) => r.asset.asset.id))),
    [all],
  );
  const visibleAssets = useMemo(
    () => availableLanes.slice(0, chartCaps.lanes),
    [availableLanes],
  );
  const rows = useMemo(
      () =>
        all
          .filter((r) => visibleAssets.includes(r.asset.asset.id))
          .slice(0, chartCaps.events),
      [all, visibleAssets],
    ),
    current = rows.find((r) => r.id === selected);
  const rowsFromVisibleLanes = all.filter((r) =>
    visibleAssets.includes(r.asset.asset.id),
  );
  const omittedByEventCap = Math.max(
    0,
    rowsFromVisibleLanes.length - rows.length,
  );
  const omittedByLaneCap = all.length - rowsFromVisibleLanes.length;
  const min = rows.length ? Math.min(...rows.map((r) => r.event.at)) : now - 60,
    max = rows.length ? Math.max(...rows.map((r) => r.event.at)) : now;
  const x = scaleUtc()
    .domain([
      new Date((min === max ? min - 30 : min) * 1000),
      new Date((min === max ? max + 30 : max) * 1000),
    ])
    .range([LEFT + 8, RIGHT]);
  const height = Math.max(170, visibleAssets.length * 42 + 65),
    y = scaleBand()
      .domain(visibleAssets)
      .range([20, height - 55])
      .padding(0.2);
  return (
    <Panel
      title="Event timeline"
      subtitle="Actual event timestamps in the supplied snapshot · UTC"
    >
      <div ref={ref} className="chart-controls">
        <label>
          Time window
          <Select
            aria-label="Event time window"
            value={windowSize}
            onChange={(e) => setWindowSize(e.target.value)}
          >
            <option value="all">All retained events</option>
            <option value="300">Last 5 minutes</option>
            <option value="3600">Last hour</option>
          </Select>
        </label>
        <label>
          Severity
          <Select
            aria-label="Event severity"
            value={level}
            onChange={(e) => setLevel(e.target.value)}
          >
            <option value="all">All levels</option>
            {Array.from(
              new Set(assets.flatMap((a) => a.events.map((e) => e.level))),
            )
              .sort()
              .map((l) => (
                <option key={l}>{l}</option>
              ))}
          </Select>
        </label>
      </div>
      <ChartHint />
      {rows.length ? (
        <div className="chart-scroll">
          <svg
            className={`d3-chart${pointerSelection ? " pointer-origin" : ""}`}
            viewBox={`0 0 ${WIDTH} ${height}`}
            role="group"
            aria-label="Collected events timeline"
          >
            <title>Collected events by asset and UTC time</title>
            {x.ticks(WIDTH < 500 ? 2 : 4).map((t) => (
              <g key={+t} className="chart-axis">
                <line x1={x(t)} x2={x(t)} y1={10} y2={height - 45} />
                <text x={x(t)} y={height - 23} textAnchor="middle">
                  {utcFormat("%H:%M:%S")(t)}
                </text>
              </g>
            ))}
            {visibleAssets.map((id) => (
              <g key={id} className="chart-axis">
                <text
                  className="asset-axis"
                  x={LEFT - 13}
                  y={y(id)! + y.bandwidth() / 2 + 4}
                  textAnchor="end"
                >
                  {shortLabel(
                    assets.find((a) => a.asset.id === id)!.asset.name,
                    WIDTH,
                  )}
                </text>
                <line
                  x1={LEFT}
                  x2={RIGHT}
                  y1={y(id)! + y.bandwidth() / 2}
                  y2={y(id)! + y.bandwidth() / 2}
                />
              </g>
            ))}
            {rows.map((r) => (
              <g
                className={`chart-mark ${r.event.level === "warning" ? "stale-mark" : r.event.level === "error" ? "critical-mark" : ""}`}
                key={r.id}
                role="button"
                tabIndex={0}
                aria-label={`${r.asset.asset.name}, ${r.event.level}, ${timestamp(r.event.at)}, ${r.event.message}`}
                aria-pressed={selected === r.id}
                onPointerDown={() => setPointerSelection(true)}
                onPointerEnter={() => {
                  setPointerSelection(true);
                  setSelected(r.id);
                }}
                onFocus={() => {
                  setPointerSelection(false);
                  setSelected(r.id);
                }}
                onClick={(e) => {
                  setPointerSelection(e.detail > 0);
                  setSelected(r.id);
                }}
                onKeyDown={(e) => keyActivate(e, () => setSelected(r.id))}
              >
                <circle
                  className="point-hit"
                  cx={x(new Date(r.event.at * 1000))}
                  cy={y(r.asset.asset.id)! + y.bandwidth() / 2}
                  r={14}
                />
                <circle
                  className="event-dot"
                  cx={x(new Date(r.event.at * 1000))}
                  cy={y(r.asset.asset.id)! + y.bandwidth() / 2}
                  r={6}
                />
              </g>
            ))}
            <text
              className="axis-title"
              x={(LEFT + RIGHT) / 2}
              y={height - 2}
              textAnchor="middle"
            >
              Event time (UTC) · {utcFormat("%Y-%m-%d")(new Date(min * 1000))}
              {utcFormat("%Y-%m-%d")(new Date(min * 1000)) !==
              utcFormat("%Y-%m-%d")(new Date(max * 1000))
                ? ` to ${utcFormat("%Y-%m-%d")(new Date(max * 1000))}`
                : ""}
            </text>
          </svg>
        </div>
      ) : (
        <Empty title="No events match these filters" />
      )}
      <div className="chart-legend" aria-label="Event timeline legend">
        <span>
          <i className="legend-swatch measured" />
          Other levels
        </span>
        <span>
          <i className="legend-swatch stale" />
          Warning
        </span>
        <span>
          <i className="legend-swatch critical" />
          Error
        </span>
        <span>Timestamp axis: UTC</span>
      </div>
      <details className="chart-footnote">
        <summary>
          {rows.length} plotted · {all.length} matching events · Details
        </summary>
        <div>
          Plotting {rows.length} of {all.length} events matching these filters.
          Up to {chartCaps.events} events across {chartCaps.lanes} asset lanes
          are plotted; {omittedByEventCap} event(s) are omitted by the event cap
          and {omittedByLaneCap} event(s) come from assets outside the lane cap
          ({Math.max(0, availableLanes.length - visibleAssets.length)} omitted
          asset lane(s)). Warning is amber and error is red. Coincident events
          may overlap; keyboard focus and touch/click inspect each event
          individually.
        </div>
      </details>
      {current ? (
        <div className="chart-detail" role="status">
          <div>
            <b>
              {current.asset.asset.name} · {current.event.level}
            </b>
            <p>{current.event.message}</p>
            <small>Event time · {timestamp(current.event.at)}</small>
          </div>
          <Source asset={current.asset} now={now} />
          <a href={link(current.asset.asset.id, "observability")}>
            Inspect asset <ArrowUpRight size={14} />
          </a>
        </div>
      ) : (
        <div className="chart-detail muted">
          Select an event to read its message and collection provenance.
        </div>
      )}
    </Panel>
  );
}
function ProcessResources({ assets, now }: { assets: Asset[]; now: number }) {
  const { ref, WIDTH, LEFT, RIGHT } = useChartSize();
  const [pointerSelection, setPointerSelection] = useState(false);
  const [selected, setSelected] = useState("");
  const all = useMemo(() => resourcePoints(assets), [assets]),
    points = useMemo(() => all.slice(0, chartCaps.processes), [all]),
    groups = useMemo(
      () =>
        Array.from(
          group(points, (p) => `${p.cpu}:${p.memory}`),
          ([key, records]) => ({
            key,
            records,
            cpu: records[0].cpu,
            memory: records[0].memory,
          }),
        ),
      [points],
    );
  const current = groups.find((g) => g.key === selected),
    x = scaleLinear()
      .domain(domain(points.map((p) => p.cpu)))
      .nice()
      .range([60, WIDTH - 25]),
    y = scaleLinear()
      .domain(domain(points.map((p) => p.memory)))
      .nice()
      .range([270, 20]);
  return (
    <Panel
      title="Process resource map"
      subtitle="Measured process CPU versus resident memory · grouped marks show coincident samples"
    >
      <div ref={ref}>
        <ChartHint />
      </div>
      {points.length ? (
        <div className="chart-scroll">
          <svg
            className={`d3-chart${pointerSelection ? " pointer-origin" : ""}`}
            viewBox={`0 0 ${WIDTH} 325`}
            role="group"
            aria-label="Process CPU and resident memory scatterplot"
          >
            <title>Process CPU percent and resident memory in MiB</title>
            {x.ticks(WIDTH < 500 ? 3 : 6).map((t) => (
              <g className="chart-axis" key={t}>
                <line x1={x(t)} x2={x(t)} y1={20} y2={270} />
                <text x={x(t)} y={292} textAnchor="middle">
                  {number(t)}
                </text>
              </g>
            ))}
            {y.ticks(5).map((t) => (
              <g className="chart-axis" key={t}>
                <line x1={60} x2={WIDTH - 25} y1={y(t)} y2={y(t)} />
                <text x={48} y={y(t) + 4} textAnchor="end">
                  {number(t)}
                </text>
              </g>
            ))}
            <text
              className="axis-title"
              x={(60 + WIDTH - 25) / 2}
              y={317}
              textAnchor="middle"
            >
              CPU % (one logical core = 100%)
            </text>
            <text
              className="axis-title"
              transform="translate(18,145) rotate(-90)"
              textAnchor="middle"
            >
              Resident memory (MiB)
            </text>
            {groups.map((g) => (
              <g
                key={g.key}
                role="button"
                tabIndex={0}
                className={`chart-mark ${g.records.some((p) => isStale(p.asset, now)) ? "stale-mark" : ""}`}
                aria-label={`${g.records.length} process sample(s), CPU ${number(g.cpu)}%, memory ${number(g.memory)} MiB`}
                aria-pressed={g.key === selected}
                onPointerDown={() => setPointerSelection(true)}
                onPointerEnter={() => {
                  setPointerSelection(true);
                  setSelected(g.key);
                }}
                onFocus={() => {
                  setPointerSelection(false);
                  setSelected(g.key);
                }}
                onClick={(e) => {
                  setPointerSelection(e.detail > 0);
                  setSelected(g.key);
                }}
                onKeyDown={(e) => keyActivate(e, () => setSelected(g.key))}
              >
                <circle
                  className="point-hit"
                  cx={x(g.cpu)}
                  cy={y(g.memory)}
                  r={15}
                />
                <circle
                  className="resource-dot"
                  cx={x(g.cpu)}
                  cy={y(g.memory)}
                  r={g.records.length > 1 ? 12 : 7}
                />
                {g.records.length > 1 && (
                  <text
                    className="cluster-label"
                    x={x(g.cpu)}
                    y={y(g.memory) + 4}
                    textAnchor="middle"
                  >
                    {g.records.length}
                  </text>
                )}
              </g>
            ))}
          </svg>
        </div>
      ) : (
        <Empty title="No paired CPU and memory measurements" />
      )}
      <div className="chart-legend" aria-label="Process resource legend">
        <span>
          <i className="legend-swatch measured" />
          Paired CPU and memory sample
        </span>
        <span>
          <i className="legend-swatch stale" />
          Includes stale source
        </span>
        <span>Numbered marks group coincident samples</span>
      </div>
      <details className="chart-footnote">
        <summary>
          {points.length} plotted · {all.length} paired samples · Details
        </summary>
        <div>
          Plotting {points.length} of {all.length} paired process samples (cap:{" "}
          {chartCaps.processes}); {Math.max(0, all.length - points.length)}{" "}
          paired sample(s) omitted by the plotting cap.{" "}
          {assets.reduce((n, a) => n + a.processes.length, 0) - all.length} lack
          CPU or memory. Amber: includes stale observations. No missing value is
          treated as zero.
        </div>
      </details>
      {current ? (
        <div className="chart-detail resource-detail" role="status">
          <b>
            {number(current.cpu)}% CPU · {number(current.memory)} MiB ·{" "}
            {current.records.length} process(es)
          </b>
          {current.records.map((p) => (
            <div key={JSON.stringify([p.asset.asset.id, p.process.id])}>
              <a
                href={link(p.asset.asset.id, "processes", {
                  process: p.process.id,
                })}
              >
                {p.process.name} · {p.asset.asset.name} · PID{" "}
                {p.process.pid ?? "unavailable"} <ArrowUpRight size={13} />
              </a>
              <Source asset={p.asset} now={now} />
            </div>
          ))}
        </div>
      ) : (
        <div className="chart-detail muted">
          Select a point to inspect its processes and their ownership records.
        </div>
      )}
    </Panel>
  );
}
export function ObservabilityCharts({
  assets,
  now,
}: {
  assets: Asset[];
  now: number;
}) {
  const [view, setView] = useState("metrics");
  const [assetId, setAssetId] = useState("all"),
    [includeStale, setIncludeStale] = useState(true);
  const missingAsset =
    assetId !== "all" && !assets.some((a) => a.asset.id === assetId);
  const filtered = useMemo(
    () =>
      assets.filter(
        (a) =>
          (assetId === "all" || a.asset.id === assetId) &&
          (includeStale || !isStale(a, now)),
      ),
    [assets, assetId, includeStale, now],
  );
  return (
    <section
      className="observability-ledger"
      aria-label="Interactive observability charts"
    >
      <div className="chart-workspace">
        <div>
          <BarChart3 size={20} />
          <span>
            <b>Explore your observations</b>
            <small>Choose a question, then select a mark for details.</small>
          </span>
        </div>
        <label>
          Asset
          <Select
            aria-label="Chart asset"
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
          >
            <option value="all">All assets</option>
            {missingAsset && (
              <option value={assetId}>Unavailable asset: {assetId}</option>
            )}
            {assets.map((a) => (
              <option key={a.asset.id} value={a.asset.id}>
                {a.asset.name}
              </option>
            ))}
          </Select>
        </label>
        <label className="chart-toggle">
          <input
            type="checkbox"
            checked={includeStale}
            onChange={(e) => setIncludeStale(e.target.checked)}
          />
          Include stale sources
        </label>
      </div>
      {missingAsset && (
        <div className="chart-detail" role="status">
          <span>The selected asset is no longer in this snapshot.</span>
          <button onClick={() => setAssetId("all")}>Show all assets</button>
        </div>
      )}
      <div
        className="investigation-views"
        role="group"
        aria-label="Choose an investigation"
      >
        {[
          ["metrics", "Asset metrics", "How busy are the machines?"],
          ["processes", "Process resources", "Which programs use resources?"],
          ["events", "Events over time", "What happened and when?"],
        ].map(([id, label, hint]) => (
          <button
            key={id}
            aria-pressed={view === id}
            onClick={() => setView(id)}
          >
            <b>{label}</b>
            <small>{hint}</small>
          </button>
        ))}
      </div>
      <div className="investigation-panel" key={view}>
        {view === "metrics" && <MetricComparison assets={filtered} now={now} />}
        {view === "processes" && (
          <ProcessResources assets={filtered} now={now} />
        )}
        {view === "events" && <EventTimeline assets={filtered} now={now} />}
      </div>
    </section>
  );
}
