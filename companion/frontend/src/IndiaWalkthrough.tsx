import { Select } from "./Select";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { line, scaleLinear } from "d3";
import { ArrowUpRight, MapPin, Waves, Server, Activity } from "lucide-react";
import type { Fleet } from "./data";
import { health, isStale } from "./data";
import {
  indiaHistory,
  indiaNotes,
  indiaOffsets,
  indiaSites,
  indiaStages,
} from "./india-demo";
import { link } from "./navigation";
import "./india.css";

const signals = [
  {
    name: "demo_http_latency_p95_ms",
    label: "Mean node p95 latency · ms",
    ceiling: 320,
  },
  {
    name: "demo_http_requests_per_second",
    label: "Mean node throughput · req/s",
    ceiling: 3500,
  },
  {
    name: "demo_http_error_percent",
    label: "Mean node error rate · %",
    ceiling: 3,
  },
  {
    name: "demo_queue_depth",
    label: "Mean node queue depth · requests",
    ceiling: 160,
  },
  {
    name: "demo_rack_inlet_temperature_celsius",
    label: "Mean rack inlet temperature · °C",
    ceiling: 35,
  },
  {
    name: "host_memory_percent",
    label: "Mean available node memory usage · %",
    ceiling: 100,
  },
] as const;

export function IndiaWalkthrough({
  base,
  fleet,
  step,
  onStep,
}: {
  base: Fleet;
  fleet: Fleet;
  step: number;
  onStep: (n: number) => void;
}) {
  const [site, setSite] = useState<string>("mum"),
    [metric, setMetric] = useState("demo_http_latency_p95_ms"),
    [window, setWindow] = useState("all");
  const city = indiaSites.find((s) => s.id === site)!;
  const history = useMemo(
    () => indiaHistory(base, step, site, metric),
    [base, step, site, metric],
  );
  const samples = window === "recent" ? history.slice(-3) : history;
  const chart = useRef<SVGSVGElement>(null);
  const [chartWidth, setChartWidth] = useState(600);
  useLayoutEffect(() => {
    const node = chart.current;
    if (!node || typeof ResizeObserver === "undefined") return;
    let frame = 0;
    const measure = () => {
      const width = Math.round(node.getBoundingClientRect().width);
      if (width > 0) setChartWidth(Math.max(240, width));
    };
    measure();
    const observer = new ResizeObserver(() => {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        measure();
      });
    });
    observer.observe(node);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, []);
  const x = scaleLinear()
    .domain([0, 420])
    .range([42, chartWidth - 20]);
  const signal = signals.find((s) => s.name === metric)!;
  const max = signal.ceiling;
  const y = scaleLinear().domain([0, max]).range([170, 22]);
  const path =
    line<(typeof history)[number]>()
      .defined((p) => p.value !== null)
      .x((p) => x(p.time))
      .y((p) => y(p.value!))(samples) ?? "";
  const latest = samples.at(-1);
  const [preview, setPreview] = useState<{ key: string; step: number } | null>(
    null,
  );
  const previewKey = `${site}:${metric}:${window}:${step}`;
  const inspected =
    (preview?.key === previewKey
      ? samples.find((sample) => sample.step === preview.step)
      : null) ?? latest;
  const selected = fleet.assets.filter((a) =>
    a.asset.id.startsWith(site + "-"),
  );
  const unavailable = selected.filter(
    (a) => a.asset.memory_used_bytes === null,
  ).length;
  return (
    <section
      className="india-experience"
      aria-label="Synthetic India datacentre walkthrough"
    >
      <div className="india-hero">
        <div>
          <span className="india-kicker">
            SYNTHETIC WALKTHROUGH / SELF-HOSTED INDIA
          </span>
          <h2>
            One fleet. Four cities.
            <br />
            <em>Follow an incident as it unfolds.</em>
          </h2>
          <p>
            Twelve bare-metal servers, a checkout campaign, and the observations
            that explain what changed. Every value here is fictional.
          </p>
        </div>
        <div className="india-hero-stat">
          <Server size={24} />
          <strong>12</strong>
          <span>bare-metal servers</span>
          <small>4 datacentres · 36 processes</small>
        </div>
      </div>
      <div className="india-chapter">
        <span>{String(step + 1).padStart(2, "0")} / 06</span>
        <div>
          <h3>{indiaStages[step]}</h3>
          <p>{indiaNotes[step]}</p>
        </div>
        <label>
          Story clock · +{indiaOffsets[step]}s
          <input
            aria-label="India story time"
            type="range"
            min={0}
            max={5}
            step={1}
            value={step}
            onChange={(e) => onStep(Number(e.target.value))}
          />
        </label>
      </div>
      <div className="india-grid">
        <div className="india-map-panel">
          <div className="india-section-title">
            <MapPin size={17} />
            <h3>Follow the pressure</h3>
            <span>regional schematic</span>
          </div>
          <svg
            className="india-map"
            viewBox="0 0 350 320"
            role="group"
            aria-label="Fictional datacentre locations, schematic not geographic scale"
          >
            <title>Four synthetic India datacentre locations</title>
            <desc>
              A schematic regional outline with illustrative network arcs. It is
              not a geographic map and does not show measured links.
            </desc>
            <path
              className="india-outline"
              d="M166 17 212 24 228 54 272 75 308 62 329 89 275 110 258 144 258 181 229 205 224 251 194 298 179 280 149 205 114 169 90 135 112 116 126 85 156 72Z"
            />
            {indiaSites.slice(1).map((s) => (
              <path
                key={s.id}
                className="india-route"
                d={`M115 135 Q${s.x + 50} ${s.y - 30} ${s.x} ${s.y}`}
              />
            ))}
            {indiaSites.map((s) => (
              <g
                key={s.id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect ${s.city} datacentre`}
                aria-pressed={site === s.id}
                className={site === s.id ? "india-pin selected" : "india-pin"}
                onClick={() => setSite(s.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setSite(s.id);
                  }
                }}
              >
                <circle cx={s.x} cy={s.y} r={13} fill={s.color} />
                <circle cx={s.x} cy={s.y} r={4} fill="white" />
                <text
                  x={s.id === "blr" ? s.x - 23 : s.x + 23}
                  y={s.y + 4}
                  textAnchor={s.id === "blr" ? "end" : "start"}
                >
                  {s.city}
                </text>
              </g>
            ))}
          </svg>
          <p className="india-fine">
            Select a city or its card. Arcs illustrate a fictional network, not
            measured links.
          </p>
        </div>
        <div className="india-signal">
          <div className="india-section-title">
            <Waves size={18} />
            <h3>{city.city} signal</h3>
          </div>
          <div className="india-chart-controls">
            <label>
              Signal
              <Select
                aria-label="India signal"
                value={metric}
                onChange={(e) => setMetric(e.target.value)}
              >
                {signals.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.label}
                  </option>
                ))}
              </Select>
            </label>
            <label>
              Window
              <Select
                aria-label="India time window"
                value={window}
                onChange={(e) => setWindow(e.target.value)}
              >
                <option value="all">Story so far</option>
                <option value="recent">Last 3 observations</option>
              </Select>
            </label>
          </div>
          <p className="india-signal-unit">{signal.label}</p>
          <svg
            ref={chart}
            viewBox={`0 0 ${chartWidth} 205`}
            role="group"
            aria-label="Synthetic scenario history"
          >
            <title>
              Fictional retained scenario samples; mean of node values, not a
              fleet percentile
            </title>
            {y.ticks(4).map((t) => (
              <g key={t}>
                <line
                  x1={42}
                  x2={chartWidth - 20}
                  y1={y(t)}
                  y2={y(t)}
                  className="india-gridline"
                />
                <text x={34} y={y(t) + 4} textAnchor="end">
                  {t}
                </text>
              </g>
            ))}
            {x.ticks(chartWidth < 400 ? 2 : 5).map((t) => (
              <text key={t} x={x(t)} y={194} textAnchor="middle">
                +{t}s
              </text>
            ))}
            <path d={path} fill="none" stroke={city.color} strokeWidth={3} />
            {samples
              .filter((p) => p.value !== null)
              .map((p) => (
                <g
                  key={p.step}
                  className={
                    p.step === step ? "india-sample current" : "india-sample"
                  }
                  role="button"
                  tabIndex={0}
                  aria-label={`Replay ${indiaStages[p.step]}: ${p.value!.toFixed(1)}`}
                  aria-pressed={p.step === step}
                  onMouseEnter={() =>
                    setPreview({ key: previewKey, step: p.step })
                  }
                  onMouseLeave={() => setPreview(null)}
                  onFocus={() => setPreview({ key: previewKey, step: p.step })}
                  onBlur={() => setPreview(null)}
                  onClick={() => onStep(p.step)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onStep(p.step);
                    }
                  }}
                >
                  <title>{`${p.available}/${p.total} nodes contribute; ${p.stale} stale. Missing nodes are excluded, not zero.`}</title>
                  <circle
                    cx={x(p.time)}
                    cy={y(p.value!)}
                    r={12}
                    fill="transparent"
                  />
                  <circle
                    cx={x(p.time)}
                    cy={y(p.value!)}
                    r={5}
                    fill={city.color}
                  />
                </g>
              ))}
          </svg>
          {inspected && (
            <div
              className="india-sample-preview"
              role="status"
              aria-label="Inspected synthetic sample"
            >
              <div>
                <span>
                  {indiaStages[inspected.step]} · +{inspected.time}s
                </span>
                <strong>
                  {inspected.value === null
                    ? "Unavailable"
                    : inspected.value.toFixed(1)}
                </strong>
                <small>{signal.label}</small>
              </div>
              <p>
                {inspected.available}/{inspected.total} nodes contribute ·{" "}
                {inspected.stale} stale included.
                <br />
                Synthetic observation · not live telemetry.
              </p>
            </div>
          )}
          {latest && (
            <p aria-label="Regional signal coverage" className="india-fine">
              Current stage: {latest.available}/{latest.total} nodes contribute
              · {latest.stale} stale included ·{" "}
              {latest.total - latest.available} unavailable.
              {latest.oldest_at !== null && (
                <>
                  {" "}
                  Oldest contributing observation:{" "}
                  {new Date(latest.oldest_at * 1000).toISOString()}.
                </>
              )}{" "}
              Missing nodes are excluded, not zero; changing coverage can change
              the mean.
            </p>
          )}
          <p className="india-fine">
            {samples.length} fictional samples · hover or focus to inspect;
            click or press Enter to rewind. A silent node keeps its old value;
            these are scenario observations, not measured live history.
          </p>
        </div>
      </div>
      <div className="india-sites" role="group" aria-label="India datacentres">
        {indiaSites.map((s) => {
          const rows = fleet.assets.filter((a) =>
            a.asset.id.startsWith(s.id + "-"),
          );
          const cpu = rows.flatMap((a) =>
            a.asset.cpu_percent === null ? [] : [a.asset.cpu_percent],
          );
          return (
            <button
              key={s.id}
              aria-pressed={site === s.id}
              onClick={() => setSite(s.id)}
            >
              <span>
                <MapPin size={14} />
                {s.city}
              </span>
              <strong>
                {cpu.length
                  ? Math.round(
                      cpu.reduce((sum, value) => sum + value, 0) / cpu.length,
                    )
                  : "Unavailable"}
                <small>{cpu.length ? "% CPU" : " CPU"}</small>
              </strong>
              <span>
                {cpu.length}/{rows.length} CPU readings · mean of available
                nodes
              </span>
              <span>
                {
                  rows.filter((a) => health(a, fleet.served_at) === "ready")
                    .length
                }
                /3 ready ·{" "}
                {rows.filter((a) => isStale(a, fleet.served_at)).length} stale
              </span>
            </button>
          );
        })}
      </div>
      <div className="india-racks">
        <div className="india-section-title">
          <Activity size={17} />
          <h3>{city.city} · rack inspection</h3>
          <span>
            {unavailable
              ? `${unavailable} memory sample unavailable`
              : "3 supplied observations"}
          </span>
        </div>
        <div>
          {selected.map((a) => (
            <a key={a.asset.id} href={link(a.asset.id)}>
              <span
                className={`india-rack-light ${health(a, fleet.served_at)}`}
              />
              <span>
                <strong>{a.asset.name}</strong>
                <small>
                  {health(a, fleet.served_at)} ·{" "}
                  {a.asset.cpu_percent === null
                    ? "CPU unavailable"
                    : `${a.asset.cpu_percent}% CPU`}{" "}
                  ·{" "}
                  {a.plugins.some(
                    (p) => p.current_generation !== p.desired_generation,
                  )
                    ? "generation drift"
                    : "generations aligned"}
                </small>
              </span>
              <ArrowUpRight size={18} />
            </a>
          ))}
        </div>
      </div>
    </section>
  );
}
