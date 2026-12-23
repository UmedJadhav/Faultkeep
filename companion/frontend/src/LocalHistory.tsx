import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { z } from "./schema";
import { Select } from "./Select";
import { usePageVisible } from "./usePageVisible";

const sample = z.object({
  observed_at: z.number().finite().nonnegative().max(8_640_000_000_000),
  instance: z.string().min(1).max(512),
  profile: z.enum([
    "steady",
    "burst",
    "latency",
    "errors",
    "recovery",
    "paused",
  ]),
  throughput: z.number().finite().nonnegative().nullable(),
  latency_p95_ms: z.number().finite().nonnegative().nullable(),
  error_ratio: z.number().finite().min(0).max(1).nullable(),
});
const history = z.object({
  kind: z.literal("measured-local-demo-history"),
  limit: z.literal(120),
  samples: z.array(sample).max(120),
});
export type LocalSample = z.infer<typeof sample>;
type Signal = "throughput" | "latency_p95_ms" | "error_ratio";
const signals: Record<Signal, string> = {
  throughput: "Completed requests / second",
  latency_p95_ms: "Handler p95 latency / ms",
  error_ratio: "Failed request ratio / 0–1",
};

export function historySegments(samples: LocalSample[], signal: Signal) {
  const segments: LocalSample[][] = [];
  let segment: LocalSample[] = [];
  for (const point of samples) {
    const previous = segment.at(-1);
    if (
      point[signal] === null ||
      (previous &&
        (previous.instance !== point.instance ||
          point.observed_at - previous.observed_at > 10))
    ) {
      if (segment.length) segments.push(segment);
      segment = [];
    }
    if (point[signal] !== null) segment.push(point);
  }
  if (segment.length) segments.push(segment);
  return segments;
}

export function LocalHistory({
  load,
}: {
  load: (controller: AbortController) => Promise<unknown>;
}) {
  const [samples, setSamples] = useState<LocalSample[]>([]);
  const [signal, setSignal] = useState<Signal>("throughput");
  const [selected, setSelected] = useState<number | null>(null);
  const [cursor, setCursor] = useState<number | null>(null);
  const marks = useRef(new Map<number, SVGGElement>());
  const [busy, setBusy] = useState(true),
    [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  const [follow, setFollow] = useState(false);
  const visible = usePageVisible();
  const hasData = useRef(false);
  useEffect(() => {
    const controller = new AbortController();
    setBusy(true);
    setError("");
    load(controller)
      .then((raw) => {
        const result = history.parse(raw);
        if (
          result.samples.some(
            (p, i) =>
              i > 0 && p.observed_at <= result.samples[i - 1].observed_at,
          )
        )
          throw new Error("History timestamps must increase.");
        if (!controller.signal.aborted) {
          setSamples(result.samples);
          hasData.current = true;
        }
      })
      .catch((e) => {
        if (!controller.signal.aborted)
          setError(
            (e instanceof Error ? e.message : "History unavailable.") +
              (hasData.current ? " Previous history is retained." : ""),
          );
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [load, revision]);
  useEffect(() => {
    if (!follow || !visible || busy || error) return;
    const timer = setTimeout(() => setRevision((value) => value + 1), 5000);
    return () => clearTimeout(timer);
  }, [follow, visible, busy, error, revision]);
  const segments = historySegments(samples, signal);
  const points = segments.flat();
  const focusTime = points.some((p) => p.observed_at === cursor)
    ? cursor
    : points.at(-1)?.observed_at;
  const chart = useRef<SVGSVGElement>(null);
  const [chartWidth, setChartWidth] = useState(600);
  const hasPoints = points.length > 0;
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
  }, [hasPoints]);
  const first = samples[0]?.observed_at ?? 0,
    last = samples.at(-1)?.observed_at ?? first;
  const max = Math.max(1, ...points.map((p) => p[signal]!));
  const x = (p: LocalSample) =>
    42 +
    ((p.observed_at - first) / Math.max(1, last - first)) * (chartWidth - 62);
  const y = (p: LocalSample) => 145 - (p[signal]! / max) * 115;
  const current =
    selected === null
      ? samples.at(-1)
      : samples.find((p) => p.observed_at === selected);
  const time = (value: number) =>
    new Date(value * 1000).toISOString().slice(11, 19) + " UTC";
  return (
    <section
      className="workload-guide measured-history"
      aria-label="Measured application history"
    >
      <div className="workload-guide-heading">
        <h3>Measured macOS application history</h3>
        <span className="workload-choice-state">LOCAL · MEASURED</span>
      </div>
      <p>
        Last {samples.length} collected samples (maximum 120). These are
        measured rolling ten-second application statistics, not synthetic
        history; they are separate from the synthetic India walkthrough and
        snapshot data. Lines break on missing values, gaps over ten seconds, or
        a new application instance. Live follow is opt-in and independent of
        snapshot auto-refresh.
      </p>
      <div className="workload-actions">
        <label>
          Signal
          <Select
            aria-label="Measured history signal"
            value={signal}
            onChange={(e) => setSignal(e.target.value as Signal)}
          >
            {Object.entries(signals).map(([key, label]) => (
              <option key={key} value={key}>
                {label}
              </option>
            ))}
          </Select>
        </label>
        <button disabled={busy} onClick={() => setRevision((v) => v + 1)}>
          {busy ? "Loading history…" : "Refresh measured history"}
        </button>
        <button disabled={selected === null} onClick={() => setSelected(null)}>
          Inspect latest sample
        </button>
      </div>
      <label>
        <input
          type="checkbox"
          checked={follow}
          onChange={(event) => setFollow(event.target.checked)}
        />{" "}
        Follow live history every 5 seconds
      </label>
      <p>
        {!follow
          ? "Manual history refresh"
          : error
            ? "Live follow paused after an error. Refresh history to retry."
            : !visible
              ? "Live follow paused while this tab is hidden."
              : busy
                ? "Collecting history; requests never overlap."
                : "Live follow active. Next refresh in five seconds."}
      </p>
      {error && <p role="alert">{error}</p>}
      <p>{signals[signal]}</p>
      {busy && !hasData.current && (
        <div
          className="history-loading"
          aria-label="Loading measured history"
          aria-busy="true"
        >
          <p role="status">Reading measured traffic history…</p>
          <div className="history-chart-skeleton" aria-hidden="true">
            <span className="skeleton-bar" />
            <span className="skeleton-bar" />
            <span className="skeleton-bar" />
          </div>
        </div>
      )}
      {points.length > 0 && (
        <p>
          Focus the graph, then use Left/Right to inspect samples; Home/End
          jumps to the first/latest sample.
        </p>
      )}
      {points.length ? (
        <svg
          ref={chart}
          viewBox={`0 0 ${chartWidth} 180`}
          style={{ width: "100%", height: 180 }}
          role="group"
          aria-label="Measured application history chart"
        >
          {[0, max / 2, max].map((value) => (
            <g key={value}>
              <line
                x1={42}
                x2={chartWidth - 20}
                y1={145 - (value / max) * 115}
                y2={145 - (value / max) * 115}
                stroke="#dce6e2"
              />
              <text
                x={35}
                y={149 - (value / max) * 115}
                textAnchor="end"
                fontSize={11}
                fill="#52675f"
              >
                {value.toFixed(1)}
              </text>
            </g>
          ))}
          <text x={42} y={168} fontSize={11} fill="#52675f">
            {time(first)}
          </text>
          <text
            x={chartWidth - 20}
            y={168}
            textAnchor="end"
            fontSize={11}
            fill="#52675f"
          >
            {time(last)}
          </text>
          {segments.map((segment, i) => (
            <path
              key={i}
              d={segment
                .map((p, j) => `${j ? "L" : "M"}${x(p)},${y(p)}`)
                .join(" ")}
              fill="none"
              stroke="#398573"
              strokeWidth={2}
            />
          ))}
          {points.map((p, index) => (
            <g
              key={p.observed_at}
              className="chart-mark"
              ref={(node) => {
                if (node) marks.current.set(p.observed_at, node);
                else marks.current.delete(p.observed_at);
              }}
              role="button"
              tabIndex={focusTime === p.observed_at ? 0 : -1}
              aria-label={`${time(p.observed_at)}: ${p[signal]!.toFixed(2)}, ${p.profile}`}
              aria-pressed={current?.observed_at === p.observed_at}
              onFocus={() => setCursor(p.observed_at)}
              onClick={() => {
                setCursor(p.observed_at);
                setSelected(p.observed_at);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setSelected(p.observed_at);
                }
                const destination =
                  e.key === "ArrowLeft"
                    ? Math.max(0, index - 1)
                    : e.key === "ArrowRight"
                      ? Math.min(points.length - 1, index + 1)
                      : e.key === "Home"
                        ? 0
                        : e.key === "End"
                          ? points.length - 1
                          : null;
                if (destination !== null) {
                  e.preventDefault();
                  const time = points[destination].observed_at;
                  setCursor(time);
                  setSelected(time);
                  marks.current.get(time)?.focus({ preventScroll: true });
                }
              }}
            >
              <circle className="mark-hit" cx={x(p)} cy={y(p)} r={9} />
              <circle
                cx={x(p)}
                cy={y(p)}
                r={current?.observed_at === p.observed_at ? 5 : 3}
                fill="#398573"
              />
            </g>
          ))}
        </svg>
      ) : (
        !busy && <p>No measured samples for this signal yet.</p>
      )}
      {current ? (
        <div
          role="status"
          aria-label="Selected measured sample"
          style={{
            display: "grid",
            gridTemplateColumns:
              "repeat(auto-fit, minmax(min(100%, 12rem), 1fr))",
            gap: "8px 16px",
            margin: "12px 0",
            padding: "12px 0",
            borderTop: "1px solid var(--fk-border, #dce2ea)",
            fontVariantNumeric: "tabular-nums",
            overflowWrap: "anywhere",
          }}
        >
          <span>
            <strong>Observed at</strong>
            <br />
            {new Date(current.observed_at * 1000).toISOString()}
          </span>
          <span>
            <strong>Profile</strong>
            <br />
            {current.profile}
          </span>
          <span>
            <strong>{signals[signal]}</strong>
            <br />
            {current[signal]?.toFixed(2) ?? "Not measured"}
          </span>
          <span>
            <strong>Application instance</strong>
            <br />
            {current.instance}
          </span>
        </div>
      ) : (
        selected !== null && (
          <p role="status">
            The selected sample is no longer retained. Inspect the latest sample
            or select a point.
          </p>
        )
      )}
    </section>
  );
}
