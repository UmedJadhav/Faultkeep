import {
  ArrowRight,
  Activity,
  Server,
  TriangleAlert,
  CheckCircle2,
} from "lucide-react";
import type { Asset } from "./data";
import { drift, isStale } from "./data";
import { link } from "./navigation";
export function StartHere({
  attention,
  onAttention,
}: {
  attention: number;
  onAttention: () => void;
}) {
  return (
    <section className="start-here" aria-label="Start here">
      <span className="eyebrow">START HERE</span>
      <h2>What would you like to check?</h2>
      <p>Pick a machine, investigate a warning, or explore its measurements.</p>
      <div className="workflow-actions">
        <a href="#assets">
          <Server size={20} />
          <span>
            <b>Find a machine</b>
            <small>Browse bare metal and virtual machines</small>
          </span>
          <ArrowRight size={16} />
        </a>
        <button onClick={onAttention}>
          <TriangleAlert size={20} />
          <span>
            <b>Review what needs attention</b>
            <small>
              {attention} asset(s) with old, unknown or mismatched state
            </small>
          </span>
          <ArrowRight size={16} />
        </button>
        <a href="#observability">
          <Activity size={20} />
          <span>
            <b>Explore measurements</b>
            <small>Compare usage and inspect collected events</small>
          </span>
          <ArrowRight size={16} />
        </a>
      </div>
    </section>
  );
}
export function AssetGuidance({
  asset: a,
  now,
}: {
  asset: Asset;
  now: number;
}) {
  const mismatch = a.plugins.find(drift),
    stale = isStale(a, now);
  const title = stale
    ? "Check when this machine was last seen"
    : mismatch
      ? "A plugin is catching up to the requested version"
      : a.asset.health === "ready"
        ? "This machine was ready at collection time"
        : "This machine needs a closer look";
  const description = stale
    ? "The observation is more than 2 minutes old. This does not mean the machine or its processes have stopped. Refresh the snapshot and check the collection time."
    : mismatch
      ? `${mismatch.id} reports generation ${mismatch.current_generation}; generation ${mismatch.desired_generation} was requested. Review its lifecycle state and recent events before drawing a conclusion.`
      : a.asset.health === "ready"
        ? "Next, inspect the processes it owns or explore its resource measurements."
        : "The source reports " +
          a.asset.health +
          " health. Check the collected events for context; missing information is not proof of a failure.";
  return (
    <section
      className={`asset-guidance ${a.asset.health === "ready" && !stale && !mismatch ? "calm" : ""}`}
      aria-label="Recommended next step"
    >
      <div>
        {stale || mismatch || a.asset.health !== "ready" ? (
          <TriangleAlert size={19} />
        ) : (
          <CheckCircle2 size={19} />
        )}
        <div>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
      </div>
      <a
        href={link(
          a.asset.id,
          mismatch
            ? "plugins"
            : stale || a.asset.health !== "ready"
              ? "observability"
              : "processes",
        )}
      >
        {mismatch
          ? "Review plugin state"
          : stale || a.asset.health !== "ready"
            ? "View collected evidence"
            : "Inspect owned processes"}
        <ArrowRight size={15} />
      </a>
    </section>
  );
}
