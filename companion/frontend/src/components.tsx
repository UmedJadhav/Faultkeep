import type { ReactNode } from "react";
import {
  ArrowUpRight,
  Box,
  Check,
  Database,
  GitBranch,
  Radio,
  Server,
  Terminal,
  TriangleAlert,
  ArrowRight,
} from "lucide-react";
import {
  bytes,
  drift,
  duration,
  health,
  isStale,
  percent,
  processRows,
  timestamp,
} from "./data";
import type { Asset } from "./data";
import { link } from "./navigation";
export function Badge({ state }: { state: string }) {
  return (
    <span
      className={`badge ${["ready", "running", "info"].includes(state) ? "good" : ["stale", "starting", "degraded", "warning"].includes(state) ? "warn" : "neutral"}`}
    >
      <span />
      {state.replaceAll("_", " ")}
    </span>
  );
}
export function Empty({
  title = "Nothing collected yet",
  children,
}: {
  title?: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Database size={26} />
      <h3>{title}</h3>
      <p>
        {children ||
          "This source has not supplied records. No measurements are inferred."}
      </p>
    </div>
  );
}
export function Stat({
  title,
  value,
  caption,
  icon,
}: {
  title: string;
  value: ReactNode;
  caption: ReactNode;
  icon: ReactNode;
}) {
  return (
    <div className="stat">
      <div>
        {title}
        <span className="stat-icon">{icon}</span>
      </div>
      <strong>{value}</strong>
      <small>{caption}</small>
    </div>
  );
}
function Meter({ value }: { value: number | null }) {
  return (
    <div className="meter-cell">
      <span>{percent(value)}</span>
      {value !== null && (
        <progress
          max={100}
          value={value}
          aria-label="Measured host CPU utilization"
        />
      )}
    </div>
  );
}
export function Source({ asset, now }: { asset: Asset; now: number }) {
  return (
    <div className="source">
      <Radio size={14} />
      <span>
        {isStale(asset, now) ? "Stale collection" : "Collected"} ·{" "}
        {timestamp(asset.observed_at)}
        <br />
        <small>{asset.source}</small>
        {asset.collection_scope === "local-demo" && (
          <small> · Local demo supervisor; not Faultkeep managed</small>
        )}
      </span>
    </div>
  );
}
export function AssetTable({ assets, now }: { assets: Asset[]; now: number }) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Asset</th>
            <th>Status</th>
            <th>Location</th>
            <th>CPU usage</th>
            <th>
              {assets.some((a) => a.collection_scope === "local-demo")
                ? "Processes"
                : "Owned processes"}
            </th>
            <th>Last collected</th>
            <th>
              <span className="sr-only">Inspect</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {assets.map((a) => (
            <tr key={a.asset.id}>
              <td>
                <a className="asset-name" href={link(a.asset.id)}>
                  <span className={`asset-icon ${a.asset.kind}`}>
                    <Server size={18} />
                  </span>
                  <span>
                    <b>{a.asset.name}</b>
                    <small>
                      {a.asset.kind === "bm"
                        ? "Bare metal"
                        : a.asset.kind === "vm"
                          ? "Virtual machine"
                          : "Unknown type"}{" "}
                      <span>·</span> {a.asset.address}
                    </small>
                  </span>
                </a>
              </td>
              <td>
                <Badge state={health(a, now)} />
              </td>
              <td className="muted">{a.asset.zone}</td>
              <td>
                <Meter value={a.asset.cpu_percent} />
              </td>
              <td>
                <a className="count-link" href={link(a.asset.id, "processes")}>
                  {a.processes.length} <GitBranch size={13} />
                </a>
              </td>
              <td
                title={timestamp(a.observed_at)}
                className={isStale(a, now) ? "amber" : "muted"}
              >
                {duration(Math.max(0, now - a.observed_at))} ago
              </td>
              <td>
                <a
                  className="icon-link"
                  href={link(a.asset.id)}
                  aria-label={`Inspect ${a.asset.name}`}
                >
                  <ArrowUpRight size={17} />
                </a>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function AttentionQueue({
  assets,
  now,
}: {
  assets: Asset[];
  now: number;
}) {
  const attention = assets.filter(
    (asset) => health(asset, now) !== "ready" || asset.plugins.some(drift),
  );

  return (
    <section
      className="attention-ledger"
      aria-labelledby="attention-ledger-title"
    >
      <div className="ledger-heading">
        <div>
          <h2 id="attention-ledger-title">Attention queue</h2>
          <p>Observed state that may need investigation</p>
        </div>
        <span
          className="ledger-count"
          aria-label={attention.length + " assets need attention"}
        >
          {attention.length}
        </span>
      </div>
      {attention.length ? (
        <ul className="attention-ledger-list">
          {attention.map((asset) => {
            const stale = isStale(asset, now);
            const mismatch = asset.plugins.some(drift);
            const healthState = health(asset, now);
            const reasons = [
              stale ? "Collection is stale" : null,
              !stale && healthState !== "ready"
                ? healthState.replaceAll("_", " ") + " health reported"
                : null,
              mismatch ? "Plugin generation mismatch" : null,
            ].filter(Boolean);

            return (
              <li key={asset.asset.id}>
                <a className="attention-ledger-row" href={link(asset.asset.id)}>
                  <span className="attention-icon" aria-hidden="true">
                    <TriangleAlert size={16} />
                  </span>
                  <span className="attention-ledger-copy">
                    <b>{asset.asset.name}</b>
                    <small>
                      {reasons.map((reason) => (
                        <span key={reason}>{reason}</span>
                      ))}
                    </small>
                  </span>
                  <ArrowUpRight size={16} aria-hidden="true" />
                </a>
              </li>
            );
          })}
        </ul>
      ) : (
        <div className="attention-ledger-empty">
          <Check size={17} />
          <span>No observed issues</span>
        </div>
      )}
    </section>
  );
}
export function CollectionLedger({
  assets,
  now,
}: {
  assets: Asset[];
  now: number;
}) {
  return (
    <section
      className="collection-ledger"
      aria-labelledby="collection-ledger-title"
    >
      <div className="ledger-heading">
        <div>
          <h2 id="collection-ledger-title">Collection provenance</h2>
          <p>Source and collection time for each asset</p>
        </div>
      </div>
      <ul className="collection-ledger-list">
        {assets.map((asset) => (
          <li key={asset.asset.id}>
            <a href={link(asset.asset.id)}>{asset.asset.name}</a>
            <span
              className={isStale(asset, now) ? "amber" : "collection-freshness"}
            >
              {isStale(asset, now) ? "Stale" : "Current at collection"}
            </span>
            <time dateTime={new Date(asset.observed_at * 1000).toISOString()}>
              {timestamp(asset.observed_at)}
            </time>
            <small>{asset.source}</small>
          </li>
        ))}
      </ul>
    </section>
  );
}
export function Events({
  assets,
  now,
  limit,
}: {
  assets: Asset[];
  now: number;
  limit?: number;
}) {
  const events = assets
    .flatMap((a) =>
      a.events.map((e, i) => ({
        ...e,
        snapshot: a,
        asset: a.asset,
        id: `${a.asset.id}-${i}`,
      })),
    )
    .sort((a, b) => b.at - a.at)
    .slice(0, limit);
  return events.length ? (
    <div className="events">
      {events.map((e) => (
        <div className="event" key={e.id}>
          <span
            className={`event-icon ${e.level === "warning" ? "warning" : ""}`}
          >
            {e.level === "warning" ? (
              <TriangleAlert size={16} />
            ) : (
              <Check size={16} />
            )}
          </span>
          <div>
            <p>{e.message}</p>
            <small>
              <a href={link(e.asset.id, "observability")}>{e.asset.name}</a>{" "}
              <span>·</span> {timestamp(e.at)}
              {isStale(e.snapshot, now) && (
                <span className="amber"> · Stale source</span>
              )}
            </small>
          </div>
          <Badge state={e.level} />
        </div>
      ))}
    </div>
  ) : (
    <Empty title="No events in this snapshot" />
  );
}
export function Metrics({ assets, now }: { assets: Asset[]; now: number }) {
  const rows = assets.flatMap((a) =>
    a.metrics.map((m, i) => ({
      ...m,
      snapshot: a,
      asset: a.asset,
      id: `${a.asset.id}-${i}`,
    })),
  );
  return rows.length ? (
    <div className="table-scroll">
      <table className="metrics">
        <thead>
          <tr>
            <th>Metric / labels</th>
            <th>Sample</th>
            <th>Asset / collection</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((m) => (
            <tr key={m.id}>
              <td>
                <code>{m.name}</code>
                {m.labels && <small>{m.labels}</small>}
              </td>
              <td>
                <b>{m.value.toLocaleString()}</b>
              </td>
              <td>
                <a href={link(m.asset.id, "observability")}>{m.asset.name}</a>
                <small className={isStale(m.snapshot, now) ? "amber" : ""}>
                  {isStale(m.snapshot, now) ? "Stale · " : ""}
                  {timestamp(m.snapshot.observed_at)}
                </small>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : (
    <Empty title="No metric samples" />
  );
}
export function Processes({ assets, now }: { assets: Asset[]; now: number }) {
  return assets.some((a) => a.processes.length) ? (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Process hierarchy</th>
            <th>Asset / PID</th>
            <th>State</th>
            <th>CPU</th>
            <th>Resident memory</th>
            <th>Uptime</th>
            <th>Collection</th>
          </tr>
        </thead>
        <tbody>
          {assets.flatMap((a) =>
            processRows(a).map(({ process: p, depth }) => (
              <tr key={`${a.asset.id}-${p.id}`}>
                <td>
                  <a
                    className={`process-link ${depth ? "child" : ""}`}
                    href={link(a.asset.id, "processes", { process: p.id })}
                  >
                    {depth ? (
                      <span className="tree-edge" aria-label={`Depth ${depth}`}>
                        {"│ ".repeat(Math.min(depth - 1, 10))}└
                      </span>
                    ) : (
                      <Terminal size={17} />
                    )}
                    <b>{p.name}</b>
                    <ArrowUpRight size={13} />
                  </a>
                </td>
                <td>
                  <a href={link(a.asset.id)}>{a.asset.name}</a>
                  <small>
                    PID {p.pid ?? "unavailable"} · PPID{" "}
                    {p.ppid ?? "unavailable"}
                  </small>
                </td>
                <td>
                  <Badge state={p.state} />
                </td>
                <td>{percent(p.cpu_percent)}</td>
                <td>{bytes(p.rss_bytes)}</td>
                <td>{duration(p.uptime_seconds)}</td>
                <td title={timestamp(a.observed_at)}>
                  <Badge state={isStale(a, now) ? "stale" : "fresh"} />
                  <small>
                    {duration(Math.max(0, now - a.observed_at))} ago
                  </small>
                </td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </div>
  ) : (
    <Empty title="No owned processes supplied">
      A process collector must provide explicit ownership evidence. An empty
      list does not prove that no processes are running.
    </Empty>
  );
}
export function Plugins({ assets, now }: { assets: Asset[]; now: number }) {
  return assets.some((a) => a.plugins.length) ? (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>
              {assets.some((a) => a.collection_scope === "local-demo")
                ? "Component / plugin"
                : "Plugin"}
            </th>
            <th>Asset</th>
            <th>Lifecycle</th>
            <th>Current → desired</th>
            <th>Convergence</th>
            <th>Collection</th>
          </tr>
        </thead>
        <tbody>
          {assets.flatMap((a) =>
            a.plugins.map((p) => (
              <tr key={`${a.asset.id}-${p.id}`}>
                <td>
                  <a
                    className="process-link"
                    href={link(a.asset.id, "plugins", { plugin: p.id })}
                  >
                    <Box size={18} />
                    <b>{p.id}</b>
                    <ArrowUpRight size={13} />
                  </a>
                </td>
                <td>
                  <a href={link(a.asset.id)}>{a.asset.name}</a>
                </td>
                <td>
                  <Badge state={p.state} />
                </td>
                <td className="generation">
                  <span>{p.current_generation ?? "Unknown"}</span>
                  <ArrowRight size={13} />
                  <span>{p.desired_generation ?? "Unknown"}</span>
                </td>
                <td>
                  {p.current_generation === null ||
                  p.desired_generation === null ? (
                    <span className="muted">
                      {a.collection_scope === "local-demo"
                        ? "Not applicable"
                        : "Unknown"}
                    </span>
                  ) : drift(p) ? (
                    <span className="amber">Generation mismatch</span>
                  ) : (
                    <span className="green">Generations match</span>
                  )}
                </td>
                <td title={timestamp(a.observed_at)}>
                  <Badge state={isStale(a, now) ? "stale" : "fresh"} />
                  <small>
                    {duration(Math.max(0, now - a.observed_at))} ago
                  </small>
                </td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </div>
  ) : (
    <Empty title="No plugins supplied" />
  );
}
export function Panel({
  title,
  subtitle,
  action,
  children,
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>{title}</h2>
          {subtitle && <p>{subtitle}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}
export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
