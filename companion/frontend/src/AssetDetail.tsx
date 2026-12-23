import { AssetGuidance } from "./Workflow";
import { ObservabilityCharts } from "./ObservabilityCharts";
import { useEffect, useRef } from "react";
import {
  ArrowDown,
  ArrowUpRight,
  Box,
  ChevronRight,
  Clock3,
  Cpu,
  Database,
  GitBranch,
  Server,
  Terminal,
  TriangleAlert,
  X,
} from "lucide-react";
import { bytes, drift, duration, health, isStale, percent } from "./data";
import type { Asset, Plugin, Process } from "./data";
import { link } from "./navigation";
import type { Selection } from "./navigation";
import {
  Badge,
  Empty,
  Stat,
  Source,
  Facts,
  Panel,
  Processes,
  Plugins,
  Metrics,
  Events,
} from "./components";
export function Detail({
  asset: a,
  selection: s,
  now,
}: {
  asset: Asset;
  selection: Selection;
  now: number;
}) {
  const p = a.processes.find((p) => p.id === s.process),
    plugin = a.plugins.find((p) => p.id === s.plugin);
  const localDemo = a.collection_scope === "local-demo";
  const tab = ["overview", "processes", "plugins", "observability"].includes(
    s.tab || "",
  )
    ? s.tab
    : "overview";
  return (
    <>
      <div className="asset-evidence">
        <div className="detail-title">
          <span className="asset-icon large">
            <Server size={28} />
          </span>
          <div>
            <h1>{a.asset.name}</h1>
            <p>
              {a.asset.kind === "bm"
                ? "Bare metal"
                : a.asset.kind === "vm"
                  ? "Virtual machine"
                  : "Unknown asset type"}{" "}
              <span> / </span> {a.asset.zone} <span> / </span> {a.asset.address}
            </p>
          </div>
          <Badge state={health(a, now)} />
        </div>
        <Source asset={a} now={now} />
        {isStale(a, now) && (
          <div className="notice">
            <TriangleAlert size={17} />
            This observation is over 2 minutes old. Values and recorded state (
            {a.asset.health}) may no longer reflect this asset.
          </div>
        )}
      </div>
      <nav className="tabs" aria-label="Asset sections">
        {["overview", "processes", "plugins", "observability"].map((t) => (
          <a
            key={t}
            href={link(a.asset.id, t)}
            aria-current={tab === t ? "page" : undefined}
          >
            {localDemo && t === "plugins" ? "components" : t}
            {t === "processes" && <span>{a.processes.length}</span>}
            {t === "plugins" && <span>{a.plugins.length}</span>}
          </a>
        ))}
      </nav>
      {tab === "overview" && (
        <>
          <AssetGuidance asset={a} now={now} />
          <div className="stats">
            <Stat
              title="CPU utilization"
              value={percent(a.asset.cpu_percent)}
              caption="Measured host total · normalized"
              icon={<Cpu size={18} />}
            />
            <Stat
              title="Memory used"
              value={bytes(a.asset.memory_used_bytes)}
              caption={`${bytes(a.asset.memory_bytes)} reported capacity`}
              icon={<Database size={18} />}
            />
            <Stat
              title="Host uptime"
              value={duration(a.asset.uptime_seconds)}
              caption="As reported at collection"
              icon={<Clock3 size={18} />}
            />
            <Stat
              title={localDemo ? "Application processes" : "Owned processes"}
              value={a.processes.length}
              caption={`${a.plugins.length} ${localDemo ? "component" : "plugin"} records supplied`}
              icon={<GitBranch size={18} />}
            />
          </div>
          <div className="two-col">
            <Panel
              title="Asset identity"
              subtitle="Reported inventory, separate from utilization"
            >
              <Facts
                items={[
                  ["Asset ID", a.asset.id],
                  ["Operating system", a.asset.os],
                  ["Agent version", a.asset.agent_version],
                  [
                    "CPU capacity",
                    a.asset.cpu_count === null
                      ? "Unavailable"
                      : `${a.asset.cpu_count} logical CPUs`,
                  ],
                  ["Memory capacity", bytes(a.asset.memory_bytes)],
                  ["Recorded health", a.asset.health],
                ]}
              />
            </Panel>
            <Panel
              title={
                localDemo
                  ? "Application relationships"
                  : "Managed relationships"
              }
              subtitle="Follow the explicit ownership graph"
            >
              <div className="relationships">
                <div>
                  <span className="asset-icon">
                    <Server size={22} />
                  </span>
                  <b>{a.asset.name}</b>
                  <small>Asset</small>
                </div>
                <ArrowDown size={18} />
                <a href={link(a.asset.id, "processes")}>
                  <GitBranch size={20} />
                  <b>
                    {a.processes.length} {localDemo ? "application" : "owned"}{" "}
                    processes
                  </b>
                  <ChevronRight size={16} />
                </a>
                <a href={link(a.asset.id, "plugins")}>
                  <Box size={20} />
                  <b>
                    {a.plugins.length} {localDemo ? "components" : "plugins"}
                  </b>
                  <ChevronRight size={16} />
                </a>
              </div>
            </Panel>
          </div>
          <Panel
            title="Recent events"
            subtitle="Events included in this collection"
          >
            <Events assets={[a]} now={now} />
          </Panel>
        </>
      )}
      {tab === "processes" && (
        <Panel
          title={
            localDemo
              ? "Application process hierarchy"
              : "Owned process hierarchy"
          }
          subtitle="Explicit parent IDs only. Per-process CPU is one-core based and can exceed 100%."
        >
          <Processes assets={[a]} now={now} />
        </Panel>
      )}
      {tab === "plugins" && (
        <Panel
          title={localDemo ? "Application components" : "Plugin lifecycle"}
          subtitle={
            localDemo
              ? "Demo-supervised application components; Faultkeep generations do not apply."
              : "Generations describe desired and observed identity; a match alone does not imply readiness."
          }
        >
          <Plugins assets={[a]} now={now} />
        </Panel>
      )}
      {tab === "observability" && (
        <>
          <ObservabilityCharts key={a.asset.id} assets={[a]} now={now} />
          <details className="raw-observations">
            <summary>View raw metric samples and event records</summary>
            <Panel
              title="Metric samples"
              subtitle="Point-in-time observations. Cumulative counters are not rates."
            >
              <Metrics assets={[a]} now={now} />
            </Panel>
            <Panel title="Collected events">
              <Events assets={[a]} now={now} />
            </Panel>
          </details>
        </>
      )}
      {(s.process || s.plugin) && (
        <EntityDialog
          asset={a}
          process={p}
          plugin={plugin}
          kind={s.process ? "process" : "plugin"}
          now={now}
        />
      )}
    </>
  );
}
function EntityDialog({
  asset: a,
  process: p,
  plugin,
  kind,
  now,
}: {
  asset: Asset;
  process?: Process;
  plugin?: Plugin;
  kind: string;
  now: number;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    const previous = document.activeElement as HTMLElement;
    dialog?.showModal();
    return () => {
      dialog?.close();
      if (previous?.isConnected) previous.focus({ preventScroll: true });
      else
        document.getElementById("main-content")?.focus({ preventScroll: true });
    };
  }, []);
  const close = () => {
    location.hash = link(
      a.asset.id,
      kind === "process" ? "processes" : "plugins",
    );
  };
  return (
    <dialog
      ref={ref}
      className="entity-dialog"
      aria-labelledby="entity-title"
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <div className="dialog-heading">
        <span className="eyebrow">
          {kind === "plugin" && a.collection_scope === "local-demo"
            ? "component"
            : kind}{" "}
          inspection
        </span>
        <button onClick={close} aria-label="Close details">
          <X size={20} />
        </button>
      </div>
      <h2 id="entity-title">{p?.name || plugin?.id || "Entity unavailable"}</h2>
      <a className="back-link" onClick={close} href={link(a.asset.id)}>
        <Server size={14} />
        {a.asset.name}
      </a>
      <Source asset={a} now={now} />
      {p && (
        <>
          <Badge state={p.state} />
          <Facts
            items={[
              ["Stable identity", p.id],
              [
                "PID / PPID",
                `${p.pid ?? "Unavailable"} / ${p.ppid ?? "Unavailable"}`,
              ],
              ["CPU (one core = 100%)", percent(p.cpu_percent)],
              ["Resident memory", bytes(p.rss_bytes)],
              ["Uptime", duration(p.uptime_seconds)],
              ["Started at", p.started_at],
              ["Ownership evidence", p.ownership],
              [
                "Parent",
                p.parent_id ? (
                  <a
                    href={link(a.asset.id, "processes", {
                      process: p.parent_id,
                    })}
                  >
                    {a.processes.find((x) => x.id === p.parent_id)?.name}
                  </a>
                ) : (
                  "No parent in supplied inventory"
                ),
              ],
            ]}
          />
          <h3>
            Associated{" "}
            {a.collection_scope === "local-demo" ? "components" : "plugins"}
          </h3>
          {p.plugin_ids.length ? (
            p.plugin_ids.map((id) => (
              <a
                className="relation-row"
                key={id}
                href={link(a.asset.id, "plugins", { plugin: id })}
              >
                <Box size={17} />
                {id}
                <ArrowUpRight size={16} />
              </a>
            ))
          ) : (
            <p className="muted">No explicit plugin association supplied.</p>
          )}
        </>
      )}
      {plugin && (
        <>
          <Badge state={plugin.state} />
          <Facts
            items={[
              ["Desired generation", plugin.desired_generation ?? "Unknown"],
              ["Current generation", plugin.current_generation ?? "Unknown"],
              [
                "Convergence",
                plugin.current_generation === null ||
                plugin.desired_generation === null
                  ? "Unknown"
                  : drift(plugin)
                    ? "Generation mismatch"
                    : "Generations match",
              ],
            ]}
          />
          <h3>Associated processes</h3>
          {a.processes.some((p) => p.plugin_ids.includes(plugin.id)) ? (
            a.processes
              .filter((p) => p.plugin_ids.includes(plugin.id))
              .map((p) => (
                <a
                  className="relation-row"
                  key={p.id}
                  href={link(a.asset.id, "processes", { process: p.id })}
                >
                  <Terminal size={17} />
                  {p.name} · PID {p.pid ?? "unavailable"}
                  <ArrowUpRight size={16} />
                </a>
              ))
          ) : (
            <p className="muted">
              No evidenced PID association. Plugin metrics alone cannot
              establish process ownership.
            </p>
          )}
        </>
      )}
      {!p && !plugin && (
        <Empty title="Entity not in this snapshot">
          It may have disappeared since the link was created. Return to the
          asset to inspect the latest collection.
        </Empty>
      )}
    </dialog>
  );
}
