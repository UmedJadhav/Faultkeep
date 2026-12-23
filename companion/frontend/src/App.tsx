import { Select } from "./Select";
import "./overview-ledger.css";
import { StartHere } from "./Workflow";
import { lazy, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Box,
  ChevronRight,
  CircleHelp,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  Layers3,
  ListFilter,
  LockKeyhole,
  Radio,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  TriangleAlert,
  X,
} from "lucide-react";
import { drift, health, isStale, snapshotAdapter, timestamp } from "./data";
import type { DataAdapter, Fleet } from "./data";
import { labels, link, nav, route } from "./navigation";
import {
  Empty,
  Stat,
  AssetTable,
  Events,
  Metrics,
  Processes,
  Plugins,
  Panel,
  AttentionQueue,
  CollectionLedger,
} from "./components";
import { ObservabilityCharts } from "./ObservabilityCharts";
import { Detail } from "./AssetDetail";
import { simulate, scenarios } from "./demo";
import { DeferredPanel } from "./DeferredPanel";
import { SectionSkeleton } from "./SectionSkeleton";
import { usePageVisible } from "./usePageVisible";
import { LocalDemoControls } from "./LocalDemoControls";
import type { Scenario } from "./demo";
import { DemoStudio } from "./DemoStudio";
import { CommandPalette } from "./CommandPalette";
const IndiaWalkthrough = lazy(() =>
  import("./IndiaWalkthrough").then((module) => ({
    default: module.IndiaWalkthrough,
  })),
);
export default function App({
  adapter = snapshotAdapter,
}: {
  adapter?: DataAdapter;
}) {
  const [current, setCurrent] = useState(route);
  const [sourceFleet, setFleet] = useState<Fleet>();
  const [scenario, setScenario] = useState<Scenario>("snapshot");
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const visible = usePageVisible();
  const lastStep = scenarios[scenario].steps.length - 1;
  const [zone, setZone] = useState("all");
  const [quick, setQuick] = useState("all");
  const [advanced, setAdvanced] = useState(false);
  const [refreshNote, setRefreshNote] = useState("");
  const [sort, setSort] = useState("name");
  const fleet = useMemo(
    () => (sourceFleet ? simulate(sourceFleet, scenario, step) : undefined),
    [sourceFleet, scenario, step],
  );
  useEffect(() => {
    if (!playing || !visible || sourceFleet?.mode !== "demo") return;
    const timer = setInterval(
      () => setStep((s) => Math.min(lastStep, s + 1)),
      4000,
    );
    return () => clearInterval(timer);
  }, [playing, visible, lastStep, sourceFleet?.mode]);
  useEffect(() => {
    if (step >= lastStep) setPlaying(false);
  }, [step, lastStep]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const activeRequest = useRef<AbortController | null>(null);
  const automaticRequest = useRef(false);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("all");
  const [status, setStatus] = useState("all");
  const [clock, setClock] = useState(Date.now() / 1000);
  const [obsTab, setObsTab] = useState("charts");
  useEffect(() => {
    const update = () => {
      setCurrent(route());
    };
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    activeRequest.current = controller;
    const automatic = automaticRequest.current;
    automaticRequest.current = false;
    setLoading(true);
    setError("");
    adapter
      .load(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setFleet(data);
          if (revision > 0 && !automatic)
            setRefreshNote(
              data.mode === "demo"
                ? "Snapshot refreshed. The demo clock stays fixed."
                : "Snapshot refreshed. Check collection times for freshness.",
            );
          setClock(Date.now() / 1000);
        }
      })
      .catch((e) => {
        if (!controller.signal.aborted) {
          setError(e instanceof Error ? e.message : "Snapshot unavailable");
          setAutoRefresh(false);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [adapter, revision]);
  useEffect(() => {
    if (
      !autoRefresh ||
      !visible ||
      loading ||
      error ||
      sourceFleet?.mode !== "snapshot"
    )
      return;
    const timer = setTimeout(() => {
      automaticRequest.current = true;
      setRevision((v) => v + 1);
    }, 5000);
    return () => clearTimeout(timer);
  }, [autoRefresh, visible, loading, error, sourceFleet, revision]);
  useEffect(() => {
    if (!visible && autoRefresh) {
      activeRequest.current?.abort();
      setLoading(false);
    }
  }, [visible, autoRefresh]);
  useEffect(() => {
    if (!visible || sourceFleet?.mode !== "snapshot") return;
    setClock(Date.now() / 1000);
    const id = setInterval(() => setClock(Date.now() / 1000), 10000);
    return () => clearInterval(id);
  }, [visible, sourceFleet?.mode]);
  const now = fleet?.mode === "demo" ? fleet.served_at : clock;
  const assets = fleet?.assets ?? [];
  const localDemo =
    fleet?.mode === "snapshot" &&
    assets.some((a) => a.collection_scope === "local-demo");
  const pageLabel =
    localDemo && current.page === "plugins"
      ? "Components"
      : labels[current.page];
  const selected = assets.find((a) => a.asset.id === current.selection?.asset);
  const ready = assets.filter((a) => health(a, now) === "ready").length;
  const stale = assets.filter((a) => isStale(a, now)).length;
  const mismatches = assets.flatMap((a) => a.plugins).filter(drift).length;
  const filtered = assets.filter(
    (a) =>
      (quick === "all" ||
        (quick === "stale"
          ? isStale(a, now)
          : health(a, now) !== "ready" || a.plugins.some(drift))) &&
      (zone === "all" || a.asset.zone === zone) &&
      (kind === "all" || a.asset.kind === kind) &&
      (status === "all" || health(a, now) === status) &&
      `${a.asset.name} ${a.asset.id} ${a.asset.address} ${a.asset.zone}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  filtered.sort((a, b) =>
    sort === "cpu"
      ? (b.asset.cpu_percent ?? -1) - (a.asset.cpu_percent ?? -1)
      : sort === "freshness"
        ? a.observed_at - b.observed_at
        : a.asset.name.localeCompare(b.asset.name),
  );
  const resetFilters = () => {
    setQuick("all");
    setQuery("");
    setKind("all");
    setStatus("all");
    setZone("all");
  };
  const page = current.page;
  useEffect(() => {
    if (current.selection?.process || current.selection?.plugin) return;
    document.getElementById("main-content")?.focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }, [current.page, current.selection?.asset]);
  useEffect(() => {
    if (!refreshNote) return;
    const timer = setTimeout(() => setRefreshNote(""), 4500);
    return () => clearTimeout(timer);
  }, [refreshNote]);
  return (
    <div className="app">
      <a
        className="skip"
        href="#main-content"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById("main-content")?.focus();
        }}
      >
        Skip to content
      </a>
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <span>
            <Layers3 size={24} />
          </span>
          faultkeep<span className="brand-dot">.</span>
        </a>
        <div className="workspace">
          <span className="workspace-icon">F</span>
          <div>
            Fleet workspace<small>Companion console</small>
          </div>
          <LockKeyhole size={14} />
        </div>
        <div className="nav-label">WORKSPACE</div>
        <nav aria-label="Main navigation">
          {nav.map(([key, label, Icon]) => (
            <a
              key={key}
              href={`#${key}`}
              aria-current={page === key ? "page" : undefined}
            >
              <Icon size={19} />
              {localDemo && key === "plugins" ? "Components" : label}
              {key === "assets" && fleet && (
                <span className="nav-count">{assets.length}</span>
              )}
            </a>
          ))}
          <a href="#controller">
            <LockKeyhole size={19} />
            Authenticated controller
          </a>
        </nav>
        <div className="sidebar-bottom">
          <div className="read-only">
            <ShieldCheck size={19} />
            <div>
              Built for inspection
              <small>
                {localDemo
                  ? "Controlled local workload"
                  : "Read-only workspace"}
              </small>
            </div>
          </div>
          <a
            href="#about"
            onClick={(e) => {
              e.preventDefault();
              document
                .getElementById("about-dialog")
                ?.dispatchEvent(new Event("show-about"));
            }}
          >
            <CircleHelp size={17} />
            About this companion
            <ExternalLink size={13} />
          </a>
          <div className="profile">
            <span>FK</span>
            <div>
              Local observer<small>No account connected</small>
            </div>
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div>
            Workspace <ChevronRight size={13} />{" "}
            <b>{current.selection ? "Assets" : pageLabel}</b>
            {current.selection && (
              <>
                <ChevronRight size={13} />
                <span>{selected?.asset.name || current.selection.asset}</span>
              </>
            )}
          </div>
          <CommandPalette assets={assets} />
          <button
            className="help-trigger"
            onClick={() =>
              document
                .getElementById("about-dialog")
                ?.dispatchEvent(new Event("show-about"))
            }
            aria-label="Help and terminology"
          >
            <CircleHelp size={17} />
            <span>Help</span>
          </button>
          <span className="readonly-label">
            <LockKeyhole size={13} />
            {localDemo ? "Local demo" : "Read-only"}
          </span>
        </header>
        <main id="main-content" tabIndex={-1}>
          <div
            className={`mode-banner ${fleet?.mode === "demo" ? "demo" : ""}`}
          >
            <span>
              <span className="mode-dot" />
              {fleet?.mode === "demo" ? (
                <>
                  <b>DEMO WORKSPACE</b> Synthetic fixtures ·{" "}
                  {scenario === "snapshot" ? "frozen at" : "simulation clock"}{" "}
                  {timestamp(fleet.served_at)}
                </>
              ) : (
                <>
                  <b>LOCAL SNAPSHOTS</b>{" "}
                  {fleet
                    ? `File-backed observations · ${autoRefresh ? "auto-refresh enabled" : "manually refreshed"}`
                    : "Connecting to the snapshot service"}
                </>
              )}
            </span>
            <span className="banner-end">
              {fleet?.mode === "demo"
                ? "No live infrastructure connected"
                : "No remote credentials in this browser"}
            </span>
          </div>
          {localDemo && (
            <>
              <div className="local-demo-notice">
                Measured local application demo. Processes belong to the demo
                supervisor; components are not authenticated or enrolled
                Faultkeep plugins. Host classification and health remain unknown
                when not measured.
              </div>
              {page === "overview" && !current.selection && (
                <LocalDemoControls />
              )}
            </>
          )}
          {fleet?.mode === "demo" && (
            <DemoStudio
              scenario={scenario}
              step={step}
              playing={playing}
              onScenario={(s) => {
                setScenario(s);
                setStep(0);
                setPlaying(false);
                resetFilters();
                if (s === "india" || scenario === "india")
                  location.hash = "#overview";
              }}
              onStep={(s) => {
                setStep(s);
                setPlaying(false);
              }}
              onPlay={() => setPlaying((p) => !p)}
            />
          )}
          {refreshNote && (
            <div className="feedback-toast" role="status">
              <CheckCircle2 size={16} />
              {refreshNote}
              <button
                onClick={() => setRefreshNote("")}
                aria-label="Dismiss refresh message"
              >
                <X size={14} />
              </button>
            </div>
          )}
          {error && (
            <div role="alert" className="error">
              <TriangleAlert size={20} />
              <div>
                <b>Could not load the snapshot</b>
                <p>{error}</p>
                {fleet && (
                  <p>
                    Showing the last successful response. Refresh failed;
                    collection timestamps still apply.
                  </p>
                )}
              </div>
              <button onClick={() => setRevision((v) => v + 1)}>Retry</button>
            </div>
          )}
          <div className="page-heading">
            <div>
              {current.selection ? (
                <a className="back-link" href="#assets">
                  ← Back to assets
                </a>
              ) : (
                <>
                  <span className="eyebrow">
                    INFRASTRUCTURE /{" "}
                    {page === "overview" ? "AT A GLANCE" : "INSPECTION"}
                  </span>
                  <h1>{pageLabel}</h1>
                  <p>
                    {page === "overview"
                      ? localDemo
                        ? "Measured observations from your local application and its supervised processes."
                        : "A clear view of your fleet, from metal to managed processes."
                      : page === "assets"
                        ? "Explore every asset and the workloads it owns."
                        : page === "processes"
                          ? localDemo
                            ? "Inspect processes retained by the local demo supervisor."
                            : "Trace processes explicitly owned by Faultkeep."
                          : page === "plugins"
                            ? localDemo
                              ? "Inspect application components; Faultkeep generations do not apply."
                              : "Inspect lifecycle state and generation convergence across your fleet."
                            : "Follow collected events and point-in-time runtime samples."}
                  </p>
                </>
              )}
            </div>
            <button
              className="refresh"
              disabled={loading}
              onClick={() => setRevision((v) => v + 1)}
            >
              <RefreshCw size={15} className={loading ? "spin" : ""} />
              {loading ? "Loading…" : "Refresh snapshot"}
            </button>
          </div>
          {fleet?.mode === "snapshot" && (
            <div className="snapshot-refresh-controls">
              <label>
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => {
                    setAutoRefresh(e.target.checked);
                    if (!e.target.checked) {
                      activeRequest.current?.abort();
                      setLoading(false);
                    }
                  }}
                />{" "}
                Auto-refresh every 5 seconds
              </label>
              <span>
                {autoRefresh
                  ? visible
                    ? "Waits for each response before scheduling the next refresh"
                    : "Paused while this tab is hidden"
                  : "Manual refresh"}
              </span>
            </div>
          )}
          <div className="sr-only" role="status">
            {loading
              ? "Loading snapshot"
              : error
                ? "Snapshot load failed"
                : `${assets.length} assets loaded`}
          </div>
          {loading && !fleet ? (
            <SectionSkeleton section={labels[page]} />
          ) : (
            fleet && (
              <>
                {!!fleet.errors.length && (
                  <div role="alert" className="notice">
                    <TriangleAlert size={18} />
                    <div>
                      <b>
                        Partial collection · {fleet.errors.length} source
                        issue(s)
                      </b>
                      {fleet.errors.map((e, i) => (
                        <p key={i}>{e}</p>
                      ))}
                    </div>
                  </div>
                )}
                {current.selection ? (
                  selected ? (
                    <Detail
                      asset={selected}
                      selection={current.selection}
                      now={now}
                    />
                  ) : (
                    <Empty title="Asset unavailable">
                      This asset is absent from the current snapshot.{" "}
                      <a href="#assets">Return to inventory</a>.
                    </Empty>
                  )
                ) : assets.length === 0 ? (
                  <Empty title="Your fleet is waiting">
                    No asset snapshots are available. Start the server with
                    --demo to explore, or supply validated snapshots with
                    --snapshot.
                  </Empty>
                ) : (
                  <>
                    {page === "overview" && (
                      <>
                        {fleet.mode === "demo" &&
                          scenario === "india" &&
                          sourceFleet && (
                            <DeferredPanel label="India walkthrough">
                              <IndiaWalkthrough
                                base={sourceFleet}
                                fleet={fleet}
                                step={step}
                                onStep={(value) => {
                                  setStep(value);
                                  setPlaying(false);
                                }}
                              />
                            </DeferredPanel>
                          )}
                        <div className="overview-primary">
                          <AttentionQueue assets={assets} now={now} />
                          <CollectionLedger assets={assets} now={now} />
                        </div>
                        <div className="stats overview-stats">
                          <Stat
                            title="Total assets"
                            value={assets.length.toString().padStart(2, "0")}
                            caption={`${assets.filter((a) => a.asset.kind === "bm").length} bare metal · ${assets.filter((a) => a.asset.kind === "vm").length} virtual machines`}
                            icon={<Server size={18} />}
                          />
                          <Stat
                            title="Ready assets"
                            value={ready.toString().padStart(2, "0")}
                            caption={
                              <>
                                <span className="green">●</span> Fresh
                                collections only
                              </>
                            }
                            icon={<ShieldCheck size={18} />}
                          />
                          <Stat
                            title={
                              localDemo
                                ? "Application processes"
                                : "Owned processes"
                            }
                            value={assets.reduce(
                              (n, a) => n + a.processes.length,
                              0,
                            )}
                            caption="Explicitly supplied ownership"
                            icon={<GitBranch size={18} />}
                          />
                          <Stat
                            title="Needs a closer look"
                            value={assets
                              .filter(
                                (a) =>
                                  health(a, now) !== "ready" ||
                                  a.plugins.some(drift),
                              )
                              .length.toString()
                              .padStart(2, "0")}
                            caption={`${stale} stale asset · ${mismatches} generation mismatch`}
                            icon={<TriangleAlert size={18} />}
                          />
                        </div>
                        <div className="overview-workflow">
                          <StartHere
                            attention={
                              assets.filter(
                                (a) =>
                                  health(a, now) !== "ready" ||
                                  a.plugins.some(drift),
                              ).length
                            }
                            onAttention={() => {
                              resetFilters();
                              setQuick("attention");
                              location.hash = "#assets";
                            }}
                          />
                        </div>
                        <Panel
                          title="Fleet inventory"
                          subtitle="Your infrastructure, with collection freshness in view"
                          action={
                            <a className="text-action" href="#assets">
                              View all assets <ArrowRight size={14} />
                            </a>
                          }
                        >
                          <AssetTable assets={assets.slice(0, 6)} now={now} />
                        </Panel>
                        <Panel
                          title="Latest activity"
                          subtitle="Most recent events across supplied snapshots"
                          action={
                            <a className="text-action" href="#observability">
                              All observations <ArrowRight size={14} />
                            </a>
                          }
                        >
                          <Events assets={assets} now={now} limit={4} />
                        </Panel>
                      </>
                    )}
                    {page === "assets" && (
                      <Panel
                        title="All assets"
                        subtitle={`${filtered.length} of ${assets.length} assets`}
                      >
                        <div
                          className="inventory-shortcuts"
                          role="group"
                          aria-label="Quick asset filters"
                        >
                          {[
                            ["all", "All assets"],
                            ["attention", "Needs attention"],
                            ["stale", "Old observations"],
                          ].map(([id, label]) => (
                            <button
                              key={id}
                              aria-pressed={quick === id}
                              onClick={() => {
                                resetFilters();
                                setQuick(id);
                              }}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                        <div className="filters">
                          <label className="search">
                            <Search size={17} />
                            <input
                              aria-label="Search assets"
                              placeholder="Search name, address or location…"
                              value={query}
                              onChange={(e) => setQuery(e.target.value)}
                            />
                            {query && (
                              <button
                                onClick={() => setQuery("")}
                                aria-label="Clear search"
                              >
                                <X size={15} />
                              </button>
                            )}
                          </label>
                          <button
                            className="filter-reveal"
                            aria-expanded={advanced}
                            aria-controls="advanced-filters"
                            onClick={() => setAdvanced((v) => !v)}
                          >
                            <ListFilter size={15} />
                            More filters & sorting
                          </button>
                        </div>
                        <div
                          id="advanced-filters"
                          className="filters advanced-filters"
                          hidden={!advanced}
                        >
                          <label>
                            <span className="filter-label">Machine type</span>
                            <Select
                              aria-label="Asset type"
                              value={kind}
                              onChange={(e) => setKind(e.target.value)}
                            >
                              <option value="all">All asset types</option>
                              <option value="bm">Bare metal</option>
                              <option value="vm">Virtual machine</option>
                              <option value="unknown">Unknown type</option>
                            </Select>
                          </label>
                          <label>
                            <span className="filter-label">Status</span>
                            <Select
                              aria-label="Asset status"
                              value={status}
                              onChange={(e) => setStatus(e.target.value)}
                            >
                              <option value="all">All statuses</option>
                              {Array.from(
                                new Set(assets.map((a) => health(a, now))),
                              )
                                .sort()
                                .map((s) => (
                                  <option key={s} value={s}>
                                    {s}
                                  </option>
                                ))}
                            </Select>
                          </label>
                          <label>
                            <span className="filter-label">Location</span>
                            <Select
                              aria-label="Asset location"
                              value={zone}
                              onChange={(e) => setZone(e.target.value)}
                            >
                              <option value="all">All locations</option>
                              {Array.from(
                                new Set(assets.map((a) => a.asset.zone)),
                              )
                                .sort()
                                .map((z) => (
                                  <option key={z}>{z}</option>
                                ))}
                            </Select>
                          </label>
                          <label>
                            <span className="filter-label">Sort order</span>
                            <Select
                              aria-label="Sort assets"
                              value={sort}
                              onChange={(e) => setSort(e.target.value)}
                            >
                              <option value="name">Name A–Z</option>
                              <option value="cpu">Highest CPU first</option>
                              <option value="freshness">
                                Oldest collection first
                              </option>
                            </Select>
                          </label>
                        </div>
                        {(query ||
                          kind !== "all" ||
                          status !== "all" ||
                          quick !== "all" ||
                          zone !== "all") && (
                          <div className="filter-summary">
                            <div
                              className="filter-chips"
                              aria-label="Active filters"
                            >
                              {[
                                [
                                  query ? `Search: ${query}` : "",
                                  () => setQuery(""),
                                ],
                                [
                                  kind !== "all" ? `Type: ${kind}` : "",
                                  () => setKind("all"),
                                ],
                                [
                                  status !== "all" ? `Status: ${status}` : "",
                                  () => setStatus("all"),
                                ],
                                [
                                  zone !== "all" ? `Location: ${zone}` : "",
                                  () => setZone("all"),
                                ],
                                [
                                  quick !== "all"
                                    ? `View: ${quick === "stale" ? "Old observations" : "Needs attention"}`
                                    : "",
                                  () => setQuick("all"),
                                ],
                              ].map(([label, clear]) =>
                                label ? (
                                  <button
                                    key={String(label)}
                                    onClick={clear as () => void}
                                    aria-label={`Remove ${label} filter`}
                                  >
                                    {String(label)}
                                    <X size={12} />
                                  </button>
                                ) : null,
                              )}
                            </div>
                            <button onClick={resetFilters}>
                              Reset filters
                            </button>
                          </div>
                        )}
                        {filtered.length ? (
                          <AssetTable assets={filtered} now={now} />
                        ) : (
                          <Empty title="No matching assets">
                            <button onClick={resetFilters}>
                              Clear filters
                            </button>
                          </Empty>
                        )}
                      </Panel>
                    )}
                    {page === "processes" && (
                      <Panel
                        title="Process ownership"
                        subtitle="Snapshot hierarchy · CPU is one-core based · open an asset for collection time and freshness"
                      >
                        <Processes assets={assets} now={now} />
                      </Panel>
                    )}
                    {page === "plugins" && (
                      <Panel
                        title={
                          localDemo
                            ? "Application components"
                            : "Plugin generations"
                        }
                        subtitle={
                          localDemo
                            ? "Local application components · not enrolled Faultkeep plugins"
                            : `${mismatches} observed mismatch(es) · inspect the asset for freshness before interpreting state`
                        }
                      >
                        <Plugins assets={assets} now={now} />
                      </Panel>
                    )}
                    {page === "observability" && (
                      <>
                        <div className="notice subtle">
                          <Radio size={17} />
                          Samples and events retain their collection time at the
                          asset. No rates or historical trends are inferred from
                          a single snapshot.
                        </div>
                        <div
                          className="tabs"
                          role="group"
                          aria-label="Observation type"
                        >
                          <button
                            aria-pressed={obsTab === "charts"}
                            onClick={() => setObsTab("charts")}
                          >
                            Charts
                          </button>
                          <button
                            aria-pressed={obsTab === "events"}
                            onClick={() => setObsTab("events")}
                          >
                            Events
                          </button>
                          <button
                            aria-pressed={obsTab === "metrics"}
                            onClick={() => setObsTab("metrics")}
                          >
                            Metrics
                          </button>
                        </div>
                        {obsTab === "charts" ? (
                          <ObservabilityCharts assets={assets} now={now} />
                        ) : (
                          <Panel
                            title={
                              obsTab === "events"
                                ? "Collected events"
                                : "Metric samples"
                            }
                          >
                            {obsTab === "events" ? (
                              <Events assets={assets} now={now} />
                            ) : (
                              <Metrics assets={assets} now={now} />
                            )}
                          </Panel>
                        )}
                      </>
                    )}
                  </>
                )}
              </>
            )
          )}
          <footer>
            <span>
              <ShieldCheck size={13} />
              Faultkeep companion <span>·</span> Inspection only
            </span>
            <span>
              Capacity ≠ utilization <span>·</span> Missing data stays
              unavailable
            </span>
          </footer>
        </main>
      </div>
      <About />
    </div>
  );
}
function About() {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    const show = () => d.showModal();
    d.addEventListener("show-about", show);
    return () => d.removeEventListener("show-about", show);
  }, []);
  return (
    <dialog
      id="about-dialog"
      ref={ref}
      className="entity-dialog"
      aria-labelledby="about-title"
    >
      <div className="dialog-heading">
        <span className="eyebrow">ABOUT THE COMPANION</span>
        <button onClick={() => ref.current?.close()} aria-label="Close about">
          <X size={20} />
        </button>
      </div>
      <h2 id="about-title">A quick guide to your fleet</h2>
      <p>
        Start with Assets to find a machine. Open it to inspect its processes
        and plugins, then use Observability to understand its measurements and
        events.
      </p>
      <dl className="help-glossary">
        <dt>Asset</dt>
        <dd>
          A machine. Bare metal is a physical server; a virtual machine runs on
          virtual hardware.
        </dd>
        <dt>Process</dt>
        <dd>
          A running program explicitly reported as owned by Faultkeep. A PID is
          its operating-system process number.
        </dd>
        <dt>Plugin</dt>
        <dd>
          A workload managed by Faultkeep. Open it to see its lifecycle and any
          evidenced process links.
        </dd>
        <dt>Generation</dt>
        <dd>
          A version number. Desired is the requested version; current is the
          version reported by the plugin. Matching versions alone do not prove
          readiness.
        </dd>
        <dt>Stale / old observation</dt>
        <dd>
          The collection is over two minutes old. Its values may be outdated;
          this does not prove the machine stopped.
        </dd>
        <dt>Not measured</dt>
        <dd>
          The source did not provide a measurement. It does not mean zero usage.
        </dd>
      </dl>
      <details className="integration-help">
        <summary>Data sources and demo limitations</summary>
        <p>
          Demo scenarios change synthetic fixtures only. Snapshot mode reads
          local files. No remote collector, authentication, tenant isolation or
          billing is implemented here. Collection timestamps and provenance
          remain available on every asset. See companion/README.md for
          integration requirements.
        </p>
      </details>
      <div className="notice subtle">
        <LockKeyhole size={17} />
        Read-only by design. No restart, delete or drain controls.
      </div>
    </dialog>
  );
}
