# Faultkeep companion

A React + TypeScript inspection console for BM/VM assets, explicitly owned processes, plugin lifecycle/generations, and collected metrics/events. The general companion is read-only. Synthetic demonstrations are visibly labeled and run without a lab or Rust build. A separate opt-in macOS launcher supplies measured local application traffic and narrowly scoped workload controls, described below. No fleet restart, drain, delete, authentication, tenancy, billing, or remote credential handling is implemented.

## Run the demo

Requirements: the Node.js and pnpm versions pinned in `frontend/package.json` (currently Node.js 24.19.0 and pnpm 11.19.0), Python 3.9+. Commands below start from the Faultkeep repository root.

```sh
cd companion/frontend
pnpm install --frozen-lockfile
pnpm build
cd ..
python3 server.py --demo
```

Open **http://127.0.0.1:8765** (use this address, not `localhost`; Host validation is intentional). The server binds only to loopback. Refresh rereads data but does not alter workloads. Stop with Ctrl-C. `--port` changes the local port.

The six demo assets include BM and VM inventory, an awaiting generation, stale observations, and an asset without collected processes/metrics. Every demo response uses 2026-09-29 10:00:00 UTC as its reference clock. Snapshot tour keeps that clock frozen. Guided scenarios advance an explicitly labeled simulation clock; Refresh does not advance it. The TypeScript JSON fixture is a test contract copy of `model.demo()`, not a silent fallback when the API fails.

Development: run the Python server as above, then in `frontend/` run `pnpm dev`. Vite listens on 127.0.0.1:5173 and proxies only `/api` to the fixed loopback server at port 8765. Production build output is served directly by Python with a same-origin CSP and no external fonts/scripts. No arbitrary target URL or browser secrets are accepted.

## Interactive product tour

Use the **Demo scenario** selector to choose:

- **Snapshot tour**: the original collection, including stale and unavailable data.
- **Follow a rollout**: steady state → new desired generation → awaiting readiness → generation convergence. Inspect the affected asset to see generations and lifecycle update together.
- **A silent agent**: a fresh collection ages through a delayed heartbeat and stale state, then recovers. The recorded ready state is never substituted for current freshness.
- **India datacentre walkthrough**: twelve fictional bare-metal servers across Mumbai, Bengaluru, Delhi NCR and Chennai. Follow correlated CPU, queue, throughput, tail-latency and temperature changes, regional traffic shifts, missing memory samples, a frozen/stale collection, and rollout recovery. City cards and the schematic select a datacentre; signal/window selectors, historical points and the story slider support investigation and replay. Rack links open the same detailed inventory, processes, components and metrics used elsewhere in the UI. This is a bounded representative scenario, not an exhaustive model of real-world failures.

Use Play/Pause (four seconds per stage), Next stage, the individual stage buttons, or Replay. Selecting another scenario resets its stage. Scenarios are pure, deterministic transformations of synthetic demo data in this browser; they do not send requests or mutate files/workloads. They are unavailable in snapshot mode. Returning to Snapshot tour restores the original fixture. Refresh preserves the selected story/stage; reloading the page resets the tour.

India history also offers mean available-node memory utilization. Regional signals disclose contributor count, unavailable count, included stale observations, and the oldest contributing collection timestamp. Missing metrics never become zero. Memory percentages are calculated per available node before averaging; a changing contributor set can change the mean. The Bengaluru load stage has only two memory contributors, while the Chennai collection-gap stage includes one explicitly stale observation. Graph-point tooltips disclose each historical point's coverage.

Hover or keyboard-focus an India graph point to preview its stage, value, units
and contributor coverage without changing the story. Click or press Enter/Space
to rewind. Changing the region, signal, window or story stage resets the preview
to the latest sample in that context; it never carries a value from another city.

Open **Search workspace** or press **Cmd/Ctrl+K** to find assets, processes, plugins and pages. Arrow keys select results, Enter opens them, and Escape dismisses search. Asset inventory supports name/address/location search, type/status/location filters and sorting by name, highest measured CPU (unavailable last), or oldest collection. Filters stay in memory while drilling into an asset and returning; Reset filters clears them. Filters are not saved across page reloads.

## Interactive observability with D3.js

Open **Observability → Charts** or an asset's Observability section:

- **Metric explorer:** choose host CPU, measured memory, uptime, or an exact Prometheus metric/label set. Sort by value or asset name. Hover, tap, focus or press Enter/Space on a bar to inspect its source, collection timestamp and asset link. Signed values use a zero baseline; unknown values are omitted with an explicit unavailable count. Counters remain cumulative samples, never rates.
- **Process resource map:** CPU (100% = one core) versus resident memory (MiB). A numbered mark groups processes with exactly coincident coordinates, without jittering their measured values. Inspect it to follow the explicit process links. A process missing either measurement is not plotted.
- **Event timeline:** retained event timestamps on a UTC axis, filtered by time window and severity. Inspect marks for messages, event time, collection provenance and asset links. This is event history, not invented metric history.

The asset selector and **Include stale sources** filter apply to all three charts. Amber metric/process marks indicate stale observations; amber event marks indicate warning/error severity, as each chart's legend states. Raw metric tables and event lists remain available. Charts use bundled D3 7.9 linear/band/UTC scales and grouping, with React-owned accessible SVG marks; no chart data or scripts are loaded from an external service.

For bounded rendering, the comparison shows at most 20 samples, the scatterplot 500 measured processes, and the timeline 100 recent events across at most 12 asset lanes. Each view discloses shown/available counts; select one asset to narrow the view. Coincident event marks are individually keyboard-focusable. Charts resize to their panels on narrow screens, with fewer axis ticks to preserve readability. Only the selected investigation chart is mounted. Chart labels use rounded display values; raw tables retain supplied sample values.

The general snapshot explorer does not derive rates or historical curves from point samples. The synthetic India walkthrough has explicitly simulated history; the measured macOS application has a separate bounded history panel described below. Neither provides durable fleet-wide time-series storage. See [D3 linear scales](https://d3js.org/d3-scale/linear) and [UTC time scales](https://d3js.org/d3-scale/time) for the scale semantics.

## Verify

### Demo acceptance evidence (October 4, 2026)

| Requested demo capability | Evidence and boundary |
| --- | --- |
| Visual polish and independently loading sections | 140–180 ms control/chart transitions, 160 ms entrances, reserved section/history/ledger skeletons, bounded opacity pulses, and reduced-motion CSS. Loading, refresh retention and failure containment are component-tested; [loading proof](proof/loading-history-harness-20261004.png). Native OS preference switching and frame-time benchmarks were not performed. |
| Interactive synthetic India walkthrough | Four cities, twelve BM assets, six replayable incident stages, region/signal/window controls, chart inspection and linked asset/process/plugin/observability views. [Sample inspection proof](proof/india-sample-preview-20261004.png). |
| Realistic variation and exceptional states | Reproducible per-node/per-region noise, correlated demand/latency/queue pressure, missing memory, frozen stale observations, mixed rollout generations, replacement identities and recovery. Tests cover every stage and prohibit modifying measured snapshots. This is a representative incident model, not every possible real-world failure. |
| macOS application connected to UI | Real loopback HTTP requests, cache activity, SQLite commits and retained orders, supervised process identity, actual host/process observations and bounded measured history. Manual requests, load profiles, restart controls and polling are exercised by tests and browser journeys. |
| Measured failure/recovery | Browser-applied local HTTP errors rose to 0.18, then cleared to 0.00 after steady traffic was restored on the same instance; [recovery proof](proof/macos-error-recovery-20261004.png). No synthetic telemetry is used in this mode. |

Current verification: **160 frontend tests passed, zero skipped**, using required
actual-agent projection captures; **17 local-application backend tests passed**.
The production TypeScript/Vite build passed. Capture replay is contract evidence,
not a new backend deployment. The older baseline-only projection capture was
correctly rejected because it lacks actual-agent metadata.

These demo results do not qualify authenticated browser TLS, native
Faultkeep-managed macOS assignment, representative production BM/VM hardware,
or production reliability. The macOS demo explicitly labels its launcher-owned
processes and application components; it does not pretend they are enrolled
Faultkeep agents/plugins.

```sh
cd companion/frontend
pnpm test
pnpm build
cd ..
python3 -m unittest discover -s . -p test_companion.py -v
```

Tests cover filtering, navigation, empty/missing data, stale state, refresh failure/retry, partial collection, schema/size/identity validation, process cycles and dangling relationships, demo determinism, allowlisting, Host/Origin restrictions and mutation rejection. HTTP tests need permission to bind an ephemeral loopback port.

## Run a measured macOS application demo

After building the frontend, run from the repository root:

```sh
python3 companion/local_demo.py serve --state-dir "$PWD/target/local-demo/my-new-run"
```

The state directory must **not already exist**. The launcher creates it privately and starts three loopback listeners: measured UI at `http://127.0.0.1:8766`, synthetic walkthrough at `http://127.0.0.1:8765`, and catalogue/orders application at `http://127.0.0.1:8767`. Use `--ui-port`, `--synthetic-port`, and `--app-port` for distinct unused unprivileged ports. It never takes over an occupied port. Stop with Ctrl-C; the supervisor reaps only its retained application and traffic-generator children. The default lifetime is four hours (`--duration` in seconds, at most 24 hours). It does not install a system service or require root.

This is a real local application and real generated HTTP workload, **not real customer traffic or an enrolled Faultkeep Linux deployment**. A catalogue cache computes responses, an orders endpoint commits SQLite transactions, and a separate process sends a skewed mixture of catalogue reads and checkouts. Actual completed business requests produce counters, rolling ten-second throughput/error ratio, and measured p50/p95 handler durations. Health/configuration reads are excluded. Handler latency is not network round-trip latency. No latency is supplied before any requests. Process CPU/RSS comes from `ps` for retained launcher PIDs only; it does not scan unrelated processes. macOS host CPU uses the second one-second `top` interval (user plus system); physical used memory is `top`'s rounded PhysMem report, including its platform accounting, not exact byte-level allocation or memory pressure. Boot uptime comes from `sysctl`. These aggregate samples are collected at most once every 15 seconds with bounded subprocess timeouts; unsupported, invalid or failed samples remain unavailable. No unrelated process names or arguments are exported. Host health and component generations remain unavailable. Components are application registrations, not managed plugins.

The local UI API exposes `GET /api/local-demo` and `POST /api/local-demo/profile` with a JSON object such as `{"profile":"burst"}`. Profiles are `steady`, `burst`, `latency`, `errors`, `recovery`, and `paused`. Latency really delays responses by 75–250 ms; errors really returns HTTP 503 for every fifth business request. Recovery removes those controlled faults. The generator varies its target rate and hot-key mix; the displayed observations are measured, never randomized. Its serial client has at most one business request in flight and a target ceiling of 20 requests/second; achieved throughput may be lower. External callers are not subject to that generator rate limit.

Only this explicit launcher adds workload controls; the ordinary companion and controller remain unchanged. Requests require the exact loopback Host and reject cross-origin browser mutations. These checks are not authentication against other local users. Do not expose or reverse-proxy these listeners. `POST /api/local-demo/stop` with `{"stop":true}` performs scoped shutdown. SQLite retains at most 5,000 orders with a roughly 8 MiB database page cap, the cache holds 128 entries, measurements retain 2,048 request samples, and events retain 120 records. Private state includes `run.json` (PIDs/URLs/expiry), `snapshot.json`, the SQLite database, child logs, and `stopped.json`; it is retained after shutdown for inspection. No credentials, customer payloads, or environment dumps are collected.

Snapshots are atomically refreshed after a two-second loop wait with `collection_scope: "local-demo"`; bounded collection work adds latency, particularly during host sampling. UI API mode is `snapshot`, not `demo`: missing measurements stay missing and the oldest participating observation timestamp is preserved, including the cached host sample. The separate synthetic listener remains visibly synthetic. This macOS journey does not qualify Linux service management, cgroups, NUMA, io_uring, remote fleet authentication, upgrades, restore, or production release gates.

### Controlled local application restart

New launcher runs expose **Application lifecycle** in the measured UI. Acknowledge the session-counter reset, then select **Restart local application**. This requests a real restart of only the supervisor's retained application child. The UI and traffic-generator processes remain running; SQLite orders remain on disk. The new application starts in steady mode with an empty cache and new session counters. Process identities use fresh launch IDs, and application metrics carry a new `instance` label to make counter resets explicit. `local_demo_orders_retained` reports durable row count; it is not the session's committed-order counter.

The loopback-only `POST /api/local-demo/restart` accepts exactly `{"restart":true}` and returns 202 for a queued request, not proof of completion. Reload workload status, then refresh the snapshot to inspect the new process and the supervisor's `local_demo_application_restarts_total`. Pending requests are coalesced, and each run permits at most five restarts. Failed restarts terminate the demo with its last snapshot retained rather than claiming successful recovery. This is local application lifecycle evidence, not an authenticated Faultkeep plugin rollout. Existing launcher processes need a new run to acquire this capability; the UI hides it when unsupported.

### Real application history

New launcher runs also expose **What survived the restart?**, a manually refreshed
durable order ledger. Commit an order in the request workbench, choose **Read
committed orders**, restart the local application, and read again. The application
instance changes while committed SQLite rows persist. At most the newest 25 of
5,000 retained orders are shown, newest ID first, with the original commit time,
item, quantity and total in demo cents. Generated and manual orders share this
store; there is no customer data or payment. Reads disclose their collection time
and retain explicitly old results on failure. They do not poll automatically or
inflate business-request metrics. `GET /api/local-demo/orders` is a fixed
loopback-only bridge to the application's bounded `GET /orders` endpoint.

Generated business-request arrivals vary between 50% and 150% of the nominal
inter-arrival interval, with a minimum 50 ms spacing and only one business
request in flight. This produces actual timing variation without changing
telemetry values. The target is not guaranteed achieved throughput: latency,
configuration reads, scheduling and the ceiling can reduce completions. This is
a bounded local workload, not a calibrated model of production arrival patterns.

The measured overview also includes **Try the application yourself** when supported
by the launcher. Read a catalogue item (0–255) or explicitly commit a local order
(quantity 1–5). These are real cache-backed HTTP requests and SQLite commits,
included in the same application metrics as generated traffic. The scoped
`POST /api/local-demo/request` bridge accepts only these two operations against
the launcher's fixed loopback application; it cannot choose a URL or another host.
Active latency/error profiles affect manual requests too. No request is sent on
mount, and checkout is never automatically retried: a lost response can mean the
commit outcome is unknown. No payment, customer data or external order is involved.

The measured overview includes **Real traffic, over time** when the launcher advertises history support. `GET /api/local-demo/history` supplies at most 120 actual collected samples from an in-memory ring: rolling ten-second throughput, handler p95 latency, and failed-request ratio. Each sample retains its application collection timestamp, active profile and process-instance identity. This history is lost when the supervisor stops; SQLite orders are separate persistent state.

Choose a signal and select a graph point using pointer or keyboard to inspect its value and identity. Missing values remain missing. Graph lines break at a new instance, a missing value, or a collection gap over ten seconds. A selected sample that ages out is explicitly reported as unavailable rather than silently replaced.

Refresh manually or enable **Follow live history every 5 seconds**. This opt-in setting is independent of snapshot auto-refresh and resets on unmount/reload. The next request starts five seconds after the preceding request settles; requests never overlap. Hidden tabs pause polling. A failure retains the previous graph and pauses follow until a successful manual refresh. Leaving the panel cancels requests and timers.

For a real walkthrough, enable follow, apply **Injected HTTP errors**, observe the rolling error ratio rise, then apply **recovery**. Fault removal is immediate, but old errors remain in the rolling window until they expire. These are real local HTTP responses, not synthetic graph values. Latency and burst profiles can be inspected the same way.

The October 4 browser verification exercised this path on the local macOS
application: the error profile produced a displayed measured ratio of 0.18 at
15:55:07.952 UTC; after restoring the original steady profile, it returned to
0.00 at 15:55:59.165 UTC on the same process instance. The retained
[recovery screenshot](proof/macos-error-recovery-20261004.png) shows the actual
rolling-window rise and fall. This is local demo behavior, not authenticated
Faultkeep-managed execution or a production reliability result.

Test the real application and owned-process journey with:

```sh
python3 -m unittest discover -s companion -p test_local_demo.py -v
```

## Use file-backed observations

```sh
python3 server.py --snapshot /trusted/collector/asset-a.json --snapshot /trusted/collector/asset-b.json
```

Only files explicitly passed on the command line are read, with at most 128 sources and 2 MiB per file. The response is limited to 16 MiB. Sources are read on each request. Use atomic file replacement in the collector. Failed sources produce a visible partial-collection warning. Duplicate asset identities withhold the inventory. There is no scan of adjacent files, arbitrary URL proxy or external network collection. The server is a local development companion, not a hardened multi-user API gateway.

The loopback server admits at most eight concurrent workers and closes each socket after a ten-second absolute lifetime. Extra connections close immediately. A worker blocked on filesystem I/O retains its slot until it exits; a socket deadline cannot cancel that OS I/O. Snapshot reads reject symlinks, special files and files that change during reading. These local bounds do not supply authentication or multi-user isolation.

Each file contains one schema-version-1 asset snapshot; `/api/snapshot` returns `{mode, served_at, assets, errors}`. `served_at` and all `observed_at`/event `at` timestamps are Unix **seconds**, not milliseconds. In snapshot mode the UI advances its local clock and marks observations older than 120 seconds stale, including previously ready assets. Clock synchronization is required. The UI never treats stale readiness as current readiness. Failed refresh retains the previous response with a visible error and timestamps.

See `frontend/src/demo-fixture.json` for complete illustrative records and `frontend/src/data.ts` + `model.py` for executable validation. Do not relabel demo records as measured observations.

### Snapshot contract

- `schema_version: 1`, nonempty `source` (collector name/version or provenance), `observed_at` (the actual collection time), `asset`, `processes`, `plugins`, `metrics`, `events`. Optional `collection_scope` is `faultkeep` or `local-demo`; absence retains the original Faultkeep collection contract. The explicit local-demo scope describes launcher-owned processes and registered application components, not enrolled agents or managed plugins.
- `asset`: nonempty `id`; `name`, `kind` (`bm`, `vm`, `unknown`), `address`, `zone`, `os`, `agent_version`, `health`; nullable `cpu_count`, `memory_bytes` (capacity), `cpu_percent` (measured normalized host utilization 0–100), `memory_used_bytes` (measured), `uptime_seconds` (measured). Capacity is never used as utilization. Missing values are null, never invented zeros.
- `processes`: stable nonempty `id` (include boot/start identity to avoid PID reuse), `name`, `state`, `started_at` (display text), nullable safe-integer `pid`, `ppid`; nullable explicit `parent_id`, `plugin_ids` (explicit IDs), mandatory `ownership` evidence description; nullable `cpu_percent` (100% = one logical core; may exceed 100), `rss_bytes`, `uptime_seconds`. Only Faultkeep-owned processes should be supplied. The frontend never infers links from names or PPID. Parent IDs must refer to a supplied process, with no cycles; absent/out-of-scope parents are null. Plugin associations must reference supplied plugin IDs.
- `plugins`: unique nonempty `id`, `state` (lifecycle text), nullable safe-integer `desired_generation`, `current_generation`. Null means unknown. A generation match does not imply readiness.
- `metrics`: `name`, finite signed `value`, `labels` (display string, at most 512 characters). These are point samples. Counters are not converted to rates, and no trend chart is fabricated from one sample.
- `events`: Unix-seconds `at`, `level`, `message` (at most 1024 characters). Retained events are capped at 200; this is not a full log viewer.
- Text fields are capped at 256 characters unless stated otherwise. Process/plugin lists are capped at 2048 each, metrics at 4096, plugin associations at 128 per process. Unknown fields are discarded by both allowlists. Do not put credentials, environment dumps, argument vectors, request bodies or sensitive labels into allowed strings: the allowlist is not a content redactor.

A snapshot's source and observation time apply to **every** record in that snapshot. A future collector that combines independently collected values must preserve their actual age: use a common collection window and the oldest participating collection timestamp, or extend the versioned schema with per-record provenance and times. Never stamp old telemetry with the server request time.

## Backend integration boundary

Validated against repository sources:

- `crates/faultkeep-agent/src/daemon.rs`: `/live`, `/ready` and the configured metrics path (default `/metrics`). Health routes describe the agent, not complete machine health or hardware utilization.
- `crates/faultkeep-agent/src/telemetry.rs`: `faultkeep_plugin_desired_generation`, `faultkeep_plugin_current_generation`, `faultkeep_plugin_lifecycle_state`, plus runtime, IPC and reconciliation metrics. Preserve plugin/state labels. The exporter uses zero for an absent authenticated current generation; a collector must interpret that sentinel using exporter semantics, not invent an authenticated generation.
- `crates/faultkeep-control/src/model.rs`: Node capacity/allocatable values are scheduling capacity, not measured CPU or memory usage. Node state is heartbeat-derived and does not establish a BM/VM type by itself.

The optional local publisher below supplies measured Linux host values and supervisor-owned process associations. A separate local metrics collector supports an existing agent exporter. Remote collection, authenticated multi-user APIs, authorization/tenant boundaries, transport security and historical storage remain unimplemented. Prometheus data alone cannot establish process ownership.

## Frontend organization

- `src/data.ts`: typed adapter, runtime schema, relationship validation and presentation helpers. Replace the adapter through the `App` prop for tests/integration; there is only one fixed browser endpoint.
- `src/App.tsx`: application shell, request lifecycle and fleet views. `src/navigation.ts`: typed hash routes. `src/components.tsx`: shared tables and presentation. `src/AssetDetail.tsx`: asset drill-down and native dialog inspection. Hash links support deep linking/back navigation without server routing. Inputs are labeled, focus is visible, dialogs support Escape, and tables scroll independently on small screens.
- `src/demo.ts`, `src/DemoStudio.tsx`: deterministic scenario transformations and playback controls. `src/CommandPalette.tsx`: keyboard-accessible cross-entity navigation.
- `src/ObservabilityCharts.tsx`, `src/chart-data.ts`: linked D3 charts and explicit measurement/label semantics. `src/charts.test.tsx`: chart interaction and data-boundary checks.
- `src/style.css`: responsive shell and design tokens/styles; no external fonts or image dependencies.
- `server.py`, `model.py`: standard-library snapshot service, validation and deterministic fixture generation.

The companion also integrates the optional `faultkeep-agent` inspection publisher and owned-process observation API. Unrelated lab, container and demonstration work is preserved.

## Simpler workflows and motion

The India walkthrough and measured application's history/workbench load as
separate JavaScript chunks only when needed. Their Suspense fallback reserves
space with an accessible skeleton using the existing bounded/reduced-motion
animation rules. A chunk/render failure is contained to the panel and offers an
explicit page reload; it does not retry workload operations or disable the rest
of the workspace. Reloading resets unsaved selections.

The overview offers three starting points: find a machine, review assets needing attention, or explore measurements. Inventory has quick filters and removable filter chips; advanced filters and sorting expand on demand. Asset summaries explain the observed state and link to a useful next inspection. Help includes a plain-language glossary. Guided demos start collapsed, keep an active simulation visible, and provide a single Exit simulation action.

Observability presents one question at a time: asset measurements, process resources, or event timing. Source timestamps, missing-data counts and amber color meanings stay visible. Raw records remain available.

Motion is brief: 160ms opacity/transform entrances, 140ms control feedback, and 180ms SVG geometry transitions. Loading placeholders pulse opacity three times; the refresh spinner runs only while loading. Reduced-motion preferences disable animations and transitions. ResizeObserver coalesces measurements into one animation-frame update and changes state only when rounded width changes, with pending work cancelled on unmount. Memoized sample preparation, one mounted chart and mark limits bound rendering work. These choices do not establish a universal frame-rate guarantee.

## Collect local agent observations

For authenticated remote inspection, an enrolled agent can instead opt in with
`remote_inspection = true` and an explicit `inspection_kind = "bm"` or `"vm"`.
This is disabled by default and does not require `inspection_directory`. The
agent uses its existing mTLS controller transport and captures the current
session identity before handing owned process handles to a background sampler.
No browser-to-agent connection or local snapshot-file upload is involved.

Remote publication admits at most one job per five seconds, with one worker and
one pending job. Each complete publication is limited to 64 KiB and 128 plugins
and processes respectively. Oversized inventory is rejected rather than silently
truncated; failed sampling/upload leaves the retained controller observation to
age. Exited or unassociated children are omitted with explicit partial coverage.
Uninstrumented restart/exit counters remain null. Host resources are currently
Linux collectors; unsupported host measurements on other platforms remain null.
The collection budget is cooperative; existing transport timeouts are not a
guaranteed absolute end-to-end deadline. Upload cannot block reconciliation or
shutdown waiting for worker I/O. Enable only within the approved node deployment;
the full enrolled-agent-to-browser journey is still awaiting integration proof.

For an existing agent, add these optional fields to its TOML configuration and start it through its existing `--config` flow:

```toml
inspection_directory = "/absolute/owner-controlled/inspection"
inspection_kind = "vm" # bm, vm, or unknown; supplied by the operator
```

Serve the resulting private file as the same owning user:

```sh
python3 companion/server.py --snapshot /absolute/owner-controlled/inspection/snapshot.json
```

The directory must be private (0700), same-owner, non-symlink and beneath trusted parent directories. Snapshots are atomically replaced with mode 0600; do not loosen permissions to make the UI work. An exclusive publisher lock prevents competing writers. The feature is disabled by default and does not gate readiness.

The publisher combines observed plugin generations/state, genuinely instrumented agent counters, Linux host CPU/memory/uptime, and only retained supervisor-owned children. Process identity combines the actual boot, agent incarnation and monotonic launch counter; Linux start ticks guard PID reuse. Plugin bindings come from the supervisor's explicit active map. No process name matching, argument vectors, environment or captured output is exported. Host health remains unknown; agent health is a separate metric. First CPU samples and unavailable/unsupported OS measurements remain null. Host memory describes the OS, not cgroup allocatable capacity. Process CPU uses 100% per logical core.

One background worker and one pending request isolate procfs and disk I/O from reconciliation. Bounds are 2048 processes/plugins, 4096 metrics, 2 MiB output and a cooperative 250ms sampling/publication budget. Blocking OS I/O cannot be preempted, but remains confined to that worker; shutdown does not wait on its disk I/O. Failed or over-budget attempts retain the previous file and its timestamp. Observation time is the start of the collection window, conservatively preserving age through queueing. CPU measurements span consecutive sampling windows. Snapshot refresh is manual in the browser.

For metrics-only collection, use the existing loopback exporter:

```sh
python3 companion/collect_agent.py --port 7081 --asset-id node-a --kind vm \
  --output /absolute/owner-controlled/node-a.json --interval 5
python3 companion/server.py --snapshot /absolute/owner-controlled/node-a.json
```

This collector accepts only literal IPv4 loopback, never proxies or redirects. It bounds each request to three seconds and 2 MiB, validates family/label and generation consistency, then publishes privately and atomically. A failed scrape preserves the prior file/time. The exporter does not provide reconciliation timestamps or prove complete inventory; the source text says so. Metrics-only files leave processes empty and OS measurements null. Both collectors omit runtime/driver/sync placeholders and misleading proxy counts; missing instrumentation is unavailable, not zero. `faultkeep_agent_observed_owned_processes` counts actual exported owned records.

`ExitMonitor::inspect_owned_with_executable()` is an opt-in producer API, not part of routine UI collection. It hashes the actual Linux `/proc/PID/exe` file (at most 16 MiB), validates file and start identity around the read, and returns no proof on inaccessible/changed/exited/unsupported observations. This is not an artifact archive digest. Call it from a worker, with boot/incarnation from the same genuine session context; do not grant ptrace permissions merely to manufacture proof.

## Reproduce the integrated contract

Frontend tooling is pinned to Node 24.19.0 and pnpm 11.19.0; use `pnpm install --frozen-lockfile`. The Companion CI workflow covers the exporter, backend, frontend and a real retained-child probe. To run the latter locally:

```sh
cargo test --locked -p faultkeep-agent inspection --lib
cargo build --locked -p faultkeep-agent --example inspection_probe
FAULTKEEP_INSPECTION_PROBE="$PWD/target/debug/examples/inspection_probe" \
FAULTKEEP_INSPECTION_ENVELOPE_OUT=/tmp/inspection-envelope.json \
python3 -m unittest discover -s companion -p test_inspection_contract.py -v
cd companion/frontend
FAULTKEEP_INSPECTION_ENVELOPE=/tmp/inspection-envelope.json pnpm test
pnpm build
```

The probe launches and stops its own controlled child; it is not an enrolled fleet daemon. Its snapshot remains a historical observation after the process exits. The integration test passes that snapshot through the HTTP allowlist and actual React schema/rendering. Without the explicit probe/envelope environment variables those integration tests skip, so ordinary test totals alone are not evidence of this path.

## Authenticated controller integration — in progress

Explicit user authorization on 2026-10-04 permits repository implementation and isolated integration tests using existing OIDC/mTLS and project grants. It does not authorize production deployment or credential changes. The `/v1/companion` route, library export and PostgreSQL/memory repository adapters are now present in source. Four handler tests, three concrete memory tests, the live PostgreSQL projection contract and a real TLS/OIDC connection-handler integration test pass; see the verification record for coverage and environment. The frontend adds an explicit `#controller` workspace while preserving the default local inspector. Real credential entry is disabled in the HTTP preview. Same-origin static serving is implemented as described below, but full-daemon authenticated browser integration remains unverified; do not treat this workspace as a deployed authenticated service.

The integration reuses the existing controller's certificate-bound OIDC/mTLS authentication and server-owned principal grants. Project placement DTOs omit node IDs, ports, host metrics and executable configuration; platform inventory requires a platform-admin principal. Short-lived browser tokens remain in memory. Tests cover grant checks before queries, invalid/mismatched pages, credential-denial UI clearing and bounded browser transport. These tests do not establish working authenticated remote collection, browser certificate selection, remote measurement ingestion or historical storage.

Optional controller hosting is implemented and tested through the real TLS
connection handler with test assets. A separately identified production bundle
also passed browser rendering and interaction checks under the exact CSP in a
loopback HTTP preview; authenticated browser/full-daemon qualification remains.
After building `companion/frontend`, copy its complete `dist` directory to an
immutable, deployment-owned absolute path and set `companion_directory` to that
path in the controller TOML. This requires OIDC mode, a client CA, and no
unauthorized-development override. Do not change credentials simply to enable a
preview. Open `https://<controller>/companion/#controller`; the API remains at
same-origin `/v1/companion`. The packaged configuration leaves hosting disabled.

The loader preloads only `index.html` and flat JavaScript/CSS assets at startup:
64 KiB HTML, 2 MiB per asset, 8 MiB total and at most 32 directory entries.
It rejects final symlinks, nonregular files and invalid asset names. Source maps
and unrelated files are not served. Directory ancestors must be trusted and the
bundle must not be modified during startup; this is not a sandbox for an
adversarial filesystem. Changes require restart. Requests use exact in-memory
path lookup with no filesystem traversal or URL decoding. Responses include
no-store, nosniff, no-referrer, anti-framing and same-origin CSP restrictions;
inline styles remain permitted for React/D3 layout. No API CORS or proxy is added.

For local visual testing only, run `pnpm exec vite --config harness/vite.config.ts` from `companion/frontend`, then open `http://127.0.0.1:5174/harness/controller.html`. The clearly labeled harness supplies fictional data through an in-memory adapter, with slow/unavailable/denied controls and a CSS reduced-motion test override. Enter only dummy text; it has no backend or proxy. The dedicated dev server binds loopback with a fixed port. The fictional adapter and harness entry are excluded from the production build; the real controller component is included for explicit mode selection. Close the server after testing.
