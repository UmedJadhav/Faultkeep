# Authenticated inspection extension — agreed frontend contract

Status: **agreed for implementation; integration verification pending**. This document specifies additions to the existing authenticated `POST /v1/companion` protocol. The frontend must not issue these query kinds until the controller implements and advertises them. It does not introduce another route, proxy, token store, or anonymous fallback. Capability absence retains metadata-only visibility.

## Evidence available today

- `crates/faultkeep-control/src/companion_api.rs` exposes session, projects, services, placements and platform inventory. Requests are at most 4 KiB, responses at most 256 KiB, and pages at most 100 rows. Placement projections deliberately omit host identity, ports and process information. Service `observed_at_ms` is null; node heartbeat time is not a resource measurement timestamp.
- `crates/faultkeep-control/src/node_api.rs` defines authenticated, fenced assignment reports and optional execution receipts. Receipts bind placement/service/revision/generation to node boot, agent incarnation, launch identity, process identity and executable/archive evidence. `store.rs` retains the report's controller acceptance time as `reported_at_ms`/`reported_at`, separately from the receipt. A receipt has no CPU/RSS sample or process collection timestamp.
- `crates/faultkeep-agent/src/inspection.rs` publishes an optional **private local file**, capped at 2 MiB, with up to 2,048 process/plugin records, sampled through retained supervisor handles. Its asset, process, plugin and metric data is not a remotely authenticated inspection feed. The producer emits no collected events today. Partial coverage is currently described in free text.
- That local snapshot has a floating-point seconds `observed_at`, numeric plugin generations, and process IDs formed from boot/incarnation/launch. It does not contain a structured project/placement relationship or controller session fence. A plugin name, PID, telemetry label or ownership sentence cannot supply one.
- Existing local UI types in `frontend/src/data.ts` are therefore **not** the wire types for this extension. They must not be populated with invented remote values or used as an authorization filter.

## Access boundary and initial delivery

| Principal and selection | Proposed visibility |
| --- | --- |
| Project operator, explicitly granted project | Placement metadata and execution evidence belonging to that placement's stored service/project. Project-scoped workload processes only when ownership is proven. |
| Project operator | No host inventory/details, host address/location/capacity/utilization, host PID/PPID, boot/incarnation/session identifiers, platform supervisor plugins, global metrics/events, or foreign-project relationships. |
| Platform administrator | Host details and supervisor process/plugin inventory from an accepted authenticated inspection publication; project workload detail through an explicitly selected project. |
| No accepted evidence | A typed unavailable result. Never a synthetic record, zero measurement, empty-success inventory, or a local-file/demo fallback. |

Phase A can project existing accepted execution receipts as **execution evidence**. It must not call that a resource snapshot or expose a host/plugin view. Phase B requires authenticated node inspection publication and storage before host/process/plugin/resource inspection can become available. The proposed project projection intentionally keeps OS PIDs platform-only; changing that policy needs an explicit contract change, not a frontend display option.

Authorization is checked before data reads: a project principal must have the requested project grant; each placement is joined through its service to that stored project. An allowed project with an absent or foreign placement yields the same `404 not_found`. Platform queries return `403 forbidden` for non-admins before node lookup. Every page revalidates grants and current resource ownership; observation IDs are references, not authorization capabilities.

## Existing envelope and capability discovery

Keep the existing request `{schema_version:1, request_id, query}` and response `{schema_version:1, request_id, served_at_ms, source:"authenticated_controller", result}`. Keep same-origin HTTPS, the existing mTLS/OIDC principal, no-store responses and redirect rejection. No query accepts a role, grant, bearer token, URL or filesystem path.

Add optional session result `inspection_version: 1`. Absence means unsupported and must produce an explanatory metadata-only UI. It is a protocol capability, not a promise that a selected node has published data or that the caller is authorized. Existing session fields remain unchanged.

Four agreed query variants:

```json
{"kind":"placement_inspection","project_id":"project-a","placement_id":"placement-a"}
{"kind":"placement_inspection_records","project_id":"project-a","placement_id":"placement-a","observation_id":"opaque-id","section":"processes","after":null,"limit":100}
{"kind":"platform_asset_inspection","node_id":"node-a"}
{"kind":"platform_inspection_records","node_id":"node-a","observation_id":"opaque-id","section":"plugins","after":null,"limit":100}
```

`platform_inspection_records.section` is exactly `processes | plugins | metrics | events`. Project records initially support `processes` only; they do not accept an arbitrary section or host selector. There are no automatic all-node/fleet fan-out queries. Existing platform inventory and placement pagination provide entry points.

## Detail manifest result

A detail query returns a bounded discriminated result, not embedded inventories:

```json
{
  "inspection_version": 1,
  "scope": {"kind":"project_placement","project_id":"project-a","placement_id":"placement-a"},
  "availability": "available",
  "reason": null,
  "observation": {
    "id": "opaque-id",
    "source_kind": "accepted_execution_receipt",
    "collected_at_ms": null,
    "reported_at_ms": 1791110000000,
    "time_quality": "unknown",
    "authority_status": "current",
    "collection_status": "unknown",
    "reason_codes": ["not_collected"]
  },
  "subject": {
    "kind": "placement",
    "id": "placement-a",
    "service_id": "service-a",
    "desired_revision_id": "revision-a",
    "observed_revision_id": "revision-a",
    "desired_placement_generation": "7",
    "observed_placement_generation": "7",
    "reported_state": "ready"
  },
  "sections": {
    "processes": {"availability":"available","coverage":"unknown","reason":null}
  }
}
```

This is an illustrative valid shape, not a currently returned response. `available` requires a valid immutable observation reference. `availability` is `available | unavailable`; when unavailable, `observation` is null, `reason` is a bounded code, and the UI shows the reason without querying record pages. A metadata `subject` can still be supplied with unavailable inspection. Section coverage is `complete | partial | unknown`, separately from pagination `partial`.

Project scope has only `processes` in `sections`. Platform scope is `{kind:"platform_asset",node_id}` and has all four section descriptors. `source_kind` is `accepted_execution_receipt | accepted_node_inspection`. Supported reasons include `not_published`, `unsupported_source`, `no_execution_receipt`, `ownership_unproven`, `collection_failed`, `sampling_incomplete`, `clock_untrusted` and `not_collected`. Do not return raw backend errors, paths or credentials.

A platform `subject` replaces the placement subject with `{kind:"asset", id, name, asset_kind, health, address, zone, os, agent_version, cpu_count, cpu_percent, memory_bytes, memory_used_bytes, uptime_seconds}`. Unknown text/value fields are null, `asset_kind` is `bm | vm | unknown`, and unmeasured health is `unknown`. Classification comes from operator configuration, never capacity inference. Heartbeat state can be displayed separately as `node_state`; it does not replace host health.

Platform observations additionally include `authority:{cluster_incarnation,node_boot_id,agent_incarnation,node_session_epoch,controller_epoch}` from authenticated stored context. Project observations expose only `authority_status: current | superseded | unknown`, without those platform identifiers. This field describes whether the original accepted authority is still current; it never asserts continuous process liveness.

## Paged record result and row types

```json
{
  "inspection_version": 1,
  "scope": {"kind":"platform_asset","node_id":"node-a"},
  "observation_id": "opaque-id",
  "section": "plugins",
  "authority_status": "current",
  "coverage": "complete",
  "rows": [{"id":"plugin-row-id","plugin_id":"receipt-api","state":"ready","desired_generation":"7","current_generation":"7","restarts_total":null,"exits_total":null}],
  "next": null,
  "partial": false
}
```

Rows use stable, opaque IDs ordered lexicographically under one observation/section. IDs are not concatenated secrets or encoded foreign host identifiers. Detail selection uses the retained page row; there is no arbitrary-PID lookup endpoint.

| Section | Allowlisted row fields beyond `id` |
| --- | --- |
| Platform processes | `name`, `pid`, `ppid`, `parent_id`, `state`, `started_at_ms`, `uptime_seconds`, `cpu_percent`, `rss_bytes`, `plugin_ids`, `launch_generation`, `ownership_kind:"retained_supervisor_child"`. Parent/plugin references use row IDs from the same immutable observation, not names. |
| Project processes | `name`, `state`, `started_at_ms`, `uptime_seconds`, `cpu_percent`, `rss_bytes`, `ownership_kind:"accepted_placement_execution"`, `evidence:{revision_id,placement_generation,archive_sha256,executable_sha256}`. No PID/PPID, node ID, boot/session identifiers, executable path, parent links, or platform plugin links. |
| Platform plugins | `plugin_id`, `state`, `desired_generation`, `current_generation`, `restarts_total`, `exits_total` (nullable decimal strings). A plugin's lifecycle is reported state, not authenticated project execution proof. |
| Platform metrics | `name`, `value`, `unit`, `labels` as a bounded structured string map. Only instrumented, allowlisted metrics; unknown units are null. No rates, histories or zero defaults inferred from a single counter/sample. |
| Platform events | `at_ms`, `level`, `code`, `message`. Only actually collected allowlisted event records. Current file producer has no events: section unavailable with `reason:"not_collected"`, not invented history. |

Every field is required within its row type unless explicitly scoped out; missing measurements are null. For Phase A project receipt rows, state is `observed_execution` (not `running`), and CPU/RSS/start/uptime are null. The last report's readiness stays on the placement subject. Exact sample time is not present in today's receipt; do not substitute report acceptance time. Later resource values require a separately verified resource sample bound to the same retained launch and placement, not an inference from readiness or matching executable name.

## Identity, generation, time and unknown semantics

- In browser DTOs, all uint64 generations, epochs, launch counters and byte quantities travel as canonical decimal strings, null where unknown. Validate the full uint64 range; a 20-digit regex alone is insufficient. A plugin generation zero used internally as unknown becomes null; never turn null into generation zero. Placement and plugin generations are different concepts and are not compared to each other.
- Timestamps are integer Unix milliseconds within the JavaScript Date/safe-integer range, or null. Local-file seconds require an explicit checked conversion at ingestion. `collected_at_ms` is collection time; `reported_at_ms` is actual controller acceptance time; envelope `served_at_ms` is response time. Preserve all three distinctions.
- `time_quality` is `trusted | skewed | unknown`. Trusted resource samples older than 120 seconds are labeled stale. Future/skewed or missing timestamps remain unknown, never fresh. A recently accepted execution report can be labeled “reported recently” while process sample freshness remains unknown.
- Host CPU is normalized 0–100; per-process CPU is one-core based and may exceed 100. Only finite nonnegative measurements are accepted. Capacity is not utilization. Missing, unsupported and scope-redacted fields must not become zero, false health failures or empty inventories.
- Durable process identity includes node, boot, incarnation and launch internally; PID alone is never identity. Project projections use a stable opaque identity scoped to the placement/launch. A PID reused by another launch produces a different row identity. Historical identity cannot become current through a fresh response timestamp.
- A desired revision/generation change or node-session replacement invalidates “current” authority. Keep accepted old evidence only as explicitly superseded last-known evidence, with original collection/report times. Missing readiness, missing executable proof and missing utilization are separate states.

## Required controller/agent ingestion boundary

Phase B is a prerequisite, not assumed existing functionality:

1. Publish strict typed wire DTOs through an authenticated existing node transport extension designed by the controller owner. The agent hands its owned observations off **in process**, independently of optional private-file publication. Neither controller nor browser reads arbitrary local snapshot paths or forwards their JSON. Do not have the browser contact agents directly or infer an upload URL from this document. The entire node publication request is at most **64 KiB**, including its binding/envelope.
2. Require exact node, node boot, agent incarnation, cluster incarnation, node session epoch and controller epoch binding against authenticated session state. Each publication additionally carries a positive Rust uint64 `sequence` on the Rust-to-Rust wire (projected as decimal-string `sample_sequence` in the browser), strictly increasing within that exact session tuple. An exact retransmission may return the original acknowledgement without renewing its timestamp; the same sequence with different content, a lower sequence, or a mismatched fence is rejected without replacing retained data. Sequence reset is permitted only under a newly accepted session tuple. Validate generation/launch relationships before retention and capture actual controller acceptance time. Expose `sample_sequence` on platform observation context only, never as a project identity or freshness substitute.
3. Retain one immutable, atomic observation with a server-issued ID and structured coverage flags. Its records come from retained owned handles. Unauthenticated local files, arbitrary PID scans, names and metric labels cannot establish project ownership.
4. Project process projection requires the stored service→project and placement→node/revision/generation relationship plus accepted launch evidence. Join the launch identity and resource sample under the same fenced observation; any ambiguous association stays unavailable. Platform supervisor plugins do not automatically become project processes.
5. Publish explicit omissions: missing/exited/unassociated children and failed samplers are partial/unknown collection, not proof that nothing is running. Do not mark a whole node ready from successful publication.

## Bounds, pagination and invalidation

- Preserve request ≤4 KiB, response ≤256 KiB, page `limit` 1–100, ASCII IDs ≤256 bytes, text/name ≤256 bytes, state/reason codes ≤64 bytes. Event messages ≤1,024 bytes; metric labels ≤16 entries and ≤512 encoded bytes total; a process has ≤32 plugin relationships. Row encoding ≤8 KiB. No command line, environment, secrets, certificate material or arbitrary file paths.
- The local-file producer's existing 2 MiB cap does **not** become the remote ingestion limit. Proposed remote node request ≤64 KiB including the envelope; processes/plugins ≤128 each; metrics/events are initially not collected, with the byte ceiling always taking precedence. Typed DTO validation rejects unknown fields and non-finite optional measurements. Reject inconsistent or oversized publications atomically; never silently present a truncated successful inventory. Producer-side omissions require explicit partial coverage. Keep last-known valid evidence with its original timestamp when collection fails. No chunked upload/reassembly protocol is proposed in this increment.
- Record reads must be bounded before pagination. The implemented atomic latest-snapshot store fetches exactly one retained observation row, whose publication was validated against the 64 KiB ingress ceiling and at most 128 records per inventory. Sorting and cursor pagination in memory over that bounded observation is permitted; no per-record SQL `LIMIT` is required for this representation. A future normalized record store must instead use bounded ordered database reads of at most `limit+1` records. Either representation returns at most 100 rows per page and respects the 256 KiB encoded response budget. Returning fewer than `limit` rows is allowed. `partial` is exactly `next !== null`; `next` equals the last returned ID and advances beyond `after`. If a row cannot fit, return a typed error, not an endless empty partial page. No implementation may load unbounded observation history or inventory before applying the page limit.
- Every record query names an immutable `observation_id`; never assemble successive pages from the newest snapshot. Resolve parent/plugin references by ID only; a relationship absent from the current page is not “missing process.” No hidden unbounded relationship fan-out.
- Proposed bounded retention: latest accepted observation per node; no history guarantee. If a referenced observation has been replaced, respond `409 observation_expired`; the UI keeps the old view visibly outdated and offers a manifest refresh that clears all old pages/selections before loading the replacement. Phase A receipt projections likewise pin a report version/reference and reject a changed report rather than mixing evidence. Frequent expiry is a later storage/pinning design issue, not permission to mix snapshots or accumulate unbounded history. A bounded extra retained observation would be a separate controller choice and is not required by this frontend contract.
- Wrong section/scope/observation identity is rejected. Unauthorized project queries are 403; absent or foreign resources inside an allowed scope are indistinguishable 404; malformed requests 400; expired observation 409; unavailable backing store 503. Unavailable collection on an otherwise authorized resource is a 200 manifest with `availability:"unavailable"`.

## Frontend integration

Extend `controller-data.ts` with separate strict manifest/row schemas and typed errors; keep the existing schema initializer in jitless mode. Add metadata-derived drill-down links in `ControllerApp`: platform node → asset manifest/sections, project placement → scoped execution/process inspection. Do not reuse the local `Asset` as a lossy adapter or activate demo simulation in authenticated mode.

Retain at most one manifest and one page per section. Fetch only the selected section. Preserve current request cancellation, memory-only tokens, deny-clears-all behavior and explicit pagination/refresh. Scope changes clear inspection immediately; a delayed response cannot cross scope, selection, observation or session. A denied sibling request still clears all data even after another request fails transiently. Mode changes unmount/cancel everything. No periodic remote polling in the initial integration.

Show provenance/coverage/freshness before metrics. Use “Placement execution evidence” for Phase A, “Platform asset inspection” only for accepted node snapshots, and explicit unavailable/unknown/redacted explanations. Display historical or superseded observations without asserting current liveness. Preserve custom keyboard-accessible dropdowns, bounded charts and reduced motion.

### Asset metadata provenance and upgrade ordering

Platform inspection alone exposes `address`, `os` and `zone`. Address is the current advertised IP retained by authenticated enrollment/heartbeat, not a management address inferred from an observation. Re-enrollment can change it while the retained observation remains superseded. Its provenance and age therefore differ from the retained sample. OS is the agent runtime OS family (`std::env::consts::OS`), not a distribution or physical host assertion. Zone is an optional operator-declared `inspection_zone`; it is never inferred from IP or capacity. Asset kind remains operator-declared and defaults to unknown.

Schema 1 accepts omitted or null `runtime_os` and `zone` for legacy observations. Non-null OS tokens contain 1–32 ASCII lowercase letters, digits or underscores; zone contains 1–64 ASCII letters, digits, hyphens, underscores or dots. Unknown fields and the existing payload bounds remain enforced. Project projections expose none of this platform metadata.

Upgrade controllers before agents. New agents emit `runtime_os`, which older strict schema-1 controllers reject as an unknown field; compatibility is not bidirectional and there is no capability negotiation for this addition. Stopping or rolling back producers does not make controller rollback safe: durable `node_observations` already containing metadata also fail deserialization by an older reader on inspection reads. Use a rollback target that understands the metadata and qualify it against retained data; rollback to a pre-metadata controller is unsupported once such evidence has been retained. Do not delete/rewrite retained evidence or weaken unknown-field validation to mask an incompatible pairing. No data migration is authorized by this change. A rejected upload leaves the last accepted observation retained; it does not establish freshness or liveness.

## Acceptance cases required before claiming remote inspection

1. Real authenticated node publication → accepted controller storage → same-origin companion response → UI shows source/time/launch-bound measurements; no synthetic/local fixture fallback in this path.
2. Project A cannot enumerate/select Project B's placements, observation IDs, row cursors, processes or host/plugin data. Forged labels/ownership strings do not grant access. Grant revocation and project reassignment take effect on every page.
3. Non-admin platform query fails before lookup. Admin host/plugin/process views remain separated from project placement views.
4. A retained receipt without resource collection renders execution evidence with unavailable CPU/RSS and unknown collection time; absence of a receipt never renders a running process.
5. Wrong generation/revision, replaced session, retired boot/incarnation, wrong cluster/controller fence, replayed/out-of-order sample sequence, same-sequence changed content, reused PID and delayed responses cannot appear current or overwrite newer state. Exact retries preserve the original acceptance time. A new session can restart its sequence without resurrecting the previous session's evidence.
6. Nulls, >2^53 generation/byte values, uint64 overflow, clock skew, stale samples, empty complete inventory and partial omitted children retain their distinct semantics.
7. More than 100 rows, exact byte boundary, oversized row/publication, duplicate/backward cursors, wrong-scope rows and observation eviction exercise bounded progress and explicit recovery. No cross-observation relationship assembly.
8. Aborted requests, logout, mode/scope change, concurrent denial, transient failure and disappearing selection preserve the existing clearing/focus/error rules.
9. Actual browser rendering under the existing strict CSP, keyboard/mobile inspection, and production transport tests with actual mTLS/OIDC/project authorization. Browser CSP evidence and transport TLS evidence remain separately identified.

The controller owner accepted the four query variants, scoped allowlists, latest immutable observation with expiry, and capability fallback. Frontend implementation is gated by session inspection_version:1; do not advertise this capability until the read queries are implemented. End-to-end authenticated inspection remains unverified.

Implementation alignment: `crates/faultkeep-control/src/node_inspection.rs` now defines strict typed `NodeObservation`, `HostObservation`, `PluginObservation`, and `ProcessObservation` structural validation. `MAX_OBSERVATION_RECORDS` is 128 per inventory, with the 64 KiB request ceiling taking precedence. Numeric Rust u64 ingestion preserves exact precision; browser projections use decimal strings. Initial metrics/events descriptors are unavailable with `not_collected`; no arrays are invented. Structural validation alone does not authenticate, fence, or retain data.

Frontend implementation checkpoint: `frontend/src/controller-inspection-data.ts` defines the strict browser DTOs and query builders. `ControllerInspection.tsx` is lazy-loaded only after explicit metadata-row selection. It retains one manifest and one selected page, performs no network polling, clears pages before manifest refresh, rejects mismatched scope/observation/cursors, and exposes expiry recovery. Its brief entrance uses opacity/transform only and respects reduced motion. `controller-inspection.test.tsx` uses mocked contract fixtures; these do not establish remote ingestion or production authorization. Platform sample_sequence is required alongside authority. Plugin counter fields are required nullable decimal strings.

## Executable Rust projection capture check

The controller SQL/TLS integration test may emit `/tmp/faultkeep-inspection/companion-projections.json`. Capture actual successful response envelopes without rewriting the results:

```text
{
  fixture_version: 1,
  platform: { manifest: responseEnvelope, processes: responseEnvelope, plugins: responseEnvelope },
  project: { manifest: responseEnvelope, processes: responseEnvelope }
}
```

Each `responseEnvelope` has exactly `schema_version`, `request_id`, `served_at_ms`, `source`, and `result`, as returned by `/v1/companion`. The platform capture must contain at least one owned process and one plugin, at least one plugin generation/counter greater than `2^53`, a measured process value, and a null platform field. The project capture must contain accepted execution evidence with null CPU/RSS/start/uptime, unknown collection coverage, and no platform identifiers. Capture pages from the same immutable observation as their manifest.

Run from `companion/frontend`:

```sh
FAULTKEEP_COMPANION_CAPTURE_MODE=legacy FAULTKEEP_COMPANION_PROJECTIONS=/tmp/faultkeep-inspection/companion-projections.json pnpm exec vitest run src/controller-rust-contract.test.tsx
```

The two generated-fixture tests skip when no capture is supplied in ordinary local mode. CI sets `FAULTKEEP_COMPANION_CAPTURE_MODE=required`; then absent captures fail rather than skip. Supplied captures require `agent_platform` by default, including in required mode. An intentionally historical baseline-only replay must explicitly set `FAULTKEEP_COMPANION_CAPTURE_MODE=legacy`; it cannot claim actual producer metadata proof. A malformed or missing file always fails. The tests validate complete envelopes and strict scoped DTOs, observation/page identity, per-response size bounds, exact decimal values, nulls and redaction, then render the captured results through `ControllerInspection`. The adapter exists only in the test file; the Vite define reads this fixture only in test mode. No fixture adapter or captured response is introduced into the production entry point. This is captured SQL/TLS response-to-frontend compatibility evidence, not authenticated browser end-to-end evidence.

The `companion_enrolled_agent_collection` variant additionally emits `agent_platform: { manifest, processes, plugins }` when `FAULTKEEP_AGENT_TEST_BINARY` names the freshly built agent library test executable and `FAULTKEEP_COMPANION_CAPTURE` names a new absolute output file. These three envelopes come from the real enrolled agent worker and owned child through mTLS, SQL retention and companion projection. The original `platform` and `project` groups remain test-authored baseline observations/receipts. CI captures this variant to `companion-agent-projections.json` and supplies that file to the strict React step, separately retaining `companion-projections.json` from the baseline test. The frontend checks parse and render the required agent group, including runtime OS, explicit test zone, current enrolled address, unknown asset kind and provenance labels. An older capture without that group proves only the baseline contract. Capture uses create-new semantics and contains no authentication material. A native macOS run does not qualify Linux host collection or physical BM/VM deployment.
