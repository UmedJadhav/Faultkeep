# Faultkeep Architecture

This document is the contributor map for Faultkeep. It explains how the workspace is layered, what each crate and module owns, how fencing and lifecycle invariants work across process boundaries, and where to make changes when extending the platform.

For the problem statement, quickstart commands, and top-level verification matrix, start with [README.md](README.md).

---

## Design Principles

Every crate in the workspace adheres to a small set of architectural rules:

1. **Strict crate layering without cycles:** Foundational primitives (`faultkeep-core`, `faultkeep-io-uring`, `faultkeep-testkit`) never depend on runtime or control-plane crates. Higher layers compose lower layers through explicit traits and validated wire/domain types.
2. **Explicit fencing over implicit trust:** Every state-mutating boundary (node enrollment, heartbeat, assignment, rollout progression, endpoint snapshot, async function lease, worker invocation) checks monotonic identity (`generation`, `session_epoch`, `boot_id`, `cluster_incarnation`, `controller_epoch`, `lease_token`) and rejects stale or out-of-order writes fail-closed.
3. **Bounded queues and explicit backpressure:** Mailboxes, executor run queues, I/O submission slots, HTTP headers, invocation frames, output capture buffers, retries, and shutdown drains all enforce explicit bounds.
4. **Owned resources through kernel completion:** Descriptors, buffers, and child process groups remain owned until terminal proof (a drained `io_uring` CQE or a reaped child exit). Workspace-wide `unsafe_code = "forbid"` isolates all `unsafe` code to two narrowly scoped functions in [crates/faultkeep-io-uring/src/lib.rs](crates/faultkeep-io-uring/src/lib.rs).
5. **Deterministic testability first:** Scheduling logic takes a `Clock` rather than calling wall-clock sleeps; concurrency primitives are verified under Loom, property tests, and libFuzzer targets.

---

## Crate Dependency Graph

The diagram below shows actual workspace-internal library dependencies from each crate's `Cargo.toml` (excluding dev-only test dependencies unless noted):

```mermaid
flowchart TD
  subgraph Foundation["Foundations"]
    CORE["faultkeep-core"]
    TESTKIT["faultkeep-testkit"]
    URING["faultkeep-io-uring<br/>(Linux unsafe boundary)"]
  end

  subgraph Runtime["Runtime Kernel"]
    KERNEL["faultkeep-runtime-kernel"]
  end

  subgraph Node["Node Plane"]
    AGENT["faultkeep-agent"]
    PSDK["faultkeep-plugin-sdk"]
  end

  subgraph ControlAndEdge["Control, Functions & Edge"]
    CTRL["faultkeep-control"]
    FUNC["faultkeep-functions"]
    SVC["faultkeep-services"]
    CLI["faultkeep-cli"]
  end

  subgraph Verification["Verification, Lab & Examples"]
    ACC["faultkeep-acceptance"]
    QUAL["faultkeep-qualification"]
    LAB["faultkeep-lab"]
    EX_ACTOR["examples/actor-plugin"]
    EX_JOURNEY["examples/service-journey"]
    FUZZ["fuzz/ (faultkeep-fuzz)"]
  end

  TESTKIT --> CORE
  KERNEL --> CORE
  KERNEL -->|"Linux target"| URING
  PSDK --> AGENT

  FUNC --> CTRL
  FUNC --> KERNEL

  SVC --> CTRL
  SVC --> FUNC
  SVC -->|"dev/integration"| AGENT

  CLI --> AGENT
  CLI --> CTRL

  LAB --> ACC
  LAB --> AGENT
  LAB --> KERNEL

  EX_ACTOR --> AGENT
  EX_ACTOR --> PSDK
  EX_ACTOR --> KERNEL

  EX_JOURNEY --> AGENT
  EX_JOURNEY --> CTRL
  EX_JOURNEY --> EX_ACTOR

  FUZZ --> AGENT
  FUZZ --> CTRL
```

Independent crates with no workspace-internal library dependencies:

- `faultkeep-acceptance` and `faultkeep-qualification` are intentionally self-contained so simulation models, compatibility checks, and release gates can verify contracts without coupling to daemon internals.
- `examples/foundations` (`faultkeep-foundations`) is standalone for OS/systems observation labs (`ownership_transfer`, `bounded_backpressure`, `nonblocking_pipe`, `unix_socket_echo`, `child_outcomes`, `systemd_user_service`).

---

## Subsystem & Module Deep-Dive

### 1. Foundations & Unsafe Isolation

- **`crates/faultkeep-core`** ([src/lib.rs](crates/faultkeep-core/src/lib.rs), [src/time.rs](crates/faultkeep-core/src/time.rs)): Defines the monotonic `Clock` trait and `SystemClock` so timers, leases, and schedulers share one time contract.
- **`crates/faultkeep-testkit`** ([src/lib.rs](crates/faultkeep-testkit/src/lib.rs)): Provides `ManualClock`, monotonic `Sequence`, bounded `EventJournal`, redacted `TraceCapture`, `TempWorkspace`, `Eventually` polling helpers, and `ScriptedChild` (backed by `faultkeep_test_child`).
- **`crates/faultkeep-io-uring`** ([src/lib.rs](crates/faultkeep-io-uring/src/lib.rs)):
  - The only crate in the workspace that relaxes `unsafe_code` from `forbid` to `deny`.
  - `RingDriver` owns the submission queue (SQ), completion queue (CQ), and a fixed-capacity slot table (`ActiveOperation`) holding every buffer and `OwnedFd` referenced by an in-flight SQE.
  - Only two `#[allow(unsafe_code)]` sites exist:
    1. `push_owned_entry`: pushes an SQE only after its backing resource is stored in a non-moving slot that cannot be released until the matching CQE is drained.
    2. `accepted_owned_fd`: converts a non-negative `accept` CQE result into an `OwnedFd`.
  - On `Drop`, `RingDriver` cancels and drains in-flight operations before releasing slot memory so the kernel never writes into freed buffers.

### 2. Runtime Kernel (`crates/faultkeep-runtime-kernel`)

Owns cooperative scheduling, bounded actors, structured cancellation, supervision, and Linux I/O integration:

| Area | Modules | Responsibility |
| --- | --- | --- |
| Actors & messaging | `actor`, `async_actor`, `messaging` | Bounded mailboxes, request/reply, generation-tagged actor handles, synchronous and async actor loops |
| Executors & placement | `executor`, `multi_executor`, `work_stealing`, `topology`, `placement` | Single-worker and multi-worker cooperative executors, work-stealing deques, NUMA/cache topology modeling, placement policies |
| Time & cancellation | `timer`, `cancellation` | Monotonic timer wheel/heap, structured cancellation tokens and drain scopes |
| Supervision | `supervision`, `group_restart` | Restart budgets, backoff, panic classification (requires `panic = "unwind"` in release builds), one-for-one / group restart policies |
| I/O & resources | `linux_fd`, `io_driver`, `epoll_reactor`, `io_uring_driver`, `completion_backend`, `completion_io`, `async_resource` | Owned Linux FD wrappers, readiness (`epoll`) and completion (`io_uring`) backends behind a unified async resource facade |
| Runtime entry | `runtime` | Composes executor, timers, I/O backend, and shutdown budgets into a runnable kernel |

### 3. Node Plane (`crates/faultkeep-agent` & `crates/faultkeep-plugin-sdk`)

Runs on each host to reconcile desired assignments into isolated local processes and plugins.

**Binaries in `faultkeep-agent`:**

- `faultkeep-agent` ([src/bin/faultkeep-agent.rs](crates/faultkeep-agent/src/bin/faultkeep-agent.rs)): Local node supervisor managing plugin lifecycles, activation recovery, Unix IPC, and health reporting.
- `faultkeep-syncer` ([src/bin/faultkeep-syncer.rs](crates/faultkeep-agent/src/bin/faultkeep-syncer.rs)): Authenticates with `faultkeep-controller` over mTLS, enrolls/heartbeats, downloads & verifies digest-pinned artifacts, and performs durable handshakes with `faultkeep-agent`.
- `faultkeep-launcher` ([src/bin/faultkeep-launcher.rs](crates/faultkeep-agent/src/bin/faultkeep-launcher.rs)): Scoped child-process launcher enforcing process-group and resource boundaries.

**Key modules in `faultkeep-agent`:**

- **Config & manifests:** `manifest` (strict TOML validation, `deny_unknown_fields`, path/size/limit checks), `contracts` (service/plugin capability & authorization contracts).
- **Artifacts & atomic state:** `layout` (atomic directory/symlink staging), `artifact_store` (content-addressed verification & archive extraction), `artifact_download` (bounded mTLS download), `activation` (crash-recoverable activation journal), `sync_handshake` (durable syncer-to-agent handoff).
- **IPC & admission:** `protocol` (length-bounded Prost protobuf framing), `admission` (Unix `SO_PEERCRED` peer-credential admission), `routing` (local instance routing state).
- **Process lifecycle & isolation:** `process`, `resources` (Linux systemd D-Bus transient scopes via `zbus` and rlimits), `plugin_supervisor`, `worker_runtime`, `production`, `production_lifecycle`, `daemon`, `controller_client`, `telemetry`, `failure_matrix`.

**`crates/faultkeep-plugin-sdk`** ([src/lib.rs](crates/faultkeep-plugin-sdk/src/lib.rs)):

- Provides the typed local plugin session loop over authenticated Unix IPC, enforcing generation fencing, health-check escalation, and ordered drain/shutdown.

### 4. Control Plane (`crates/faultkeep-control`)

Owns cluster desired state, node enrollment, placement scheduling, rollout progression, and transactional persistence.

- **Binary:** `faultkeep-controller` ([src/bin/faultkeep-controller.rs](crates/faultkeep-control/src/bin/faultkeep-controller.rs)).
- **Domain models:** `model` (projects, workloads, releases, placements, nodes, fencing tokens), `function_model` (trusted function definitions, triggers, scaling bounds).
- **Persistence:** `store` defines the repository trait with both `MemoryRepository` (for deterministic tests) and `PostgresRepository` (verified TLS via `native-tls`/`postgres-native-tls`, transactional fencing checks, outbox/lease state).
- **Auth & APIs:** `oidc` (offline-pinned OIDC JWT verification with bounded clock skew, no runtime remote JWKS fetches), `desired_api` (operator desired-state API with tenant/project RBAC and server-owned status fields), `enrollment` (bootstrap/mTLS node enrollment and session fencing), `node_api` (heartbeat, assignment watch, and status reporting).
- **Reconciliation & scheduling:** `scheduler` (constraint- and capacity-aware placement), `rollout` (canary steps, health gates, automatic rollback), `capacity` (demand aggregation for autoscaling), `daemon` (mTLS HTTP server wiring and graceful shutdown).

### 5. Functions & Edge Plane (`crates/faultkeep-functions`, `crates/faultkeep-services`, `crates/faultkeep-cli`)

- **`crates/faultkeep-functions`:**
  - `model` & `protocol`: Bounded invocation envelopes, payload limits, and generation-fenced worker protocol.
  - `autoscale`: Hysteresis-based target replica calculator (scale-up, cooldown, min/max bounds, cold-start demand).
  - `gateway`: Synchronous invocation gateway with cold-start coalescing and per-function concurrency caps.
  - `delivery` & `postgres_store`: Durable **at-least-once** asynchronous invocation queue with unique `lease_token` ownership, lease expiry/reclaim, single-terminal-result fencing, dead-letter queue (DLQ), and retention pruning.
  - `sdk`: Actor-backed function worker SDK built on `faultkeep-runtime-kernel`.
- **`crates/faultkeep-services`:**
  - **Binaries:** `faultkeep-router` ([src/bin/faultkeep-router.rs](crates/faultkeep-services/src/bin/faultkeep-router.rs)) and `faultkeep-gateway` ([src/bin/faultkeep-gateway.rs](crates/faultkeep-services/src/bin/faultkeep-gateway.rs)).
  - **Modules:** `configuration` (digest-pinned config/secret rotation), `access` (RBAC, quotas, hash-chained audit logs), `endpoints` (atomic last-known-good endpoint table updates), `rollout` (traffic shifting and rollback recovery), `worker_client` (mTLS upstream forwarding), `router_delivery`, `async_dispatch`, `edge`, `edge_feed`, `capacity_client`, `production`.
- **`crates/faultkeep-cli`:**
  - **Binary:** `faultkeepctl` ([src/main.rs](crates/faultkeep-cli/src/main.rs)).
  - **Modules:** `lib` (strict command parsing, request planning, local `doctor` prechecks) and `transport` (bounded mTLS/OIDC HTTP client).

### 6. Verification, Lab, Packaging & Fuzzing

- **`crates/faultkeep-acceptance`** (`faultkeep-acceptance`): Deterministic datacenter failure simulator (`simulation`), rolling upgrade compatibility windows (`compatibility`), signed lab evidence verification (`evidence`), and structured JSON reporting (`report`).
- **`crates/faultkeep-qualification`** (`faultkeep-qualify`, `faultkeep-workload`): Automated `security`, `performance`, `capacity`, `packaging`, and `release` gate suites.
- **`crates/faultkeep-lab`**: Real-lab mTLS providers (`faultkeep-object-provider`, `faultkeep-secret-provider`, `faultkeep-observability-sink`), sample workloads (`sample-http`, `sample-background`, `sample-plugin`), kernel probe (`faultkeep-kernel-conformance`), and evidence collector (`faultkeep-lab-evidence`).
- **`packaging/`**: Hardened systemd unit files (`packaging/systemd/`), default TOML configs (`packaging/config/`), Debian control metadata, install/upgrade/rollback/backup/restore scripts, and shell fixture tests (`packaging/tests/`).
- **`fuzz/`**: Standalone `cargo-fuzz` workspace targeting `manifest`, `protocol`, `archive`, and `api_wire`.
- **`lab/` & `demo/`**: Multi-host Vagrant topology and live failover probes under `lab/`; optional Python/Podman local journey wrappers under `demo/service-journey/`.

---

## Core Fencing & State-Transition Flows

### Node Session & Assignment Fencing

When a node restarts or reconnects, its `boot_id` or `session_epoch` advances. The controller rejects heartbeats or status reports carrying a stale session or an outdated `cluster_incarnation` / `controller_epoch`.

```mermaid
sequenceDiagram
  participant Sync as faultkeep-syncer
  participant Ctrl as faultkeep-controller
  participant Store as Postgres / Memory Store
  participant Agent as faultkeep-agent

  Sync->>Ctrl: Enroll(node_id, boot_id, mTLS cert)
  Ctrl->>Store: Mint session_epoch (+1), return cluster_incarnation & controller_epoch
  Store-->>Ctrl: FencedSession
  Ctrl-->>Sync: Session(session_epoch, controller_epoch, cluster_incarnation)

  loop Bounded Heartbeat & Watch
    Sync->>Ctrl: Heartbeat / Watch(session_epoch, boot_id, cluster_incarnation)
    Ctrl->>Store: Verify fencing tokens (reject stale fail-closed)
    Store-->>Ctrl: DesiredAssignment(generation)
    Ctrl-->>Sync: Assignment(generation, digest-pinned artifacts)
    Sync->>Agent: Durable SyncHandshake(generation, verified digest)
    Agent->>Agent: Atomic layout stage + activation journal commit
    Agent-->>Sync: ActiveStatus(generation)
    Sync->>Ctrl: ReportStatus(session_epoch, generation)
  end
```

### Durable Async Function Delivery (At-Least-Once, Single Terminal Result)

Asynchronous invocations are never claimed to execute exactly once. Instead, each dispatch mints a unique `lease_token`, and only the holder of the active lease can commit a terminal result before lease expiry.

```mermaid
stateDiagram-v2
  [*] --> Queued: Enqueue(invocation_id, payload_digest)
  Queued --> Leased: Claim(lease_token, lease_deadline)
  Leased --> Succeeded: Complete(lease_token) [active lease & first terminal]
  Leased --> Retrying: FailRetryable(lease_token) or LeaseExpired
  Retrying --> Leased: Claim(new_lease_token, new_deadline)
  Retrying --> DeadLettered: AttemptsExhausted / NonRetryable
  Leased --> DeadLettered: FailTerminal(lease_token)
  Succeeded --> [*]: RetentionPrune
  DeadLettered --> [*]: RetentionPrune
```

Any late completion carrying an expired `lease_token` or targeting an already-terminal invocation is rejected by the store without mutating state.

---

## Contributor Guide

### Where to Make Changes

| Task | Starting Files |
| --- | --- |
| Add or change a desired-state resource field | `crates/faultkeep-control/src/model.rs`, `desired_api.rs`, `store.rs`, and matching tests in `crates/faultkeep-control/tests/`; update `crates/faultkeep-cli/src/lib.rs` if operator-facing |
| Modify node manifest schema or artifact checks | `crates/faultkeep-agent/src/manifest.rs`, `artifact_store.rs`, `packaging/config/`, and `fuzz/fuzz_targets/manifest.rs` / `archive.rs` |
| Add or adjust a runtime scheduling or I/O primitive | `crates/faultkeep-runtime-kernel/src/` (and `crates/faultkeep-io-uring/src/lib.rs` only if touching the Linux `io_uring` ring); add unit + Loom tests in `crates/faultkeep-runtime-kernel/tests/` |
| Change edge routing, quotas, or function delivery | `crates/faultkeep-functions/src/` (`delivery.rs`, `postgres_store.rs`, `gateway.rs`, `autoscale.rs`) and `crates/faultkeep-services/src/` (`endpoints.rs`, `access.rs`, `router_delivery.rs`) |
| Add a new CLI subcommand | `crates/faultkeep-cli/src/lib.rs`, `transport.rs`, and `crates/faultkeep-cli/tests/commands.rs` |
| Update systemd units, configs, or install scripts | `packaging/systemd/`, `packaging/config/`, `packaging/scripts/`, and verify with `make packaging-verify` |

### Coding Standards & Workspace Lints

Workspace lints are configured in [Cargo.toml](Cargo.toml) and enforced in CI:

- **Toolchain:** Rust `1.97.1`, edition `2024`. Keep `Cargo.lock` consistent (`--locked` in CI).
- **Documentation:** `missing_docs = "warn"` combined with `RUSTDOCFLAGS="-D warnings"` means every new public item needs a doc comment.
- **Safety:** `unsafe_code = "forbid"` across the workspace. Do not introduce `unsafe` outside `crates/faultkeep-io-uring`.
- **Clippy:** `correctness = "deny"`, and `make lint` runs `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- **Panics in release builds:** Keep `panic = "unwind"` in `[profile.release]` so actor supervision can catch and classify task panics.
- **Wire & config schemas:** Prefer `#[serde(deny_unknown_fields)]` on external configs and API payloads, redact secrets in `Debug`/`Display` implementations, and enforce explicit byte/count bounds before allocating.

### Verification Before Submitting

Run focused tests for the crate you changed, then run the proportional workspace gates from [Makefile](Makefile):

```sh
# Fast crate-level feedback
cargo test --locked -p <crate-name> --all-targets

# Standard pre-submission gate (matches CI)
make fmt-check
make lint
make test
make doc
make packaging-verify
sh scripts/secret-scan.sh
```

When touching concurrency primitives, release profiles, or Linux-specific I/O/process code, also run the relevant specialized gates:

- Concurrency models: `make loom-verify`
- Release panic supervision: `make release-panic-verify`
- Linux I/O & agent isolation (on a Linux host): `make linux-runtime-verify` and `make linux-agent-verify`
- Parsers & wire formats (with nightly + `cargo-fuzz`): `make fuzz-verify`
