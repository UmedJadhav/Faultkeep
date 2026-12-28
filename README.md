# Faultkeep

**A bounded, generation-fenced Rust platform for running long-lived services, local plugins, and trusted functions with deterministic lifecycle and failure semantics.**

Faultkeep is a self-contained systems-engineering workspace built from first principles in Rust 2024 (pinned to `1.97.1`). Rather than delegating scheduling, process supervision, admission control, and rollout state to external orchestrators, it models each boundary explicitly — from monotonic clocks and bounded actor mailboxes up through Linux `epoll`/`io_uring` ownership, mTLS/OIDC control daemons, PostgreSQL-backed transactional reconciliation, and hardened systemd packaging.

---

## Why Faultkeep Exists (Problem Statement)

Distributed service and function platforms routinely fail in subtle, compound ways:

- **Stale actors and split-brain writers:** A restarted worker, reconnected node, or deposed controller commits a late status update or terminal result after a newer incarnation has already taken over.
- **Unbounded memory and cascade overload:** Unbounded queues, unthrottled fan-out, and unbudgeted retries turn transient downstream slowness into OOM kills and retry storms.
- **Opaque lifecycle and silent resource leaks:** Dropped futures leak kernel descriptors or buffers mid-flight; child processes survive supervisor exit; ports get reused before connections finish draining.
- **Unsafe control and secret boundaries:** Client-supplied status fields, dynamic OIDC key discovery, plaintext database connections, or relative secret paths widen the blast radius of a single compromised caller.
- **Untestable concurrency:** Platforms that rely on wall-clock sleeps and ad-hoc mocks cannot deterministically verify restart storms, lease expiry, or crash recovery.

Faultkeep addresses these problems by enforcing a small set of non-negotiable invariants across every crate:

1. **Explicit fencing at every accepting boundary:** Every session, placement, rollout, lease, and worker response carries monotonic identity (`generation`, `session_epoch`, `boot_id`, `cluster_incarnation`, `controller_epoch`, `lease_token`) and rejects stale messages fail-closed.
2. **Bounded everything:** Mailboxes, task queues, I/O submission slots, output capture buffers, HTTP headers, invocation frames, retries, and shutdown drains all have explicit compile-time or validated runtime ceilings.
3. **Owned resources through kernel completion:** Descriptors, buffers, and child process groups stay owned until terminal proof (e.g., `io_uring` CQE retirement or reaped process exit). `unsafe_code = "forbid"` applies across the entire workspace except for the isolated Linux `io_uring` boundary in `faultkeep-io-uring`.
4. **Fail-closed security:** Verified mTLS certificates or offline-pinned OIDC tokens, server-side tenant/project RBAC, verified TLS for PostgreSQL, redacted secrets in `Debug`/audit output, and strict `deny_unknown_fields` wire/config schemas.
5. **Deterministic testability:** Monotonic `Clock` traits, deterministic journals/clocks in `faultkeep-testkit`, Loom concurrency models, property tests (`proptest`), libFuzzer targets, and real-lab evidence tooling.

---

## High-Level Architecture

The diagram below shows the native process boundaries and data flow across the platform. Native Rust daemons are the primary execution path; Python scripts under `demo/` are optional local orchestration wrappers.

```mermaid
flowchart LR
  subgraph Operators["Operator Boundary"]
    CLI["faultkeepctl<br/>(faultkeep-cli)"]
  end

  subgraph ControlPlane["Control Plane (mTLS / Offline-Pinned OIDC)"]
    CTRL["faultkeep-controller<br/>(faultkeep-control)"]
    PG[("PostgreSQL<br/>(Verified TLS)<br/>Desired State, Leases,<br/>Outbox, Invocations")]
    CTRL <--> PG
  end

  subgraph EdgePlane["Edge Plane (mTLS)"]
    ROUTER["faultkeep-router<br/>(faultkeep-services)"]
    GW["faultkeep-gateway<br/>(faultkeep-services +<br/>faultkeep-functions)"]
    GW <-->|"Durable Async Leases & Quotas"| PG
  end

  subgraph NodePlane["Node Plane (Per Host)"]
    SYNC["faultkeep-syncer<br/>(faultkeep-agent)"]
    AGENT["faultkeep-agent<br/>(faultkeep-agent)"]
    LAUNCH["faultkeep-launcher<br/>(faultkeep-agent)"]
    PLUG["Local Plugins & Workers<br/>(faultkeep-plugin-sdk +<br/>faultkeep-runtime-kernel)"]
    SYNC -->|"Durable Handshake<br/>& Verified Artifacts"| AGENT
    AGENT -->|"Scoped Spawn"| LAUNCH
    LAUNCH --> PLUG
    AGENT <-->|"Authenticated Unix IPC<br/>(Protobuf + Peer Creds)"| PLUG
  end

  CLI -->|"Desired State &<br/>Control Envelopes"| CTRL
  CTRL -->|"Fenced Endpoint &<br/>Catalog Snapshots"| ROUTER
  CTRL -->|"Fenced Snapshots &<br/>Capacity Demand"| GW
  GW -->|"Revision-Pinned<br/>mTLS Delivery"| ROUTER
  ROUTER -->|"Authenticated Upstream<br/>mTLS Forwarding"| PLUG
  SYNC <-->|"Enroll / Heartbeat /<br/>Watch / Report (mTLS)"| CTRL
```

For a deep dive into crate layering, module responsibilities, concurrency/I/O models, fencing protocols, and contributor workflows, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Faultkeep in Action

Faultkeep ships both native Rust daemons/CLI tooling and a read-only React/TypeScript operator companion console ([companion/](companion/README.md)). Below are screenshots from the operator UI alongside terminal captures from the deterministic datacenter acceptance simulator, Loom concurrency models, and CLI prechecks.

### Operator Companion UI

The read-only operator console ([companion/frontend](companion/frontend/package.json)) is built with React 19, TypeScript, D3, and Zod schema validation. It separates synthetic scenario observations from real measured telemetry, enforces strict CSP/origin boundaries, and never acts as a shadow control plane.

**Fleet Overview & Regional Rack Inspection** — Inspect per-region node readiness, CPU utilization, generation alignment, and rack-level health across assets, processes, and plugins:

![Faultkeep operator UI fleet overview and rack inspection](assets/ui-fleet-overview.png)

**Global Command Palette Search** — Keyboard-driven jump across assets, supervised processes, PIDs, and plugins (`↑`/`↓`, `Enter`, `Esc`):

![Faultkeep operator UI command palette search](assets/ui-command-palette.png)

**Measured Rolling Traffic History** — Bounded 120-sample D3 time-series with keyboard sample inspection (`Left`/`Right`, `Home`/`End`), explicit line breaks on missing values or instance restarts, and opt-in live follow:

![Faultkeep operator UI measured rolling traffic history](assets/ui-measured-history.png)

**Live Request & Fault-Injection Workbench** — Exercise real local catalogue reads and SQLite-backed demo orders against supervised processes while observing active fault profiles and instance boundaries:

![Faultkeep operator UI request workbench](assets/ui-request-workbench.png)

To run the companion UI locally, see [companion/README.md](companion/README.md).

### Deterministic Datacenter Acceptance Simulation

Runs 20 criteria and fault-injection scenarios — canary rollback, leader failover, database primary loss, network partition fencing, secret rotation, and stale-assignment rejection:

![Faultkeep acceptance simulator output](assets/acceptance-simulator.png)

### Runtime Kernel, Loom Models & Bounded Backpressure

Exhaustive Loom scheduler interleaving tests alongside the bounded actor counter and OS systems labs:

![Faultkeep runtime kernel and Loom output](assets/runtime-loom-labs.png)

### Operator CLI Prechecks & Deterministic Workload Generator

Machine-readable local `faultkeepctl doctor` validation and seeded `faultkeep-workload` invocation generation:

![Faultkeep CLI doctor and workload generator output](assets/cli-doctor-workload.png)

---

## Workspace Layout

| Path | Crate / Artifact | Role |
| --- | --- | --- |
| `crates/faultkeep-core` | `faultkeep-core` | Monotonic `Clock` and `SystemClock` scheduling time contract |
| `crates/faultkeep-testkit` | `faultkeep-testkit` | Deterministic clocks, monotonic sequences, bounded event journals, redacted trace capture, temporary filesystems, scripted child processes |
| `crates/faultkeep-io-uring` | `faultkeep-io-uring` | Unsafe-isolated Linux `io_uring` ring owner retaining descriptors/buffers until terminal CQE proof |
| `crates/faultkeep-runtime-kernel` | `faultkeep-runtime-kernel` | Bounded actors, cooperative single/multi-worker & topology-aware work-stealing executors, cancellation scopes, timers, supervision, `epoll`/`io_uring` async resources |
| `crates/faultkeep-agent` | `faultkeep-agent` | Node runtime (`faultkeep-agent`, `faultkeep-syncer`, `faultkeep-launcher`): manifest validation, atomic layout & activation recovery, protobuf IPC, peer-credential admission, process isolation, telemetry |
| `crates/faultkeep-plugin-sdk` | `faultkeep-plugin-sdk` | Typed, generation-fenced local plugin session SDK with health escalation and ordered shutdown |
| `crates/faultkeep-control` | `faultkeep-control` | Control plane (`faultkeep-controller`): project-scoped desired-state API, mTLS/OIDC auth, enrollment & session fencing, rollout planner, placement scheduler, PostgreSQL/in-memory repositories |
| `crates/faultkeep-functions` | `faultkeep-functions` | Trusted-function invocation model, fenced worker protocol, hysteresis autoscaler, synchronous cold-start-coalescing gateway, durable PostgreSQL lease/DLQ/retention delivery, actor worker SDK |
| `crates/faultkeep-services` | `faultkeep-services` | Edge & service layer (`faultkeep-router`, `faultkeep-gateway`): digest-pinned config/secret rotation, RBAC/quota/hash-chained audit, atomic LKG endpoint routing, rollout recovery, mTLS HTTP runtime |
| `crates/faultkeep-cli` | `faultkeep-cli` | Operator CLI (`faultkeepctl`): strict request planning, local `doctor` prechecks, bounded mTLS/OIDC transport |
| `crates/faultkeep-acceptance` | `faultkeep-acceptance` | Deterministic datacenter failure simulation, rolling compatibility windows, signed lab evidence verification (`faultkeep-acceptance`) |
| `crates/faultkeep-qualification` | `faultkeep-qualification` | Automated security, performance, capacity, and systemd packaging release gates (`faultkeep-qualify`, `faultkeep-workload`) |
| `crates/faultkeep-lab` | `faultkeep-lab` | Real-lab mTLS object/secret/observability providers, sample workloads, kernel-conformance probes, and evidence tooling |
| `examples/` | `foundations`, `actor-plugin`, `service-journey` | Linux systems labs, actor-backed plugin composition, and end-to-end native service journey |
| `packaging/` | Systemd, configs, scripts | Hardened systemd units, default TOML configs, Debian metadata, install/upgrade/rollback/backup scripts & fixture tests |
| `lab/` | Vagrant & shell probes | Multi-host Vagrant topology, provisioning scripts, and live failover/acceptance probes |
| `fuzz/` | `faultkeep-fuzz` | Standalone `cargo-fuzz` targets for `manifest`, `protocol`, `archive`, and `api_wire` |
| `demo/` | Optional demo adapters | Python/Podman orchestration wrappers for running `service-journey` locally |
| `companion/` | Operator companion UI | Read-only React/TypeScript/D3 inspection console and local Python collector/demo server |

---

## Prerequisites

- **Rust toolchain:** `1.97.1` with `clippy` and `rustfmt` (automatically selected via [rust-toolchain.toml](rust-toolchain.toml)).
- **Build tools:** `make` and a standard C toolchain (for vendored TLS/crypto crates).
- **Optional (for specialized gates):**
  - **Linux host:** required to execute live `epoll`, `io_uring`, Linux FD, and systemd D-Bus tests (`make linux-runtime-verify`, `make linux-agent-verify`).
  - **Isolated PostgreSQL:** required for `#[ignore]` live database tests in `faultkeep-control` and `faultkeep-functions`.
  - **Nightly Rust + `cargo-fuzz` / Miri / ASan:** required for `make fuzz-verify`, `make miri-verify`, and `make sanitizer-verify`.
  - **`cargo-audit` & `cargo-deny`:** required for `make security-verify`.

---

## Quickstart

Build the entire workspace and run the standard verification gates:

```sh
# Build all workspace crates, binaries, examples, and tests
make build

# Run unit, integration, property, and Loom model tests
make test

# Formatting, clippy (-D warnings), and rustdoc (-D warnings)
make fmt-check lint doc
```

Run targeted subsystem suites or examples:

```sh
# Run a single crate's full test suite
cargo test --locked -p faultkeep-control --all-targets
cargo test --locked -p faultkeep-runtime-kernel --all-targets

# Run the bounded actor counter example
cargo run --locked -p faultkeep-runtime-kernel --example counter

# Run the deterministic datacenter acceptance simulator (JSON report)
cargo run --locked -p faultkeep-acceptance --bin faultkeep-acceptance -- --json

# Run the local systems observation labs
make run-foundation BIN=ownership_transfer
make run-foundation BIN=bounded_backpressure
```

Verify packaging fixtures and run the pattern secret scan:

```sh
make packaging-verify
sh scripts/secret-scan.sh
```

---

## Verification Matrix

The [Makefile](Makefile) organizes verification into fast local checks and environment-specific gates:

| Target | Scope | Prerequisites |
| --- | --- | --- |
| `make ci` | `fmt-check`, `lint`, `test`, `doc`, `fleet-verify`, `qualification-verify`, `packaging-verify` | Rust 1.97.1 (macOS or Linux) |
| `make acceptance-verify` | All crate verification suites + lab inventory + packaging fixtures | Rust 1.97.1, Ruby (for `validate_inventory.rb`) |
| `make loom-verify` | Loom concurrency model tests for single- and multi-worker executors | Rust 1.97.1 |
| `make release-panic-verify` | Verifies release builds retain `panic = "unwind"` for actor supervision | Rust 1.97.1, Python 3 |
| `make linux-runtime-verify` | Live Linux FD, `epoll`, `io_uring`, async resource, and runtime integration tests | Linux host |
| `make linux-agent-verify` | Full Linux agent test suite (peer creds, systemd scopes, process isolation) | Linux host |
| `make security-verify` | `secret-scan.sh`, `cargo audit --deny warnings`, `cargo deny check` | `cargo-audit`, `cargo-deny` |
| `make fuzz-verify` | Runs libFuzzer over `manifest`, `protocol`, `archive`, and `api_wire` | Nightly Rust, `cargo-fuzz` |
| `make miri-verify` | Runs Miri on the `faultkeep-io-uring` unsafe boundary | Nightly Rust, Miri |
| `make sanitizer-verify` | Runs AddressSanitizer on `faultkeep-runtime-kernel` | Linux, Nightly Rust |

> **Note on qualification:** Passing local unit, simulation, or packaging-fixture checks verifies code invariants and schemas — it does not constitute live production fleet qualification, which requires the Linux, PostgreSQL, and multi-host lab gates.

---

## Important Build & Runtime Invariants

- **Release unwinding is mandatory:** `[profile.release]` sets `panic = "unwind"` in [Cargo.toml](Cargo.toml). Actor supervision catches and classifies task panics across startup, polling, and drop boundaries; switching to `panic = "abort"` breaks supervision.
- **Unsafe isolation:** `unsafe_code = "forbid"` is enforced workspace-wide. Only `crates/faultkeep-io-uring` overrides this to `unsafe_code = "deny"` with two narrowly documented `#[allow(unsafe_code)]` sites for `io_uring` SQE submission and accepted FD ownership transfer.
- **No fabricated exactly-once semantics:** Asynchronous function delivery is explicitly **at-least-once** with stable invocation identity, unique lease tokens, and single-terminal-result fencing.

---

## Releases & CI/CD

GitHub Actions workflows under [.github/workflows](.github/workflows) automate continuous verification and signed release builds:

- **[.github/workflows/ci.yml](.github/workflows/ci.yml):** Runs `make ci`, `cargo-deny`, Linux runtime/agent suites, live PostgreSQL contracts, release `panic = "unwind"` supervision checks, Miri, Loom, AddressSanitizer, and libFuzzer targets.
- **[.github/workflows/security.yml](.github/workflows/security.yml):** Scheduled and per-PR dependency audit, secret scan, fuzz build, and memory/concurrency verification.
- **[.github/workflows/release.yml](.github/workflows/release.yml):** Triggered on `v*.*` and `v*.*.*` tags (or manually via `workflow_dispatch` for dry-run builds). It runs preflight gates, builds `x86_64` (`amd64`) and `aarch64` (`arm64`) Linux binaries natively, packages and signs release bundles, CycloneDX SBOMs, provenance manifests, and Debian packages via [scripts/release-artifacts.sh](scripts/release-artifacts.sh) and [packaging/scripts/build-deb.sh](packaging/scripts/build-deb.sh), verifies every bundle with [packaging/scripts/faultkeep-verify-release](packaging/scripts/faultkeep-verify-release), attaches GitHub OIDC build provenance attestations, and publishes the GitHub Release.

Optional repository signing secrets for published releases:

| Secret | Purpose |
| --- | --- |
| `FAULTKEEP_COSIGN_PRIVATE_KEY` | Cosign private key used to sign binaries, `SHA256SUMS`, SBOM, provenance, and `.deb` packages |
| `FAULTKEEP_COSIGN_PASSWORD` | Passphrase for `FAULTKEEP_COSIGN_PRIVATE_KEY` (optional if key is unencrypted) |
| `FAULTKEEP_BUNDLE_SIGNING_KEY` | OpenSSL private key used to sign `faultkeep-bundle.tar` |

If these repository signing secrets are not configured (for either tagged releases or `workflow_dispatch` dry-runs), `release.yml` generates a single ephemeral release signing keypair for the run and publishes `faultkeep-cosign.pub` and `faultkeep-bundle.pub` with the release alongside GitHub OIDC build provenance attestations.

---

## Further Reading & Contributing
- Read [ARCHITECTURE.md](ARCHITECTURE.md) for the crate dependency graph, module-by-module design, fencing protocols, I/O ownership model, and a contributor guide for adding features or fixing bugs.
- Inspect [Cargo.toml](Cargo.toml), [Makefile](Makefile), and [.github/workflows/ci.yml](.github/workflows/ci.yml) for workspace lints, toolchain pinning, and CI gate definitions.
