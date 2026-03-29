//! Operator command parsing, local diagnostics, and bounded mutation requests.

use faultkeep_agent::manifest::{ValidatedManifest, parse_json, parse_toml};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt, fs, path::Path};

pub mod transport;

/// Maximum accepted input document size.
pub const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;

/// A command understood by the operator client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Query controller liveness over the authenticated transport.
    Health,
    /// Query controller readiness over the authenticated transport.
    Ready,
    /// Create or compare-and-swap a service desired-state document.
    Apply {
        /// Strict JSON service document path.
        file: String,
        /// Strict initial revision document path, required only for creation.
        revision_file: Option<String>,
        /// Stable identity for safe mutation replay.
        idempotency_key: String,
        /// Observed version for compare-and-swap, absent on create.
        expected_resource_version: Option<u64>,
    },
    /// Create or compare-and-swap a project desired-state document.
    ApplyProject {
        /// Strict JSON project document path.
        file: String,
        /// Stable identity for safe mutation replay.
        idempotency_key: String,
        /// Observed version for compare-and-swap, absent on create.
        expected_resource_version: Option<u64>,
    },
    /// Create an immutable revision document.
    ApplyRevision {
        /// Owning project identity.
        project: String,
        /// Strict JSON revision document path.
        file: String,
        /// Stable identity for safe mutation replay.
        idempotency_key: String,
    },
    /// Create or compare-and-swap a function desired-state document.
    ApplyFunction {
        /// Strict JSON function document path.
        file: String,
        /// Strict initial revision path, required only for creation.
        revision_file: Option<String>,
        /// Stable identity for safe mutation replay.
        idempotency_key: String,
        /// Observed version for compare-and-swap, absent on create.
        expected_resource_version: Option<u64>,
    },
    /// Create one immutable function revision document.
    ApplyFunctionRevision {
        /// Owning project identity.
        project: String,
        /// Strict JSON revision document path.
        file: String,
        /// Stable identity for safe mutation replay.
        idempotency_key: String,
    },
    /// Read one service within an authorized project.
    Get {
        /// Authorized project identity.
        project: String,
        /// Server-assigned service resource identity.
        service: String,
    },
    /// Read one project.
    GetProject {
        /// Canonical project resource identity.
        project: String,
    },
    /// Read one immutable revision within an authorized project.
    GetRevision {
        /// Authorized project identity.
        project: String,
        /// Immutable revision resource identity.
        revision: String,
    },
    /// Read one function within an authorized project.
    GetFunction {
        /// Authorized project identity.
        project: String,
        /// Server-assigned function identity.
        function: String,
    },
    /// Read one immutable function revision within an authorized project.
    GetFunctionRevision {
        /// Authorized project identity.
        project: String,
        /// Immutable revision identity.
        revision: String,
    },
    /// List a bounded page of services within one project.
    List {
        /// Authorized project identity.
        project: String,
        /// Exclusive resource-identity cursor.
        page_after: Option<String>,
        /// Maximum number of services returned.
        limit: u32,
    },
    /// List a bounded page of projects visible to the principal.
    ListProjects {
        /// Exclusive resource-identity cursor.
        page_after: Option<String>,
        /// Maximum number of projects returned.
        limit: u32,
    },
    /// List a bounded page of immutable revisions in one project.
    ListRevisions {
        /// Authorized project identity.
        project: String,
        /// Optional owning-service identity.
        service: Option<String>,
        /// Exclusive resource-identity cursor.
        page_after: Option<String>,
        /// Maximum number of revisions returned.
        limit: u32,
    },
    /// List a bounded page of functions within one project.
    ListFunctions {
        /// Authorized project identity.
        project: String,
        /// Exclusive resource-identity cursor.
        page_after: Option<String>,
        /// Maximum number of functions returned.
        limit: u32,
    },
    /// List immutable function revisions within one project.
    ListFunctionRevisions {
        /// Authorized project identity.
        project: String,
        /// Optional owning-function identity.
        function: Option<String>,
        /// Exclusive resource-identity cursor.
        page_after: Option<String>,
        /// Maximum number of revisions returned.
        limit: u32,
    },
    /// Read a bounded project-filtered desired-state event page.
    Watch {
        /// Authorized project identity.
        project: String,
        /// Last event sequence already observed.
        after_sequence: u64,
        /// Maximum number of events returned.
        limit: u32,
    },
    /// Validate a workload manifest and its executable.
    Check {
        /// Manifest path.
        manifest: String,
        /// Root beneath which the executable must resolve.
        root: String,
    },
    /// Validate a bounded service configuration document.
    CheckConfig {
        /// Configuration path.
        config: String,
    },
    /// Read a bounded local status snapshot.
    Status {
        /// Status snapshot path.
        state: String,
    },
    /// Request control-plane readiness status.
    StatusRequest {
        /// Wait until the deployment is ready.
        wait_ready: bool,
        /// Maximum wait in seconds.
        timeout_seconds: u32,
    },
    /// Read one durable operation by its stable identity.
    OperationGet {
        /// Stable operation identity.
        operation_id: String,
        /// Exact project scope, absent for platform operations.
        project_id: Option<String>,
    },
    /// Explicitly cancel one durable operation before reconciliation starts.
    OperationCancel {
        /// Stable operation identity.
        operation_id: String,
        /// Exact project scope, absent for platform operations.
        project_id: Option<String>,
    },
    /// Verify required local paths and parse a status snapshot.
    Doctor {
        /// Status snapshot path.
        state: String,
        /// Required runtime directory.
        runtime_dir: String,
    },
    /// Request that a node stop receiving placements.
    Drain {
        /// Target node identity.
        node: String,
        /// Whether disruption constraints may be overridden.
        force: bool,
    },
    /// Drain every eligible node for a coordinated maintenance operation.
    DrainAll {
        /// Maximum drain wait in seconds.
        timeout_seconds: u32,
    },
    /// Start a service rollout.
    Rollout {
        /// Target service identity.
        service: String,
        /// Immutable destination revision.
        revision: String,
    },
    /// Restore a service revision.
    Rollback {
        /// Target service identity.
        service: String,
        /// Known-good destination revision.
        revision: String,
    },
    /// Invoke a function synchronously or asynchronously.
    Invoke {
        /// Target function identity.
        function: String,
        /// Digest binding the request payload.
        payload_digest: String,
        /// Whether durable asynchronous acceptance is requested.
        asynchronous: bool,
    },
    /// Inspect, replay, or purge a dead-letter item.
    DeadLetter {
        /// Requested terminal-item operation.
        action: DeadLetterAction,
        /// Stable invocation identity.
        invocation: String,
    },
    /// Check or execute a database migration plan.
    Migrate {
        /// Controller configuration path.
        config: Option<String>,
        /// Validate without applying.
        check_only: bool,
    },
    /// Restore encrypted control state and require post-restore verification.
    DatabaseRestore {
        /// Backup input path.
        input: String,
        /// Whether verification is mandatory.
        verify: bool,
    },
    /// Request one bounded acceptance operation from the controller.
    Acceptance {
        /// Stable acceptance operation name.
        name: String,
        /// Bounded non-secret parameters.
        parameters: std::collections::BTreeMap<String, String>,
    },
}

/// Authorized dead-letter operation requested by an operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadLetterAction {
    /// Read terminal metadata.
    Inspect,
    /// Return an item to the durable queue.
    Replay,
}

/// Machine-readable request emitted for a remote control API.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Drain a node.
    Drain {
        /// Target node identity.
        node: String,
        /// Whether disruption constraints may be overridden.
        force: bool,
    },
    /// Coordinated fleet drain.
    DrainAll {
        /// Maximum drain wait in seconds.
        timeout_seconds: u32,
    },
    /// Control-plane readiness query.
    Status {
        /// Wait until ready.
        wait_ready: bool,
        /// Maximum wait in seconds.
        timeout_seconds: u32,
    },
    /// Read one durable operation.
    OperationGet {
        /// Stable operation identity.
        operation_id: String,
        /// Exact project scope, absent for platform operations.
        project_id: Option<String>,
    },
    /// Explicitly cancel one durable operation before reconciliation starts.
    OperationCancel {
        /// Stable operation identity.
        operation_id: String,
        /// Exact project scope, absent for platform operations.
        project_id: Option<String>,
    },
    /// Roll a service forward.
    Rollout {
        /// Target service identity.
        service: String,
        /// Immutable destination revision.
        revision: String,
    },
    /// Roll a service back.
    Rollback {
        /// Target service identity.
        service: String,
        /// Known-good destination revision.
        revision: String,
    },
    /// Invoke a function.
    Invoke {
        /// Target function identity.
        function: String,
        /// Digest binding the request payload.
        payload_digest: String,
        /// Whether durable asynchronous acceptance is requested.
        asynchronous: bool,
    },
    /// Operate on a dead-letter item.
    DeadLetter {
        /// Requested terminal-item operation.
        action: DeadLetterAction,
        /// Stable invocation identity.
        invocation: String,
    },
    /// Database migration operation.
    Migrate {
        /// Optional controller configuration path.
        config: Option<String>,
        /// Validate without applying.
        check_only: bool,
    },
    /// Verified database restore operation.
    DatabaseRestore {
        /// Backup input path.
        input: String,
        /// Require verification.
        verify: bool,
    },
    /// Acceptance operation executed by the real controller.
    Acceptance {
        /// Stable acceptance operation name.
        name: String,
        /// Bounded non-secret parameters.
        parameters: std::collections::BTreeMap<String, String>,
    },
}

/// Minimal node-local status consumed by status and doctor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSnapshot {
    /// Status schema, allowing a client to fail closed on incompatible data.
    pub schema_version: u16,
    /// Stable node identity.
    pub node_id: String,
    /// Current authenticated node-session epoch.
    pub session_epoch: u64,
    /// Whether the agent currently accepts placements.
    pub accepting_placements: bool,
    /// Number of locally supervised processes.
    pub supervised_processes: u32,
}

/// Doctor result suitable for automation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorReport {
    /// Whether all checks passed.
    pub healthy: bool,
    /// Individual check outcomes, kept small and free of secrets.
    pub checks: Vec<DoctorCheck>,
}

/// One local diagnostic outcome.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorCheck {
    /// Stable check name.
    pub name: &'static str,
    /// Whether the check passed.
    pub passed: bool,
    /// Non-sensitive diagnostic text.
    pub detail: String,
}

/// Client-side failure with deliberately bounded diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CliError {
    /// Command syntax was invalid.
    Usage(String),
    /// An identifier or digest was invalid.
    InvalidValue(&'static str),
    /// A local file could not be read safely.
    ReadFailed(&'static str),
    /// A local document exceeded the safety limit.
    DocumentTooLarge,
    /// A manifest failed parse or semantic validation.
    InvalidManifest,
    /// A status document was incompatible or invalid.
    InvalidStatus,
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => formatter.write_str(message),
            Self::InvalidValue(field) => write!(formatter, "invalid {field}"),
            Self::ReadFailed(kind) => write!(formatter, "unable to read {kind}"),
            Self::DocumentTooLarge => formatter.write_str("document exceeds configured limit"),
            Self::InvalidManifest => formatter.write_str("manifest validation failed"),
            Self::InvalidStatus => {
                formatter.write_str("status document is invalid or incompatible")
            }
        }
    }
}

impl Error for CliError {}

/// Parses a command without consulting environment variables.
///
/// # Errors
/// Returns a usage or validation error for an unknown command or malformed arguments.
pub fn parse_command(arguments: &[String]) -> Result<Command, CliError> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Err(CliError::Usage(usage().to_owned()));
    };
    let tail = &arguments[1..];
    match command {
        "health" if tail.is_empty() => Ok(Command::Health),
        "ready" if tail.is_empty() => Ok(Command::Ready),
        "apply" => {
            let resource = option(tail, "--resource").unwrap_or_else(|| "service".into());
            let expected = optional_u64(tail, "--expected-resource-version", None)?;
            if expected == Some(0) {
                return Err(CliError::InvalidValue("resource version"));
            }
            let file = required_option(tail, "--file")?;
            let idempotency_key = checked_identifier(
                required_option(tail, "--idempotency-key")?,
                "idempotency key",
            )?;
            match resource.as_str() {
                "service" => {
                    strict_named_options(
                        tail,
                        &["--file", "--idempotency-key"],
                        &[
                            "--resource",
                            "--revision-file",
                            "--expected-resource-version",
                        ],
                    )?;
                    let revision_file = option(tail, "--revision-file");
                    if expected.is_none() != revision_file.is_some() {
                        return Err(CliError::InvalidValue("service create/update options"));
                    }
                    Ok(Command::Apply {
                        file,
                        revision_file,
                        idempotency_key,
                        expected_resource_version: expected,
                    })
                }
                "project" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--file", "--idempotency-key"],
                        &["--expected-resource-version"],
                    )?;
                    Ok(Command::ApplyProject {
                        file,
                        idempotency_key,
                        expected_resource_version: expected,
                    })
                }
                "revision" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--project", "--file", "--idempotency-key"],
                        &[],
                    )?;
                    if expected.is_some() {
                        return Err(CliError::InvalidValue("revision version"));
                    }
                    Ok(Command::ApplyRevision {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        file,
                        idempotency_key,
                    })
                }
                "function" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--file", "--idempotency-key"],
                        &["--revision-file", "--expected-resource-version"],
                    )?;
                    let revision_file = option(tail, "--revision-file");
                    if expected.is_none() != revision_file.is_some() {
                        return Err(CliError::InvalidValue("function create/update options"));
                    }
                    Ok(Command::ApplyFunction {
                        file,
                        revision_file,
                        idempotency_key,
                        expected_resource_version: expected,
                    })
                }
                "function-revision" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--project", "--file", "--idempotency-key"],
                        &[],
                    )?;
                    if expected.is_some() {
                        return Err(CliError::InvalidValue("function revision version"));
                    }
                    Ok(Command::ApplyFunctionRevision {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        file,
                        idempotency_key,
                    })
                }
                _ => Err(CliError::InvalidValue("resource")),
            }
        }
        "get" => match option(tail, "--resource").as_deref().unwrap_or("service") {
            "service" => {
                strict_named_options(tail, &["--project", "--service"], &["--resource"])?;
                Ok(Command::Get {
                    project: checked_identifier(required_option(tail, "--project")?, "project")?,
                    service: checked_identifier(required_option(tail, "--service")?, "service")?,
                })
            }
            "project" => {
                strict_named_options(tail, &["--resource", "--project"], &[])?;
                Ok(Command::GetProject {
                    project: checked_identifier(required_option(tail, "--project")?, "project")?,
                })
            }
            "revision" => {
                strict_named_options(tail, &["--resource", "--project", "--revision"], &[])?;
                Ok(Command::GetRevision {
                    project: checked_identifier(required_option(tail, "--project")?, "project")?,
                    revision: checked_identifier(required_option(tail, "--revision")?, "revision")?,
                })
            }
            "function" => {
                strict_named_options(tail, &["--resource", "--project", "--function"], &[])?;
                Ok(Command::GetFunction {
                    project: checked_identifier(required_option(tail, "--project")?, "project")?,
                    function: checked_identifier(required_option(tail, "--function")?, "function")?,
                })
            }
            "function-revision" => {
                strict_named_options(tail, &["--resource", "--project", "--revision"], &[])?;
                Ok(Command::GetFunctionRevision {
                    project: checked_identifier(required_option(tail, "--project")?, "project")?,
                    revision: checked_identifier(required_option(tail, "--revision")?, "revision")?,
                })
            }
            _ => Err(CliError::InvalidValue("resource")),
        },
        "list" => {
            let page_after = option(tail, "--after")
                .map(|value| checked_identifier(value, "page cursor"))
                .transpose()?;
            let limit = optional_u32(tail, "--limit", 100, 1_000)?;
            match option(tail, "--resource").as_deref().unwrap_or("service") {
                "service" => {
                    strict_named_options(
                        tail,
                        &["--project"],
                        &["--resource", "--after", "--limit"],
                    )?;
                    Ok(Command::List {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        page_after,
                        limit,
                    })
                }
                "project" => {
                    strict_named_options(tail, &["--resource"], &["--after", "--limit"])?;
                    Ok(Command::ListProjects { page_after, limit })
                }
                "revision" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--project"],
                        &["--service", "--after", "--limit"],
                    )?;
                    Ok(Command::ListRevisions {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        service: option(tail, "--service")
                            .map(|value| checked_identifier(value, "service"))
                            .transpose()?,
                        page_after,
                        limit,
                    })
                }
                "function" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--project"],
                        &["--after", "--limit"],
                    )?;
                    Ok(Command::ListFunctions {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        page_after,
                        limit,
                    })
                }
                "function-revision" => {
                    strict_named_options(
                        tail,
                        &["--resource", "--project"],
                        &["--function", "--after", "--limit"],
                    )?;
                    Ok(Command::ListFunctionRevisions {
                        project: checked_identifier(
                            required_option(tail, "--project")?,
                            "project",
                        )?,
                        function: option(tail, "--function")
                            .map(|value| checked_identifier(value, "function"))
                            .transpose()?,
                        page_after,
                        limit,
                    })
                }
                _ => Err(CliError::InvalidValue("resource")),
            }
        }
        "watch" => {
            strict_named_options(tail, &["--project"], &["--after-sequence", "--limit"])?;
            Ok(Command::Watch {
                project: checked_identifier(required_option(tail, "--project")?, "project")?,
                after_sequence: optional_u64(tail, "--after-sequence", Some(0))?
                    .ok_or(CliError::InvalidValue("watch cursor"))?,
                limit: optional_u32(tail, "--limit", 100, 1_000)?,
            })
        }
        "check" if option(tail, "--config").is_some() => Ok(Command::CheckConfig {
            config: required_option(tail, "--config")?,
        }),
        "check" => Ok(Command::Check {
            manifest: required_option(tail, "--manifest")?,
            root: required_option(tail, "--root")?,
        }),
        "status" if option(tail, "--state").is_some() => Ok(Command::Status {
            state: required_option(tail, "--state")?,
        }),
        "status" => Ok(Command::StatusRequest {
            wait_ready: flag(tail, "--wait-ready"),
            timeout_seconds: optional_u32(tail, "--timeout", 30, 3_600)?,
        }),
        "operation" if tail.first().map(String::as_str) == Some("get") => {
            strict_named_options(&tail[1..], &["--id"], &["--project"])?;
            Ok(Command::OperationGet {
                operation_id: checked_identifier(
                    required_option(&tail[1..], "--id")?,
                    "operation id",
                )?,
                project_id: option(&tail[1..], "--project")
                    .map(|project| checked_identifier(project, "project"))
                    .transpose()?,
            })
        }
        "operation" if tail.first().map(String::as_str) == Some("cancel") => {
            strict_named_options(&tail[1..], &["--id"], &["--project"])?;
            Ok(Command::OperationCancel {
                operation_id: checked_identifier(
                    required_option(&tail[1..], "--id")?,
                    "operation id",
                )?,
                project_id: option(&tail[1..], "--project")
                    .map(|project| checked_identifier(project, "project"))
                    .transpose()?,
            })
        }
        "doctor" => Ok(Command::Doctor {
            state: required_option(tail, "--state")?,
            runtime_dir: required_option(tail, "--runtime-dir")?,
        }),
        "drain" if flag(tail, "--all") => Ok(Command::DrainAll {
            timeout_seconds: optional_u32(tail, "--timeout", 300, 86_400)?,
        }),
        "drain" => Ok(Command::Drain {
            node: checked_identifier(required_option(tail, "--node")?, "node")?,
            force: flag(tail, "--force"),
        }),
        "rollout" => Ok(Command::Rollout {
            service: checked_identifier(required_option(tail, "--service")?, "service")?,
            revision: checked_identifier(required_option(tail, "--revision")?, "revision")?,
        }),
        "rollback" => Ok(Command::Rollback {
            service: checked_identifier(required_option(tail, "--service")?, "service")?,
            revision: checked_identifier(required_option(tail, "--revision")?, "revision")?,
        }),
        "invoke" => {
            let digest = required_option(tail, "--payload-digest")?;
            if !valid_sha256(&digest) {
                return Err(CliError::InvalidValue("payload digest"));
            }
            Ok(Command::Invoke {
                function: checked_identifier(required_option(tail, "--function")?, "function")?,
                payload_digest: digest,
                asynchronous: flag(tail, "--async"),
            })
        }
        "dlq" => {
            let action = match required_option(tail, "--action")?.as_str() {
                "inspect" => DeadLetterAction::Inspect,
                "replay" => DeadLetterAction::Replay,
                _ => return Err(CliError::InvalidValue("dead-letter action")),
            };
            Ok(Command::DeadLetter {
                action,
                invocation: checked_identifier(
                    required_option(tail, "--invocation")?,
                    "invocation",
                )?,
            })
        }
        "migrate" => Ok(Command::Migrate {
            config: option(tail, "--config"),
            check_only: flag(tail, "--check"),
        }),
        "database" if tail.first().map(String::as_str) == Some("restore") => {
            Ok(Command::DatabaseRestore {
                input: required_option(tail, "--input")?,
                verify: flag(tail, "--verify"),
            })
        }
        "acceptance" => parse_acceptance(tail),
        _ => Err(CliError::Usage(usage().to_owned())),
    }
}

/// Executes local validation or returns a serialized remote request.
///
/// # Errors
/// Returns bounded filesystem, parsing, or compatibility errors.
pub fn execute(command: Command) -> Result<String, CliError> {
    match command {
        Command::Health
        | Command::Ready
        | Command::Apply { .. }
        | Command::ApplyProject { .. }
        | Command::ApplyRevision { .. }
        | Command::ApplyFunction { .. }
        | Command::ApplyFunctionRevision { .. }
        | Command::Get { .. }
        | Command::GetProject { .. }
        | Command::GetRevision { .. }
        | Command::GetFunction { .. }
        | Command::GetFunctionRevision { .. }
        | Command::List { .. }
        | Command::ListProjects { .. }
        | Command::ListRevisions { .. }
        | Command::ListFunctions { .. }
        | Command::ListFunctionRevisions { .. }
        | Command::Watch { .. } => Err(CliError::Usage(
            "health and ready require authenticated remote execution".to_owned(),
        )),
        Command::Check { manifest, root } => {
            check_manifest(Path::new(&manifest), Path::new(&root))?;
            Ok("{\"valid\":true}".to_owned())
        }
        Command::CheckConfig { config } => {
            check_config(Path::new(&config))?;
            Ok("{\"valid\":true}".to_owned())
        }
        Command::Status { state } => {
            let status = read_status(Path::new(&state))?;
            serde_json::to_string(&status).map_err(|_| CliError::InvalidStatus)
        }
        Command::StatusRequest {
            wait_ready,
            timeout_seconds,
        } => serialize_request(ControlRequest::Status {
            wait_ready,
            timeout_seconds,
        }),
        Command::OperationGet {
            operation_id,
            project_id,
        } => serialize_request(ControlRequest::OperationGet {
            operation_id,
            project_id,
        }),
        Command::OperationCancel {
            operation_id,
            project_id,
        } => serialize_request(ControlRequest::OperationCancel {
            operation_id,
            project_id,
        }),
        Command::Doctor { state, runtime_dir } => {
            let report = doctor(Path::new(&state), Path::new(&runtime_dir));
            serde_json::to_string(&report).map_err(|_| CliError::InvalidStatus)
        }
        Command::Drain { node, force } => serialize_request(ControlRequest::Drain { node, force }),
        Command::DrainAll { timeout_seconds } => {
            serialize_request(ControlRequest::DrainAll { timeout_seconds })
        }
        Command::Rollout { service, revision } => {
            serialize_request(ControlRequest::Rollout { service, revision })
        }
        Command::Rollback { service, revision } => {
            serialize_request(ControlRequest::Rollback { service, revision })
        }
        Command::Invoke {
            function,
            payload_digest,
            asynchronous,
        } => serialize_request(ControlRequest::Invoke {
            function,
            payload_digest,
            asynchronous,
        }),
        Command::DeadLetter { action, invocation } => {
            serialize_request(ControlRequest::DeadLetter { action, invocation })
        }
        Command::Migrate { config, check_only } => {
            if let Some(path) = &config {
                check_config(Path::new(path))?;
            }
            serialize_request(ControlRequest::Migrate { config, check_only })
        }
        Command::DatabaseRestore { input, verify } => {
            if !verify || !Path::new(&input).is_file() {
                return Err(CliError::InvalidValue("restore input"));
            }
            serialize_request(ControlRequest::DatabaseRestore { input, verify })
        }
        Command::Acceptance { name, parameters } => {
            serialize_request(ControlRequest::Acceptance { name, parameters })
        }
    }
}

fn parse_acceptance(arguments: &[String]) -> Result<Command, CliError> {
    let name = checked_identifier(required_option(arguments, "--name")?, "acceptance name")?;
    if !matches!(
        name.as_str(),
        "bootstrap"
            | "rollout"
            | "drain"
            | "rotate-secret"
            | "platform-upgrade-rollback"
            | "controller-upgrade-one-at-a-time"
    ) {
        return Err(CliError::InvalidValue("acceptance name"));
    }
    let mut parameters = std::collections::BTreeMap::new();
    let mut name_seen = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--name" if !name_seen => {
                name_seen = true;
                index = index.saturating_add(2);
            }
            "--parameter" => {
                let value = arguments
                    .get(index.saturating_add(1))
                    .ok_or_else(|| CliError::Usage(usage().to_owned()))?;
                let (key, value) = value
                    .split_once('=')
                    .ok_or(CliError::InvalidValue("acceptance parameter"))?;
                if !valid_identifier(key)
                    || value.len() > 1_024
                    || value.contains(['\0', '\n', '\r'])
                    || parameters
                        .insert(key.to_owned(), value.to_owned())
                        .is_some()
                    || parameters.len() > 32
                {
                    return Err(CliError::InvalidValue("acceptance parameter"));
                }
                index = index.saturating_add(2);
            }
            _ => return Err(CliError::Usage(usage().to_owned())),
        }
    }
    if !name_seen {
        return Err(CliError::Usage(usage().to_owned()));
    }
    Ok(Command::Acceptance { name, parameters })
}

fn check_manifest(path: &Path, root: &Path) -> Result<(), CliError> {
    let input = read_bounded(path, "manifest")?;
    let raw = match path.extension().and_then(|extension| extension.to_str()) {
        Some("json") => parse_json(&input),
        Some("toml") => parse_toml(&input),
        _ => return Err(CliError::InvalidManifest),
    }
    .map_err(|_| CliError::InvalidManifest)?;
    ValidatedManifest::validate(raw, root)
        .map(|_| ())
        .map_err(|_| CliError::InvalidManifest)
}

fn check_config(path: &Path) -> Result<(), CliError> {
    let input = read_bounded(path, "configuration")?;
    let document: toml::Value = toml::from_str(&input).map_err(|_| CliError::InvalidManifest)?;
    let table = document.as_table().ok_or(CliError::InvalidManifest)?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(1)
        || table.len() > 128
    {
        return Err(CliError::InvalidManifest);
    }
    Ok(())
}

fn read_status(path: &Path) -> Result<StatusSnapshot, CliError> {
    let input = read_bounded(path, "status")?;
    let status: StatusSnapshot =
        serde_json::from_str(&input).map_err(|_| CliError::InvalidStatus)?;
    if status.schema_version != 1 || !valid_identifier(&status.node_id) || status.session_epoch == 0
    {
        return Err(CliError::InvalidStatus);
    }
    Ok(status)
}

fn doctor(state: &Path, runtime_dir: &Path) -> DoctorReport {
    let status = read_status(state);
    let directory = fs::metadata(runtime_dir)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false);
    let checks = vec![
        DoctorCheck {
            name: "status_schema",
            passed: status.is_ok(),
            detail: if status.is_ok() {
                "compatible"
            } else {
                "unavailable or invalid"
            }
            .to_owned(),
        },
        DoctorCheck {
            name: "runtime_directory",
            passed: directory,
            detail: if directory {
                "available"
            } else {
                "missing or not a directory"
            }
            .to_owned(),
        },
    ];
    DoctorReport {
        healthy: checks.iter().all(|check| check.passed),
        checks,
    }
}

fn read_bounded(path: &Path, kind: &'static str) -> Result<String, CliError> {
    let metadata = fs::metadata(path).map_err(|_| CliError::ReadFailed(kind))?;
    if !metadata.is_file() {
        return Err(CliError::ReadFailed(kind));
    }
    if metadata.len() > MAX_DOCUMENT_BYTES {
        return Err(CliError::DocumentTooLarge);
    }
    fs::read_to_string(path).map_err(|_| CliError::ReadFailed(kind))
}

fn required_option(arguments: &[String], name: &str) -> Result<String, CliError> {
    let position = arguments
        .iter()
        .position(|argument| argument == name)
        .ok_or_else(|| CliError::Usage(format!("missing {name}")))?;
    arguments
        .get(position + 1)
        .filter(|value| !value.starts_with("--"))
        .cloned()
        .ok_or_else(|| CliError::Usage(format!("missing value for {name}")))
}

fn option(arguments: &[String], name: &str) -> Option<String> {
    let position = arguments.iter().position(|argument| argument == name)?;
    arguments
        .get(position + 1)
        .filter(|value| !value.starts_with("--"))
        .cloned()
}

fn optional_u32(
    arguments: &[String],
    name: &str,
    default: u32,
    maximum: u32,
) -> Result<u32, CliError> {
    let value = option(arguments, name)
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| CliError::InvalidValue("timeout"))
        })
        .transpose()?
        .unwrap_or(default);
    if value == 0 || value > maximum {
        return Err(CliError::InvalidValue("timeout"));
    }
    Ok(value)
}

fn optional_u64(
    arguments: &[String],
    name: &str,
    default: Option<u64>,
) -> Result<Option<u64>, CliError> {
    option(arguments, name)
        .map(|value| {
            value
                .parse::<u64>()
                .map(Some)
                .map_err(|_| CliError::InvalidValue("numeric option"))
        })
        .transpose()
        .map(|value| value.flatten().or(default))
}

fn strict_named_options(
    arguments: &[String],
    required: &[&str],
    optional: &[&str],
) -> Result<(), CliError> {
    if !arguments.len().is_multiple_of(2) {
        return Err(CliError::Usage(usage().into()));
    }
    let mut seen = std::collections::BTreeSet::new();
    for pair in arguments.chunks_exact(2) {
        let name = pair[0].as_str();
        if pair[1].starts_with("--")
            || (!required.contains(&name) && !optional.contains(&name))
            || !seen.insert(name)
        {
            return Err(CliError::Usage(usage().into()));
        }
    }
    if required.iter().any(|name| !seen.contains(name)) {
        return Err(CliError::Usage(usage().into()));
    }
    Ok(())
}

fn flag(arguments: &[String], name: &str) -> bool {
    arguments.iter().any(|argument| argument == name)
}

fn checked_identifier(value: String, field: &'static str) -> Result<String, CliError> {
    if valid_identifier(&value) {
        Ok(value)
    } else {
        Err(CliError::InvalidValue(field))
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn serialize_request(request: ControlRequest) -> Result<String, CliError> {
    serde_json::to_string(&request).map_err(|_| CliError::InvalidValue("request"))
}

/// Returns stable command-line usage text.
#[must_use]
pub const fn usage() -> &'static str {
    "usage: faultkeepctl [connection options] <health|ready|apply|get|list|watch|check|status|operation|doctor|drain|rollout|rollback|invoke|dlq|migrate|database|acceptance> [options]"
}
