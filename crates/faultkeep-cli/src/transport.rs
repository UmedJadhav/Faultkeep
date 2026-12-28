//! Bounded mutual-TLS transport for authenticated controller operations.

use crate::{CliError, Command, ControlRequest};
use faultkeep_control::{
    desired_api::{DesiredStateOperation, DesiredStateRequestEnvelope},
    function_model::{Function, FunctionId, FunctionRevision},
    model::{Project, ProjectId, ResourceId, ResourceVersion, Revision, Service, ServiceId},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env,
    error::Error,
    fmt, fs,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
const MAX_REQUEST_HEADER_BYTES: usize = 8 * 1024;
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Explicit source for a short-lived OIDC bearer token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BearerTokenSource {
    /// Read the token from this environment variable at request time.
    Environment(String),
    /// Read the token from this absolute credential file at request time.
    File(PathBuf),
}

/// Validated controller connection settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionOptions {
    /// HTTPS controller endpoint without path or query.
    pub endpoint: String,
    /// PEM controller trust roots.
    pub certificate_authority: PathBuf,
    /// PEM client certificate chain.
    pub client_certificate: PathBuf,
    /// PEM client private key.
    pub client_private_key: PathBuf,
    /// End-to-end connection and request deadline.
    pub deadline: Duration,
    /// Optional short-lived OIDC bearer-token source.
    pub bearer_token: Option<BearerTokenSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionDocument {
    schema_version: u16,
    endpoint: String,
    certificate_authority: PathBuf,
    client_certificate: PathBuf,
    client_private_key: PathBuf,
    deadline_ms: u64,
    #[serde(default)]
    oidc_token_env: Option<String>,
    #[serde(default)]
    oidc_token_file: Option<PathBuf>,
}

impl ConnectionOptions {
    /// Reads a strict bounded TOML connection document.
    ///
    /// # Errors
    /// Rejects oversized, malformed, incomplete, or invalid connection settings.
    pub fn load(path: &Path) -> Result<Self, TransportError> {
        let metadata = fs::metadata(path).map_err(|_| TransportError::Configuration)?;
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(TransportError::Configuration);
        }
        let document = fs::read_to_string(path).map_err(|_| TransportError::Configuration)?;
        let raw: ConnectionDocument =
            toml::from_str(&document).map_err(|_| TransportError::Configuration)?;
        if raw.schema_version != 1 {
            return Err(TransportError::Configuration);
        }
        let options = Self::new(
            raw.endpoint,
            raw.certificate_authority,
            raw.client_certificate,
            raw.client_private_key,
            Duration::from_millis(raw.deadline_ms),
        )?;
        let source = token_source(raw.oidc_token_env, raw.oidc_token_file)
            .map_err(|_| TransportError::Configuration)?;
        options.with_bearer_token_source(source)
    }

    /// Creates validated connection settings.
    ///
    /// # Errors
    /// Rejects a non-HTTPS endpoint, URL components, or an invalid deadline.
    pub fn new(
        endpoint: String,
        certificate_authority: PathBuf,
        client_certificate: PathBuf,
        client_private_key: PathBuf,
        deadline: Duration,
    ) -> Result<Self, TransportError> {
        parse_endpoint(&endpoint)?;
        if deadline < Duration::from_millis(100) || deadline > Duration::from_secs(300) {
            return Err(TransportError::Configuration);
        }
        if !certificate_authority.is_absolute()
            || !client_certificate.is_absolute()
            || !client_private_key.is_absolute()
        {
            return Err(TransportError::Configuration);
        }
        Ok(Self {
            endpoint,
            certificate_authority,
            client_certificate,
            client_private_key,
            deadline,
            bearer_token: None,
        })
    }

    /// Installs an explicit OIDC token source without loading the secret yet.
    ///
    /// # Errors
    /// Rejects malformed environment-variable names or non-absolute file paths.
    pub fn with_bearer_token_source(
        mut self,
        source: Option<BearerTokenSource>,
    ) -> Result<Self, TransportError> {
        if let Some(source) = &source {
            validate_token_source(source)?;
        }
        self.bearer_token = source;
        Ok(self)
    }
}

/// Fully parsed command-line invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invocation {
    /// Optional controller transport, required for remote commands.
    pub connection: Option<ConnectionOptions>,
    /// Parsed operator command.
    pub command: Command,
}

/// Parses strict global connection options followed by a command.
///
/// `--connection-config PATH` is exclusive with the direct endpoint/TLS flags.
///
/// # Errors
/// Returns syntax, configuration, or command validation errors.
pub fn parse_invocation(arguments: &[String]) -> Result<Invocation, TransportError> {
    let mut command_index = 0;
    while arguments
        .get(command_index)
        .is_some_and(|argument| argument.starts_with("--"))
    {
        if arguments.get(command_index.saturating_add(1)).is_none() {
            return Err(TransportError::Arguments);
        }
        command_index = command_index.saturating_add(2);
    }
    if command_index >= arguments.len() {
        return Err(TransportError::Arguments);
    }
    let global = &arguments[..command_index];
    let command = crate::parse_command(&arguments[command_index..]).map_err(TransportError::Cli)?;
    let connection = if global.is_empty() {
        None
    } else {
        Some(parse_global(global)?)
    };
    if is_remote(&command) && connection.is_none() {
        return Err(TransportError::MissingConnection);
    }
    Ok(Invocation {
        connection,
        command,
    })
}

fn parse_global(arguments: &[String]) -> Result<ConnectionOptions, TransportError> {
    if arguments.len() == 2 && arguments[0] == "--connection-config" {
        return ConnectionOptions::load(Path::new(&arguments[1]));
    }
    if !arguments.len().is_multiple_of(2) {
        return Err(TransportError::Arguments);
    }
    let mut endpoint = None;
    let mut ca = None;
    let mut certificate = None;
    let mut key = None;
    let mut deadline_ms = None;
    let mut oidc_token_env = None;
    let mut oidc_token_file = None;
    for pair in arguments.chunks_exact(2) {
        let slot = match pair[0].as_str() {
            "--endpoint" => &mut endpoint,
            "--tls-ca" => &mut ca,
            "--tls-cert" => &mut certificate,
            "--tls-key" => &mut key,
            "--deadline-ms" => &mut deadline_ms,
            "--oidc-token-env" => &mut oidc_token_env,
            "--oidc-token-file" => &mut oidc_token_file,
            _ => return Err(TransportError::Arguments),
        };
        if pair[1].is_empty() || slot.replace(pair[1].clone()).is_some() {
            return Err(TransportError::Arguments);
        }
    }
    let deadline_ms = deadline_ms
        .ok_or(TransportError::Arguments)?
        .parse::<u64>()
        .map_err(|_| TransportError::Arguments)?;
    ConnectionOptions::new(
        endpoint.ok_or(TransportError::Arguments)?,
        ca.ok_or(TransportError::Arguments)?.into(),
        certificate.ok_or(TransportError::Arguments)?.into(),
        key.ok_or(TransportError::Arguments)?.into(),
        Duration::from_millis(deadline_ms),
    )?
    .with_bearer_token_source(token_source(
        oidc_token_env,
        oidc_token_file.map(PathBuf::from),
    )?)
}

fn token_source(
    environment: Option<String>,
    file: Option<PathBuf>,
) -> Result<Option<BearerTokenSource>, TransportError> {
    match (environment, file) {
        (None, None) => Ok(None),
        (Some(name), None) => Ok(Some(BearerTokenSource::Environment(name))),
        (None, Some(path)) => Ok(Some(BearerTokenSource::File(path))),
        (Some(_), Some(_)) => Err(TransportError::Arguments),
    }
}

fn validate_token_source(source: &BearerTokenSource) -> Result<(), TransportError> {
    match source {
        BearerTokenSource::Environment(name)
            if !name.is_empty()
                && name.len() <= 128
                && name.bytes().enumerate().all(|(index, byte)| {
                    byte == b'_'
                        || byte.is_ascii_alphabetic()
                        || (index > 0 && byte.is_ascii_digit())
                }) =>
        {
            Ok(())
        }
        BearerTokenSource::File(path) if path.is_absolute() => Ok(()),
        _ => Err(TransportError::Configuration),
    }
}

struct BearerToken(Vec<u8>);

impl BearerToken {
    fn load(source: &BearerTokenSource) -> Result<Self, TransportError> {
        validate_token_source(source)?;
        let mut bytes = match source {
            BearerTokenSource::Environment(name) => env::var_os(name)
                .and_then(|value| value.into_string().ok())
                .map(String::into_bytes)
                .ok_or(TransportError::Credential)?,
            BearerTokenSource::File(path) => {
                let metadata =
                    fs::symlink_metadata(path).map_err(|_| TransportError::Credential)?;
                if !metadata.file_type().is_file()
                    || metadata.len() == 0
                    || metadata.len() > MAX_BEARER_TOKEN_BYTES as u64 + 2
                {
                    return Err(TransportError::Credential);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err(TransportError::Credential);
                    }
                }
                fs::read(path).map_err(|_| TransportError::Credential)?
            }
        };
        if bytes.ends_with(b"\r\n") {
            bytes.truncate(bytes.len() - 2);
        } else if bytes.ends_with(b"\n") {
            bytes.truncate(bytes.len() - 1);
        }
        if bytes.is_empty()
            || bytes.len() > MAX_BEARER_TOKEN_BYTES
            || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
        {
            bytes.fill(0);
            return Err(TransportError::Credential);
        }
        Ok(Self(bytes))
    }
}

impl Drop for BearerToken {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Executes local commands locally and remote commands over mutual TLS.
///
/// # Errors
/// Fails closed on transport, protocol, correlation, controller rejection, and local errors.
pub fn execute_invocation(invocation: Invocation) -> Result<String, TransportError> {
    match invocation.command {
        Command::Health => send_health(
            invocation
                .connection
                .ok_or(TransportError::MissingConnection)?,
            "/health",
        ),
        Command::Ready => send_health(
            invocation
                .connection
                .ok_or(TransportError::MissingConnection)?,
            "/ready",
        ),
        command @ (Command::Apply { .. }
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
        | Command::Watch { .. }) => {
            let connection = invocation
                .connection
                .ok_or(TransportError::MissingConnection)?;
            send_desired(&connection, command)
        }
        command if is_remote(&command) => {
            let connection = invocation
                .connection
                .ok_or(TransportError::MissingConnection)?;
            let request = into_control_request(command)?;
            send_control(&connection, &request)
        }
        command => crate::execute(command).map_err(TransportError::Cli),
    }
}

fn is_remote(command: &Command) -> bool {
    matches!(
        command,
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
            | Command::Watch { .. }
            | Command::StatusRequest { .. }
            | Command::OperationGet { .. }
            | Command::OperationCancel { .. }
            | Command::Drain { .. }
            | Command::DrainAll { .. }
            | Command::Rollout { .. }
            | Command::Rollback { .. }
            | Command::Invoke { .. }
            | Command::DeadLetter { .. }
            | Command::Migrate { .. }
            | Command::DatabaseRestore { .. }
            | Command::Acceptance { .. }
    )
}

fn send_desired(
    connection: &ConnectionOptions,
    command: Command,
) -> Result<String, TransportError> {
    let operation = into_desired_operation(command)?;
    let request_id = request_id()?;
    let body = serde_json::to_vec(&DesiredStateRequestEnvelope {
        schema_version: 1,
        request_id: request_id.clone(),
        operation,
    })
    .map_err(|_| TransportError::Protocol)?;
    if body.len() > MAX_BODY_BYTES {
        return Err(TransportError::RequestTooLarge);
    }
    let response = exchange(connection, "POST", "/v1/desired", &body)?;
    if !(200..300).contains(&response.status) {
        return Err(TransportError::HttpStatus(response.status));
    }
    let value: Value =
        serde_json::from_slice(&response.body).map_err(|_| TransportError::Protocol)?;
    if value.get("schema_version") != Some(&Value::from(1))
        || value.get("request_id") != Some(&Value::from(request_id))
    {
        return Err(TransportError::Correlation);
    }
    serde_json::to_string(&value).map_err(|_| TransportError::Protocol)
}

fn into_desired_operation(command: Command) -> Result<DesiredStateOperation, TransportError> {
    let operation = match command {
        Command::Apply {
            file,
            revision_file,
            idempotency_key,
            expected_resource_version,
        } => {
            let service = read_desired_document::<Service>(&file)?;
            match (expected_resource_version, revision_file) {
                (Some(expected), None) => DesiredStateOperation::ApplyService {
                    idempotency_key,
                    expected_resource_version: Some(ResourceVersion(expected)),
                    service: Box::new(service),
                },
                (None, Some(revision_file)) => DesiredStateOperation::BootstrapService {
                    idempotency_key,
                    service: Box::new(service),
                    revision: Box::new(read_desired_document::<Revision>(&revision_file)?),
                },
                _ => return Err(TransportError::Arguments),
            }
        }
        Command::ApplyProject {
            file,
            idempotency_key,
            expected_resource_version,
        } => DesiredStateOperation::ApplyProject {
            idempotency_key,
            expected_resource_version: expected_resource_version.map(ResourceVersion),
            project: Box::new(read_desired_document::<Project>(&file)?),
        },
        Command::ApplyRevision {
            project,
            file,
            idempotency_key,
        } => DesiredStateOperation::CreateRevision {
            project_id: ProjectId(project),
            idempotency_key,
            revision: Box::new(read_desired_document::<Revision>(&file)?),
        },
        Command::ApplyFunction {
            file,
            revision_file,
            idempotency_key,
            expected_resource_version,
        } => {
            let function = read_desired_document::<Function>(&file)?;
            match (expected_resource_version, revision_file) {
                (Some(expected), None) => DesiredStateOperation::ApplyFunction {
                    idempotency_key,
                    expected_resource_version: ResourceVersion(expected),
                    function: Box::new(function),
                },
                (None, Some(revision_file)) => DesiredStateOperation::BootstrapFunction {
                    idempotency_key,
                    function: Box::new(function),
                    revision: Box::new(read_desired_document::<FunctionRevision>(&revision_file)?),
                },
                _ => return Err(TransportError::Arguments),
            }
        }
        Command::ApplyFunctionRevision {
            project,
            file,
            idempotency_key,
        } => DesiredStateOperation::CreateFunctionRevision {
            project_id: ProjectId(project),
            idempotency_key,
            revision: Box::new(read_desired_document::<FunctionRevision>(&file)?),
        },
        Command::Get { project, service } => DesiredStateOperation::GetService {
            project_id: ProjectId(project),
            service_id: ResourceId(service),
        },
        Command::GetProject { project } => DesiredStateOperation::GetProject {
            project_id: ResourceId(project),
        },
        Command::GetRevision { project, revision } => DesiredStateOperation::GetRevision {
            project_id: ProjectId(project),
            revision_id: ResourceId(revision),
        },
        Command::GetFunction { project, function } => DesiredStateOperation::GetFunction {
            project_id: ProjectId(project),
            function_id: ResourceId(function),
        },
        Command::GetFunctionRevision { project, revision } => {
            DesiredStateOperation::GetFunctionRevision {
                project_id: ProjectId(project),
                revision_id: ResourceId(revision),
            }
        }
        Command::List {
            project,
            page_after,
            limit,
        } => DesiredStateOperation::ListServices {
            project_id: ProjectId(project),
            page_after: page_after.map(ResourceId),
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        Command::ListProjects { page_after, limit } => DesiredStateOperation::ListProjects {
            page_after: page_after.map(ResourceId),
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        Command::ListRevisions {
            project,
            service,
            page_after,
            limit,
        } => DesiredStateOperation::ListRevisions {
            project_id: ProjectId(project),
            service_id: service.map(ServiceId),
            page_after: page_after.map(ResourceId),
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        Command::ListFunctions {
            project,
            page_after,
            limit,
        } => DesiredStateOperation::ListFunctions {
            project_id: ProjectId(project),
            page_after: page_after.map(ResourceId),
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        Command::ListFunctionRevisions {
            project,
            function,
            page_after,
            limit,
        } => DesiredStateOperation::ListFunctionRevisions {
            project_id: ProjectId(project),
            function_id: function.map(FunctionId),
            page_after: page_after.map(ResourceId),
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        Command::Watch {
            project,
            after_sequence,
            limit,
        } => DesiredStateOperation::WatchProject {
            project_id: ProjectId(project),
            after_sequence,
            limit: usize::try_from(limit).map_err(|_| TransportError::Arguments)?,
        },
        _ => return Err(TransportError::Arguments),
    };
    Ok(operation)
}

fn read_desired_document<T: for<'de> Deserialize<'de>>(file: &str) -> Result<T, TransportError> {
    let metadata = fs::metadata(file).map_err(|_| TransportError::Arguments)?;
    if !metadata.is_file() || metadata.len() > MAX_BODY_BYTES as u64 {
        return Err(TransportError::RequestTooLarge);
    }
    let bytes = fs::read(file).map_err(|_| TransportError::Arguments)?;
    serde_json::from_slice(&bytes).map_err(|_| TransportError::Arguments)
}

fn into_control_request(command: Command) -> Result<ControlRequest, TransportError> {
    match command {
        Command::StatusRequest {
            wait_ready,
            timeout_seconds,
        } => Ok(ControlRequest::Status {
            wait_ready,
            timeout_seconds,
        }),
        Command::OperationGet {
            operation_id,
            project_id,
        } => Ok(ControlRequest::OperationGet {
            operation_id,
            project_id,
        }),
        Command::OperationCancel {
            operation_id,
            project_id,
        } => Ok(ControlRequest::OperationCancel {
            operation_id,
            project_id,
        }),
        Command::Drain { node, force } => Ok(ControlRequest::Drain { node, force }),
        Command::DrainAll { timeout_seconds } => Ok(ControlRequest::DrainAll { timeout_seconds }),
        Command::Rollout { service, revision } => Ok(ControlRequest::Rollout { service, revision }),
        Command::Rollback { service, revision } => {
            Ok(ControlRequest::Rollback { service, revision })
        }
        Command::Invoke {
            function,
            payload_digest,
            asynchronous,
        } => Ok(ControlRequest::Invoke {
            function,
            payload_digest,
            asynchronous,
        }),
        Command::DeadLetter { action, invocation } => {
            Ok(ControlRequest::DeadLetter { action, invocation })
        }
        Command::Migrate { config, check_only } => {
            if let Some(path) = &config {
                super::execute(Command::CheckConfig {
                    config: path.clone(),
                })
                .map_err(TransportError::Cli)?;
            }
            Ok(ControlRequest::Migrate { config, check_only })
        }
        Command::DatabaseRestore { input, verify } => {
            if !verify || !Path::new(&input).is_file() {
                return Err(TransportError::Cli(CliError::InvalidValue("restore input")));
            }
            Ok(ControlRequest::DatabaseRestore { input, verify })
        }
        Command::Acceptance { name, parameters } => {
            Ok(ControlRequest::Acceptance { name, parameters })
        }
        _ => Err(TransportError::Arguments),
    }
}

#[derive(Serialize)]
struct RequestEnvelope<'a> {
    schema_version: u16,
    request_id: &'a str,
    #[serde(flatten)]
    operation: &'a ControlRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseEnvelope {
    schema_version: u16,
    request_id: String,
    status: ResponseStatus,
    result: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResponseStatus {
    Completed,
    Accepted,
    Rejected,
}

fn send_control(
    connection: &ConnectionOptions,
    operation: &ControlRequest,
) -> Result<String, TransportError> {
    let request_id = request_id()?;
    let body = serde_json::to_vec(&RequestEnvelope {
        schema_version: 1,
        request_id: &request_id,
        operation,
    })
    .map_err(|_| TransportError::Protocol)?;
    if body.len() > MAX_BODY_BYTES {
        return Err(TransportError::RequestTooLarge);
    }
    let response = exchange(connection, "POST", "/v1/control", &body)?;
    validate_control_response(response.status, &response.body, &request_id)
}

fn validate_control_response(
    status: u16,
    body: &[u8],
    request_id: &str,
) -> Result<String, TransportError> {
    if !(200..300).contains(&status) {
        return Err(TransportError::HttpStatus(status));
    }
    let envelope: ResponseEnvelope =
        serde_json::from_slice(body).map_err(|_| TransportError::Protocol)?;
    if envelope.schema_version != 1 || envelope.request_id != request_id {
        return Err(TransportError::Correlation);
    }
    if matches!(envelope.status, ResponseStatus::Rejected) {
        return Err(TransportError::Rejected);
    }
    serde_json::to_string(&serde_json::json!({
        "schema_version": envelope.schema_version,
        "request_id": envelope.request_id,
        "status": match envelope.status {
            ResponseStatus::Completed => "completed",
            ResponseStatus::Accepted => "accepted",
            ResponseStatus::Rejected => "rejected",
        },
        "result": envelope.result,
    }))
    .map_err(|_| TransportError::Protocol)
}

fn send_health(connection: ConnectionOptions, path: &str) -> Result<String, TransportError> {
    let response = exchange(&connection, "GET", path, &[])?;
    if !(200..300).contains(&response.status) {
        return Err(TransportError::HttpStatus(response.status));
    }
    let value: Value =
        serde_json::from_slice(&response.body).map_err(|_| TransportError::Protocol)?;
    serde_json::to_string(&value).map_err(|_| TransportError::Protocol)
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn exchange(
    options: &ConnectionOptions,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<HttpResponse, TransportError> {
    let endpoint = parse_endpoint(&options.endpoint)?;
    let tls = load_tls(options)?;
    let bearer_token = options
        .bearer_token
        .as_ref()
        .map(BearerToken::load)
        .transpose()?;
    let deadline = Instant::now()
        .checked_add(options.deadline)
        .ok_or(TransportError::Connect)?;
    let addresses = endpoint
        .authority
        .to_socket_addrs()
        .map_err(|_| TransportError::Connect)?
        .take(16)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(TransportError::Connect);
    }
    let mut connected = None;
    for address in addresses {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if let Ok(stream) = TcpStream::connect_timeout(&address, remaining) {
            connected = Some(stream);
            break;
        }
    }
    let stream = connected.ok_or(TransportError::Connect)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(TransportError::Connect)?;
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| TransportError::Connect)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| TransportError::Connect)?;
    let name = ServerName::try_from(endpoint.host.clone()).map_err(|_| TransportError::Endpoint)?;
    let connection = ClientConnection::new(Arc::new(tls), name).map_err(|_| TransportError::Tls)?;
    let mut stream = StreamOwned::new(connection, stream);
    write_request(
        &mut stream,
        method,
        path,
        &endpoint.authority,
        body,
        bearer_token.as_ref(),
    )?;
    read_response(&mut DeadlineReader {
        stream: &mut stream,
        deadline,
    })
}

struct SensitiveHeaders(Vec<u8>);

impl Drop for SensitiveHeaders {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

fn write_request(
    stream: &mut impl Write,
    method: &str,
    path: &str,
    authority: &str,
    body: &[u8],
    bearer_token: Option<&BearerToken>,
) -> Result<(), TransportError> {
    let mut headers = SensitiveHeaders(Vec::with_capacity(512));
    write!(
        headers.0,
        "{method} {path} HTTP/1.1\r\nhost: {authority}\r\ncontent-type: application/json\r\n"
    )
    .map_err(|_| TransportError::Io)?;
    if let Some(token) = bearer_token {
        headers.0.extend_from_slice(b"authorization: Bearer ");
        headers.0.extend_from_slice(&token.0);
        headers.0.extend_from_slice(b"\r\n");
    }
    write!(
        headers.0,
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .map_err(|_| TransportError::Io)?;
    if headers.0.len() > MAX_REQUEST_HEADER_BYTES {
        return Err(TransportError::RequestTooLarge);
    }
    stream
        .write_all(&headers.0)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|_| TransportError::Io)
}

struct DeadlineReader<'a> {
    stream: &'a mut StreamOwned<ClientConnection, TcpStream>,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline elapsed"))?;
        self.stream.sock.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

struct ParsedEndpoint {
    host: String,
    authority: String,
}

fn parse_endpoint(value: &str) -> Result<ParsedEndpoint, TransportError> {
    let authority = value
        .strip_prefix("https://")
        .ok_or(TransportError::Endpoint)?;
    if authority.is_empty()
        || authority.len() > 2048
        || authority.contains(['/', '?', '#', '@'])
        || authority.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(TransportError::Endpoint);
    }
    let (host, port) = authority.rsplit_once(':').ok_or(TransportError::Endpoint)?;
    let port = port.parse::<u16>().map_err(|_| TransportError::Endpoint)?;
    if host.is_empty() || port == 0 || host.contains(['[', ']']) {
        return Err(TransportError::Endpoint);
    }
    Ok(ParsedEndpoint {
        host: host.to_owned(),
        authority: authority.to_owned(),
    })
}

fn load_tls(options: &ConnectionOptions) -> Result<ClientConfig, TransportError> {
    validate_tls_file(&options.certificate_authority, false)?;
    validate_tls_file(&options.client_certificate, false)?;
    validate_tls_file(&options.client_private_key, true)?;
    let mut roots = RootCertStore::empty();
    let authorities = CertificateDer::pem_file_iter(&options.certificate_authority)
        .map_err(|_| TransportError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::Tls)?;
    let (accepted, _) = roots.add_parsable_certificates(authorities);
    if accepted == 0 {
        return Err(TransportError::Tls);
    }
    let certificates = CertificateDer::pem_file_iter(&options.client_certificate)
        .map_err(|_| TransportError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::Tls)?;
    if certificates.is_empty() {
        return Err(TransportError::Tls);
    }
    let key = PrivateKeyDer::from_pem_file(&options.client_private_key)
        .map_err(|_| TransportError::Tls)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TransportError::Tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .map_err(|_| TransportError::Tls)
}

fn validate_tls_file(path: &Path, private: bool) -> Result<(), TransportError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| TransportError::Tls)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(TransportError::Tls);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o007 != 0 {
            return Err(TransportError::Tls);
        }
    }
    Ok(())
}

fn read_response(stream: &mut impl Read) -> Result<HttpResponse, TransportError> {
    let mut bytes = Vec::with_capacity(1024);
    let mut buffer = [0_u8; 2048];
    let header_end = loop {
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(TransportError::ResponseTooLarge);
        }
        let count = stream.read(&mut buffer).map_err(|_| TransportError::Io)?;
        if count == 0 {
            return Err(TransportError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = index + 4;
            if end > MAX_HEADER_BYTES {
                return Err(TransportError::ResponseTooLarge);
            }
            break end;
        }
    };
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| TransportError::Protocol)?;
    let mut lines = header.split("\r\n");
    let mut status_line = lines
        .next()
        .ok_or(TransportError::Protocol)?
        .split_ascii_whitespace();
    if status_line.next() != Some("HTTP/1.1") {
        return Err(TransportError::Protocol);
    }
    let status = status_line
        .next()
        .ok_or(TransportError::Protocol)?
        .parse::<u16>()
        .map_err(|_| TransportError::Protocol)?;
    if status_line.next().is_none() {
        return Err(TransportError::Protocol);
    }
    let mut content_length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(TransportError::Protocol)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(TransportError::Protocol);
        }
        if name.eq_ignore_ascii_case("location") {
            return Err(TransportError::Redirect);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(TransportError::Protocol);
            }
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| TransportError::Protocol)?,
            );
        }
    }
    let length = content_length.ok_or(TransportError::Protocol)?;
    if length > MAX_BODY_BYTES {
        return Err(TransportError::ResponseTooLarge);
    }
    while bytes.len().saturating_sub(header_end) < length {
        let count = stream.read(&mut buffer).map_err(|_| TransportError::Io)?;
        if count == 0 {
            return Err(TransportError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len().saturating_sub(header_end) > MAX_BODY_BYTES {
            return Err(TransportError::ResponseTooLarge);
        }
    }
    if bytes.len().saturating_sub(header_end) != length {
        return Err(TransportError::Protocol);
    }
    Ok(HttpResponse {
        status,
        body: bytes[header_end..].to_vec(),
    })
}

fn request_id() -> Result<String, TransportError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TransportError::Clock)?
        .as_nanos();
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        "ctl-{:x}-{nanos:x}-{sequence:x}",
        std::process::id()
    ))
}

/// Authenticated transport failure with redacted diagnostics.
#[derive(Debug)]
pub enum TransportError {
    /// Global or command arguments were invalid.
    Arguments,
    /// Remote command omitted connection settings.
    MissingConnection,
    /// Connection document was invalid.
    Configuration,
    /// HTTPS endpoint was invalid.
    Endpoint,
    /// Certificate or key material was invalid.
    Tls,
    /// OIDC bearer-token material was absent or invalid.
    Credential,
    /// No bounded connection attempt succeeded.
    Connect,
    /// Request or response I/O failed.
    Io,
    /// HTTP or JSON framing was invalid.
    Protocol,
    /// Controller attempted a redirect.
    Redirect,
    /// Request body exceeded the controller contract.
    RequestTooLarge,
    /// Response headers or body exceeded fixed limits.
    ResponseTooLarge,
    /// Controller returned a non-success status.
    HttpStatus(u16),
    /// Response did not correlate with the request.
    Correlation,
    /// Controller explicitly rejected the operation.
    Rejected,
    /// System clock could not produce a request identity.
    Clock,
    /// Local command validation failed.
    Cli(CliError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arguments => formatter.write_str("invalid command arguments"),
            Self::MissingConnection => {
                formatter.write_str("remote command requires connection settings")
            }
            Self::Configuration => formatter.write_str("invalid connection configuration"),
            Self::Endpoint => formatter.write_str("invalid controller endpoint"),
            Self::Tls => formatter.write_str("invalid TLS configuration or peer identity"),
            Self::Credential => formatter.write_str("unable to load valid OIDC bearer token"),
            Self::Connect => formatter.write_str("unable to connect to controller"),
            Self::Io => formatter.write_str("controller transport failed"),
            Self::Protocol => formatter.write_str("invalid controller response"),
            Self::Redirect => formatter.write_str("controller redirects are forbidden"),
            Self::RequestTooLarge => formatter.write_str("control request exceeds size limit"),
            Self::ResponseTooLarge => formatter.write_str("controller response exceeds size limit"),
            Self::HttpStatus(status) => write!(formatter, "controller returned HTTP {status}"),
            Self::Correlation => formatter.write_str("controller response correlation failed"),
            Self::Rejected => formatter.write_str("controller rejected operation"),
            Self::Clock => formatter.write_str("unable to create request identity"),
            Self::Cli(error) => error.fmt(formatter),
        }
    }
}

impl Error for TransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cli(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CliError> for TransportError {
    fn from(error: CliError) -> Self {
        Self::Cli(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn response_parser_rejects_redirect_chunking_duplicates_and_oversize() {
        let redirect =
            b"HTTP/1.1 302 Found\r\nlocation: https://elsewhere\r\ncontent-length: 0\r\n\r\n";
        assert!(matches!(
            read_response(&mut Cursor::new(redirect)),
            Err(TransportError::Redirect)
        ));
        let chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        assert!(matches!(
            read_response(&mut Cursor::new(chunked)),
            Err(TransportError::Protocol)
        ));
        let duplicate = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\ncontent-length: 0\r\n\r\n";
        assert!(matches!(
            read_response(&mut Cursor::new(duplicate)),
            Err(TransportError::Protocol)
        ));
        let oversized = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(matches!(
            read_response(&mut Cursor::new(oversized)),
            Err(TransportError::ResponseTooLarge)
        ));
    }

    #[test]
    fn response_requires_success_correlation_and_non_rejection() {
        let completed = br#"{"schema_version":1,"request_id":"request-1","status":"completed","result":{"ready":true}}"#;
        assert!(validate_control_response(200, completed, "request-1").is_ok());
        assert!(matches!(
            validate_control_response(503, completed, "request-1"),
            Err(TransportError::HttpStatus(503))
        ));
        assert!(matches!(
            validate_control_response(200, completed, "request-2"),
            Err(TransportError::Correlation)
        ));
        let rejected =
            br#"{"schema_version":1,"request_id":"request-1","status":"rejected","result":{}}"#;
        assert!(matches!(
            validate_control_response(200, rejected, "request-1"),
            Err(TransportError::Rejected)
        ));
    }

    #[test]
    fn global_connection_options_are_strict_and_remote_commands_require_them() {
        let missing = ["status", "--wait-ready"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(matches!(
            parse_invocation(&missing),
            Err(TransportError::MissingConnection)
        ));
        let direct = [
            "--endpoint",
            "https://controller.test:7443",
            "--tls-ca",
            "/ca.pem",
            "--tls-cert",
            "/client.pem",
            "--tls-key",
            "/client.key",
            "--deadline-ms",
            "5000",
            "--oidc-token-env",
            "FAULTKEEP_OIDC_TOKEN",
            "drain",
            "--node",
            "node-1",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let invocation = parse_invocation(&direct).expect("direct invocation");
        assert_eq!(
            invocation
                .connection
                .as_ref()
                .and_then(|connection| connection.bearer_token.as_ref()),
            Some(&BearerTokenSource::Environment(
                "FAULTKEEP_OIDC_TOKEN".into()
            ))
        );
        assert!(matches!(invocation.command, Command::Drain { .. }));

        for remote in [
            vec![
                "invoke",
                "--function",
                "function-1",
                "--payload-digest",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
            vec!["dlq", "--action", "inspect", "--invocation", "request-1"],
            vec!["database", "restore", "--input", "/backup.enc", "--verify"],
        ] {
            let arguments = remote.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(matches!(
                parse_invocation(&arguments),
                Err(TransportError::MissingConnection)
            ));
        }
    }

    #[test]
    fn control_envelope_is_flat_and_request_ids_are_unique_and_bounded() {
        let operation = ControlRequest::Drain {
            node: "node-1".into(),
            force: false,
        };
        let encoded = serde_json::to_value(RequestEnvelope {
            schema_version: 1,
            request_id: "request-1",
            operation: &operation,
        })
        .expect("serialize");
        assert_eq!(encoded["operation"], "drain");
        assert_eq!(encoded["node"], "node-1");
        assert!(encoded.get("request").is_none());

        let first = request_id().expect("request id");
        let second = request_id().expect("request id");
        assert_ne!(first, second);
        assert!(first.len() <= 128);
        assert!(
            first
                .bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') })
        );
    }

    #[test]
    fn connection_document_is_strict_bounded_and_requires_absolute_credentials() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("connection.toml");
        fs::write(
            &path,
            "schema_version=1\nendpoint='https://controller.test:7443'\ncertificate_authority='/ca.pem'\nclient_certificate='/client.pem'\nclient_private_key='/client.key'\ndeadline_ms=5000\noidc_token_file='/run/secrets/faultkeep-oidc-token'\n",
        )
        .expect("write config");
        let options = ConnectionOptions::load(&path).expect("connection config");
        assert_eq!(options.deadline, Duration::from_secs(5));
        assert_eq!(
            options.bearer_token,
            Some(BearerTokenSource::File(
                "/run/secrets/faultkeep-oidc-token".into()
            ))
        );
        fs::write(
            &path,
            "schema_version=1\nendpoint='https://controller.test:7443'\ncertificate_authority='relative-ca.pem'\nclient_certificate='/client.pem'\nclient_private_key='/client.key'\ndeadline_ms=5000\nunknown=true\n",
        )
        .expect("write invalid config");
        assert!(matches!(
            ConnectionOptions::load(&path),
            Err(TransportError::Configuration)
        ));
    }

    #[test]
    fn token_file_is_private_bounded_and_emitted_only_as_a_bearer_header() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("oidc-token");
        fs::write(&path, b"header.claims.signature\n").expect("write token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("private token mode");
        }
        let token =
            BearerToken::load(&BearerTokenSource::File(path.clone())).expect("valid token file");
        let mut request = Vec::new();
        write_request(
            &mut request,
            "POST",
            "/v1/control",
            "controller.test:7443",
            br#"{"schema_version":1}"#,
            Some(&token),
        )
        .expect("write authenticated request");
        assert!(
            request
                .windows(b"authorization: Bearer header.claims.signature\r\n".len())
                .any(|window| window == b"authorization: Bearer header.claims.signature\r\n")
        );
        assert!(request.ends_with(br#"{"schema_version":1}"#));

        fs::write(&path, b"token with spaces\n").expect("write invalid token");
        assert!(matches!(
            BearerToken::load(&BearerTokenSource::File(path)),
            Err(TransportError::Credential)
        ));
    }

    #[test]
    fn token_sources_are_explicit_and_mutually_exclusive() {
        assert!(
            validate_token_source(&BearerTokenSource::Environment("OIDC_TOKEN".into())).is_ok()
        );
        assert!(matches!(
            validate_token_source(&BearerTokenSource::Environment("9INVALID".into())),
            Err(TransportError::Configuration)
        ));
        assert!(matches!(
            token_source(Some("OIDC_TOKEN".into()), Some("/token".into())),
            Err(TransportError::Arguments)
        ));
    }
}
