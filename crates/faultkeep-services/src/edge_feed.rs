//! Authenticated, generation-fenced controller endpoint snapshot consumption.

use crate::{
    edge::{
        ControllerEndpoint, ControllerEndpointSnapshot, ControllerFunction, ControllerProjectQuota,
        EndpointSnapshotConsumer,
    },
    production::TlsFiles,
};
use faultkeep_control::model::ProjectId;
use faultkeep_functions::model::{Function, FunctionRevision, ProjectQuota};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    io::{Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENDPOINTS: usize = 1_000_000;
const MAX_FUNCTIONS: usize = 100_000;
const PAGE_LIMIT: usize = 1_024;
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Bounded mutual-TLS endpoint feed client.
pub struct EdgeFeedClient {
    authority: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

/// Running endpoint feed task.
pub struct EdgeFeedHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EdgeFeedHandle {
    /// Stops the consumer and joins its worker.
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl EdgeFeedClient {
    /// Creates a strict HTTPS client using the service mutual-TLS identity.
    ///
    /// # Errors
    /// Rejects malformed endpoints or unreadable/invalid TLS material.
    pub fn new(endpoint: &str, tls: &TlsFiles, timeout: Duration) -> Result<Self, EdgeFeedError> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(EdgeFeedError::InvalidConfig);
        }
        let authority = endpoint
            .strip_prefix("https://")
            .ok_or(EdgeFeedError::InvalidConfig)?;
        if authority.is_empty()
            || authority.len() > 2_048
            || authority.contains(['/', '?', '#', '@'])
            || authority.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(EdgeFeedError::InvalidConfig);
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or(EdgeFeedError::InvalidConfig)?;
        if host.is_empty() || port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
            return Err(EdgeFeedError::InvalidConfig);
        }
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| EdgeFeedError::InvalidConfig)?;
        let tls = load_tls(tls)?;
        Ok(Self {
            authority: authority.to_owned(),
            server_name,
            tls: Arc::new(tls),
            timeout,
        })
    }

    /// Fetches a complete, point-in-time endpoint snapshot.
    ///
    /// `Ok(None)` means the supplied revision remains current. A concurrent
    /// controller update while paging is retried from the first page.
    ///
    /// # Errors
    /// Returns a bounded transport or protocol failure.
    pub fn fetch(
        &self,
        after_revision: u64,
    ) -> Result<Option<ControllerEndpointSnapshot>, EdgeFeedError> {
        for _ in 0..3 {
            match self.fetch_once(after_revision) {
                Err(EdgeFeedError::SnapshotChanged) => continue,
                result => return result,
            }
        }
        Err(EdgeFeedError::SnapshotChanged)
    }

    fn fetch_once(
        &self,
        after_revision: u64,
    ) -> Result<Option<ControllerEndpointSnapshot>, EdgeFeedError> {
        let request_id = next_request_id();
        let mut snapshot_revision = None;
        let mut controller_epoch = None;
        let mut quota_page_after = None;
        let mut function_page_after = None;
        let mut page_after = None;
        let mut quotas = Vec::new();
        let mut functions = Vec::new();
        let mut endpoints = Vec::new();
        loop {
            let request = WatchRequest {
                schema_version: 1,
                request_id: request_id.clone(),
                after_revision,
                snapshot_revision,
                quota_page_after: quota_page_after.clone(),
                function_page_after: function_page_after.clone(),
                page_after: page_after.clone(),
                limit: PAGE_LIMIT,
            };
            let body = serde_json::to_vec(&request).map_err(|_| EdgeFeedError::Protocol)?;
            let response = self.exchange(&body)?;
            if response.status == 409 {
                return Err(EdgeFeedError::SnapshotChanged);
            }
            if !(200..300).contains(&response.status) {
                return Err(EdgeFeedError::HttpStatus(response.status));
            }
            let page: WatchResponse =
                serde_json::from_slice(&response.body).map_err(|_| EdgeFeedError::Protocol)?;
            if page.schema_version != 1 || page.request_id != request_id {
                return Err(EdgeFeedError::Protocol);
            }
            match page.mode.as_str() {
                "unchanged"
                    if page.quotas.is_empty()
                        && page.functions.is_empty()
                        && page.endpoints.is_empty()
                        && page.next_quota_page_after.is_none()
                        && page.next_function_page_after.is_none()
                        && page.next_page_after.is_none() =>
                {
                    return Ok(None);
                }
                "snapshot" => {}
                _ => return Err(EdgeFeedError::Protocol),
            }
            if let Some(expected) = snapshot_revision
                && page.revision != expected
            {
                return Err(EdgeFeedError::Protocol);
            }
            if page.controller_epoch == 0
                || controller_epoch.is_some_and(|expected| page.controller_epoch != expected)
                || (function_page_after.is_some() && !page.quotas.is_empty())
                || (page_after.is_some() && (!page.quotas.is_empty() || !page.functions.is_empty()))
            {
                return Err(EdgeFeedError::Protocol);
            }
            controller_epoch = Some(page.controller_epoch);
            snapshot_revision = Some(page.revision);
            for quota in page.quotas {
                quotas.push(quota.try_into()?);
                if quotas.len() > 100_000 {
                    return Err(EdgeFeedError::ResponseTooLarge);
                }
            }
            let functions_empty = page.functions.is_empty();
            for function in page.functions {
                functions.push(function.try_into()?);
                if functions.len() > MAX_FUNCTIONS {
                    return Err(EdgeFeedError::ResponseTooLarge);
                }
            }
            let endpoints_empty = page.endpoints.is_empty();
            for endpoint in page.endpoints {
                endpoints.push(endpoint.try_into()?);
                if endpoints.len() > MAX_ENDPOINTS {
                    return Err(EdgeFeedError::ResponseTooLarge);
                }
            }
            if let Some(next) = page.next_quota_page_after {
                if !valid_id(&next)
                    || quota_page_after.as_ref() == Some(&next)
                    || !functions_empty
                    || !endpoints_empty
                    || page.next_function_page_after.is_some()
                    || page.next_page_after.is_some()
                {
                    return Err(EdgeFeedError::Protocol);
                }
                quota_page_after = Some(next);
                continue;
            }
            quota_page_after = None;
            if let Some(next) = page.next_function_page_after {
                if !valid_id(&next)
                    || function_page_after.as_ref() == Some(&next)
                    || !endpoints_empty
                    || page.next_page_after.is_some()
                {
                    return Err(EdgeFeedError::Protocol);
                }
                function_page_after = Some(next);
                continue;
            }
            function_page_after = None;
            let Some(next) = page.next_page_after else {
                return Ok(Some(ControllerEndpointSnapshot {
                    revision: page.revision,
                    controller_epoch: controller_epoch.ok_or(EdgeFeedError::Protocol)?,
                    quotas,
                    functions,
                    endpoints,
                }));
            };
            if next.is_empty() || next.len() > 256 || page_after.as_ref() == Some(&next) {
                return Err(EdgeFeedError::Protocol);
            }
            page_after = Some(next);
        }
    }

    fn exchange(&self, body: &[u8]) -> Result<HttpResponse, EdgeFeedError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(EdgeFeedError::Transport)?;
        let addresses = self
            .authority
            .to_socket_addrs()
            .map_err(|_| EdgeFeedError::Transport)?
            .take(16)
            .collect::<Vec<_>>();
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
        let stream = connected.ok_or(EdgeFeedError::Transport)?;
        stream
            .set_read_timeout(deadline.checked_duration_since(Instant::now()))
            .map_err(|_| EdgeFeedError::Transport)?;
        stream
            .set_write_timeout(deadline.checked_duration_since(Instant::now()))
            .map_err(|_| EdgeFeedError::Transport)?;
        let connection = ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone())
            .map_err(|_| EdgeFeedError::Tls)?;
        let mut stream = StreamOwned::new(connection, stream);
        write!(
            stream,
            "POST /v1/edge/endpoints/watch HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.authority,
            body.len()
        )
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|_| EdgeFeedError::Transport)?;
        read_response(&mut stream)
    }
}

/// Starts a bounded poll loop that preserves the last known-good snapshot.
#[must_use]
pub fn spawn_edge_feed(
    client: EdgeFeedClient,
    consumer: Arc<dyn EndpointSnapshotConsumer>,
    poll_interval: Duration,
) -> EdgeFeedHandle {
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = Arc::clone(&shutdown);
    let thread = thread::spawn(move || {
        let mut revision = 0;
        let mut initialized = false;
        while !worker_shutdown.load(Ordering::Acquire) {
            match client.fetch(revision) {
                Ok(Some(snapshot)) => {
                    apply_fetched_snapshot(
                        consumer.as_ref(),
                        &mut revision,
                        &mut initialized,
                        snapshot,
                    );
                }
                Ok(None) if !initialized => {
                    if let Err(error) =
                        consumer.apply_controller_snapshot(ControllerEndpointSnapshot {
                            revision,
                            controller_epoch: 1,
                            quotas: Vec::new(),
                            functions: Vec::new(),
                            endpoints: Vec::new(),
                        })
                    {
                        tracing::warn!(error = %error, "initial empty endpoint snapshot rejected");
                    } else {
                        initialized = true;
                    }
                }
                Ok(None) => consumer.mark_controller_snapshot_current(revision),
                Err(error) => tracing::warn!(error = %error, "endpoint feed unavailable"),
            }
            let started = Instant::now();
            while started.elapsed() < poll_interval && !worker_shutdown.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(50).min(poll_interval));
            }
        }
    });
    EdgeFeedHandle {
        shutdown,
        thread: Some(thread),
    }
}

fn apply_fetched_snapshot(
    consumer: &dyn EndpointSnapshotConsumer,
    revision: &mut u64,
    initialized: &mut bool,
    snapshot: ControllerEndpointSnapshot,
) {
    let next_revision = snapshot.revision;
    if let Err(error) = consumer.apply_controller_snapshot(snapshot) {
        tracing::warn!(error = %error, "endpoint snapshot rejected");
    } else {
        *revision = next_revision;
        *initialized = true;
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct WatchRequest {
    schema_version: u16,
    request_id: String,
    after_revision: u64,
    snapshot_revision: Option<u64>,
    quota_page_after: Option<String>,
    function_page_after: Option<String>,
    page_after: Option<String>,
    limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchResponse {
    schema_version: u16,
    request_id: String,
    mode: String,
    revision: u64,
    controller_epoch: u64,
    quotas: Vec<WatchQuota>,
    functions: Vec<WatchFunction>,
    endpoints: Vec<WatchEndpoint>,
    next_quota_page_after: Option<String>,
    next_function_page_after: Option<String>,
    next_page_after: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchFunction {
    function: Function,
    revision: FunctionRevision,
}

impl TryFrom<WatchFunction> for ControllerFunction {
    type Error = EdgeFeedError;

    fn try_from(value: WatchFunction) -> Result<Self, Self::Error> {
        if !valid_id(&value.function.metadata.id.0)
            || !valid_id(&value.function.spec.project_id.0)
            || value.function.spec.validate().is_err()
            || value.revision.validate().is_err()
            || value.function.spec.revision_id.0 != value.revision.metadata.id.0
            || value.revision.function_id.0 != value.function.metadata.id.0
        {
            return Err(EdgeFeedError::Protocol);
        }
        Ok(Self {
            function: value.function,
            revision: value.revision,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchQuota {
    project_id: ProjectId,
    project_resource_version: u64,
    invocations_per_window: u64,
    window_ms: u64,
    queued_limit: u64,
    in_flight_limit: u64,
}

impl TryFrom<WatchQuota> for ControllerProjectQuota {
    type Error = EdgeFeedError;

    fn try_from(value: WatchQuota) -> Result<Self, Self::Error> {
        if !valid_id(&value.project_id.0)
            || value.project_resource_version == 0
            || value.invocations_per_window == 0
            || value.window_ms == 0
            || value.queued_limit == 0
            || value.in_flight_limit == 0
        {
            return Err(EdgeFeedError::Protocol);
        }
        Ok(Self {
            project_id: value.project_id,
            project_resource_version: value.project_resource_version,
            quota: ProjectQuota {
                invocations_per_window: value.invocations_per_window,
                window_ms: value.window_ms,
                queued_limit: value.queued_limit,
                in_flight_limit: value.in_flight_limit,
            },
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchEndpoint {
    placement_id: String,
    service_id: String,
    revision_id: String,
    node_id: String,
    address: IpAddr,
    ports: BTreeMap<String, u16>,
    controller_epoch: u64,
    node_session_epoch: u64,
    placement_generation: u64,
    resource_version: u64,
}

impl TryFrom<WatchEndpoint> for ControllerEndpoint {
    type Error = EdgeFeedError;

    fn try_from(value: WatchEndpoint) -> Result<Self, Self::Error> {
        if !valid_id(&value.placement_id)
            || !valid_id(&value.service_id)
            || !valid_id(&value.revision_id)
            || !valid_id(&value.node_id)
            || value.address.is_unspecified()
            || value.address.is_multicast()
            || value.ports.is_empty()
            || value.ports.len() > 32
            || value.ports.iter().any(|(name, port)| {
                name.is_empty()
                    || name.len() > 64
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    || *port == 0
            })
            || value.controller_epoch == 0
            || value.node_session_epoch == 0
            || value.placement_generation == 0
            || value.resource_version == 0
        {
            return Err(EdgeFeedError::Protocol);
        }
        Ok(Self {
            placement_id: value.placement_id,
            service_id: value.service_id,
            revision_id: value.revision_id,
            node_id: value.node_id,
            address: value.address,
            ports: value.ports,
            controller_epoch: value.controller_epoch,
            node_session_epoch: value.node_session_epoch,
            placement_generation: value.placement_generation,
            resource_version: value.resource_version,
        })
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn next_request_id() -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("edge-{}-{timestamp:x}-{sequence:x}", std::process::id())
}

fn load_tls(files: &TlsFiles) -> Result<ClientConfig, EdgeFeedError> {
    validate_file(&files.client_ca, false)?;
    validate_file(&files.certificate, false)?;
    validate_file(&files.private_key, true)?;
    let authorities = CertificateDer::pem_file_iter(&files.client_ca)
        .map_err(|_| EdgeFeedError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| EdgeFeedError::Tls)?;
    let mut roots = RootCertStore::empty();
    let (accepted, _) = roots.add_parsable_certificates(authorities);
    if accepted == 0 {
        return Err(EdgeFeedError::Tls);
    }
    let certificates = CertificateDer::pem_file_iter(&files.certificate)
        .map_err(|_| EdgeFeedError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| EdgeFeedError::Tls)?;
    if certificates.is_empty() {
        return Err(EdgeFeedError::Tls);
    }
    let key = PrivateKeyDer::from_pem_file(&files.private_key).map_err(|_| EdgeFeedError::Tls)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| EdgeFeedError::Tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .map_err(|_| EdgeFeedError::Tls)
}

fn validate_file(path: &std::path::Path, private: bool) -> Result<(), EdgeFeedError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| EdgeFeedError::Tls)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(EdgeFeedError::Tls);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o007 != 0 {
            return Err(EdgeFeedError::Tls);
        }
    }
    Ok(())
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn read_response(stream: &mut impl Read) -> Result<HttpResponse, EdgeFeedError> {
    let mut bytes = Vec::with_capacity(2048);
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(EdgeFeedError::ResponseTooLarge);
        }
        let count = stream
            .read(&mut chunk)
            .map_err(|_| EdgeFeedError::Transport)?;
        if count == 0 {
            return Err(EdgeFeedError::Protocol);
        }
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| EdgeFeedError::Protocol)?;
    let mut lines = header.split("\r\n");
    let mut status = lines
        .next()
        .ok_or(EdgeFeedError::Protocol)?
        .split_whitespace();
    if status.next() != Some("HTTP/1.1") {
        return Err(EdgeFeedError::Protocol);
    }
    let status = status
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(EdgeFeedError::Protocol)?;
    let mut length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(EdgeFeedError::Protocol)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(EdgeFeedError::Protocol);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(EdgeFeedError::Protocol);
            }
            length = value.trim().parse::<usize>().ok();
        }
    }
    let length = length
        .filter(|value| *value <= MAX_RESPONSE_BYTES)
        .ok_or(EdgeFeedError::ResponseTooLarge)?;
    let mut body = bytes[header_end..].to_vec();
    while body.len() < length {
        let count = stream
            .read(&mut chunk)
            .map_err(|_| EdgeFeedError::Transport)?;
        if count == 0 || body.len().saturating_add(count) > length {
            return Err(EdgeFeedError::Protocol);
        }
        body.extend_from_slice(&chunk[..count]);
    }
    if body.len() != length {
        return Err(EdgeFeedError::Protocol);
    }
    Ok(HttpResponse { status, body })
}

/// Endpoint feed configuration, transport, or protocol failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeFeedError {
    /// Invalid endpoint, timeout, or snapshot data.
    InvalidConfig,
    /// TLS identity or peer validation failed.
    Tls,
    /// Connect, write, read, or deadline failure.
    Transport,
    /// Malformed or mismatched protocol response.
    Protocol,
    /// Bounded response limit exceeded.
    ResponseTooLarge,
    /// Snapshot changed while a paginated read was in progress.
    SnapshotChanged,
    /// Controller returned a non-success response.
    HttpStatus(u16),
}

impl fmt::Display for EdgeFeedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "endpoint feed error: {self:?}")
    }
}

impl Error for EdgeFeedError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints::EndpointError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RejectOnce {
        attempts: AtomicUsize,
    }

    impl EndpointSnapshotConsumer for RejectOnce {
        fn apply_controller_snapshot(
            &self,
            _snapshot: ControllerEndpointSnapshot,
        ) -> Result<(), EndpointError> {
            if self.attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(EndpointError::InvalidConfig)
            } else {
                Ok(())
            }
        }

        fn mark_controller_snapshot_current(&self, _revision: u64) {}
    }

    #[test]
    fn rejected_snapshot_does_not_advance_feed_cursor() {
        let consumer = RejectOnce {
            attempts: AtomicUsize::new(0),
        };
        let snapshot = ControllerEndpointSnapshot {
            revision: 7,
            controller_epoch: 3,
            quotas: Vec::new(),
            functions: Vec::new(),
            endpoints: Vec::new(),
        };
        let mut revision = 0;
        let mut initialized = false;
        apply_fetched_snapshot(&consumer, &mut revision, &mut initialized, snapshot.clone());
        assert_eq!(revision, 0);
        assert!(!initialized);
        apply_fetched_snapshot(&consumer, &mut revision, &mut initialized, snapshot);
        assert_eq!(revision, 7);
        assert!(initialized);
    }
}
