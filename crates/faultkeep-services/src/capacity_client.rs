//! Mutual-TLS client for durable metadata-only capacity demand.

use crate::{
    edge::{CapacityDemand, CapacityDemandSink},
    endpoints::EndpointError,
    production::TlsFiles,
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use std::{
    fmt, fs,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_SUBMIT_ATTEMPTS: usize = 6;
const RETRY_BACKOFF: Duration = Duration::from_millis(25);
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Bounded authenticated client for the controller capacity-demand endpoint.
pub struct ControllerCapacityDemandClient {
    authority: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl ControllerCapacityDemandClient {
    /// Creates a client using the gateway's mutual-TLS identity.
    ///
    /// # Errors
    /// Rejects malformed endpoints, unsafe deadlines, or invalid TLS material.
    pub fn new(
        endpoint: &str,
        tls_files: &TlsFiles,
        timeout: Duration,
    ) -> Result<Self, CapacityClientError> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(CapacityClientError::InvalidConfig);
        }
        let authority = endpoint
            .strip_prefix("https://")
            .ok_or(CapacityClientError::InvalidConfig)?;
        if authority.is_empty()
            || authority.len() > 2_048
            || authority.contains(['/', '?', '#', '@'])
            || authority.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(CapacityClientError::InvalidConfig);
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or(CapacityClientError::InvalidConfig)?;
        if host.is_empty() || port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
            return Err(CapacityClientError::InvalidConfig);
        }
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| CapacityClientError::InvalidConfig)?;
        Ok(Self {
            authority: authority.to_owned(),
            server_name,
            tls: Arc::new(load_tls(tls_files)?),
            timeout,
        })
    }

    fn submit(&self, demand: &CapacityDemand) -> Result<(), CapacityClientError> {
        validate_demand(demand)?;
        let request_id = next_request_id();
        let body = serde_json::to_vec(&CapacityRequest {
            schema_version: 1,
            request_id: &request_id,
            operation: "capacity_demand",
            project_id: &demand.project_id.0,
            function_id: &demand.function_id.0,
            revision_id: &demand.revision_id.0,
            ticket: demand.ticket,
            wait_until_ms: demand.wait_until_ms,
        })
        .map_err(|_| CapacityClientError::Protocol)?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(CapacityClientError::Transport)?;
        let addresses = self
            .authority
            .to_socket_addrs()
            .map_err(|_| CapacityClientError::Transport)?
            .take(16)
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(CapacityClientError::Transport);
        }
        let mut last_error = CapacityClientError::Transport;
        for attempt in 0..MAX_SUBMIT_ATTEMPTS {
            let result = self
                .exchange(&addresses, deadline, &body)
                .and_then(|response| accept_response(response, &request_id));
            match result {
                Ok(()) => return Ok(()),
                Err(error) if retryable_capacity_error(error) => last_error = error,
                Err(error) => return Err(error),
            }
            if attempt + 1 == MAX_SUBMIT_ATTEMPTS {
                break;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            std::thread::sleep(RETRY_BACKOFF.min(remaining));
        }
        Err(last_error)
    }

    fn exchange(
        &self,
        addresses: &[std::net::SocketAddr],
        deadline: Instant,
        body: &[u8],
    ) -> Result<HttpResponse, CapacityClientError> {
        let mut connected = None;
        for address in addresses {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if let Ok(stream) = TcpStream::connect_timeout(address, remaining) {
                connected = Some(stream);
                break;
            }
        }
        let stream = connected.ok_or(CapacityClientError::Transport)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(CapacityClientError::Transport)?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| CapacityClientError::Transport)?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|_| CapacityClientError::Transport)?;
        let connection = ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone())
            .map_err(|_| CapacityClientError::Tls)?;
        let mut stream = StreamOwned::new(connection, stream);
        write!(
            stream,
            "POST /v1/control HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.authority,
            body.len()
        )
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|_| CapacityClientError::Transport)?;
        read_response(&mut stream)
    }
}

fn retryable_capacity_error(error: CapacityClientError) -> bool {
    matches!(
        error,
        CapacityClientError::Transport | CapacityClientError::Rejected(502..=504)
    )
}

impl CapacityDemandSink for ControllerCapacityDemandClient {
    fn request_capacity(&self, demand: &CapacityDemand) -> Result<(), EndpointError> {
        self.submit(demand).map_err(|error| {
            tracing::warn!(error = %error, "capacity demand was not durably accepted");
            EndpointError::NotReady
        })
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct CapacityRequest<'a> {
    schema_version: u16,
    request_id: &'a str,
    operation: &'static str,
    project_id: &'a str,
    function_id: &'a str,
    revision_id: &'a str,
    ticket: u64,
    wait_until_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityResponse {
    schema_version: u16,
    request_id: String,
    status: CapacityResponseStatus,
    result: serde_json::Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum CapacityResponseStatus {
    Completed,
    Accepted,
    Rejected,
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn validate_demand(demand: &CapacityDemand) -> Result<(), CapacityClientError> {
    if !valid_id(&demand.project_id.0)
        || !valid_id(&demand.function_id.0)
        || !valid_id(&demand.revision_id.0)
        || demand.ticket == 0
        || demand.wait_until_ms == 0
    {
        return Err(CapacityClientError::InvalidConfig);
    }
    Ok(())
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn accept_response(response: HttpResponse, request_id: &str) -> Result<(), CapacityClientError> {
    if !matches!(response.status, 200 | 202) {
        return Err(CapacityClientError::Rejected(response.status));
    }
    let response: CapacityResponse =
        serde_json::from_slice(&response.body).map_err(|_| CapacityClientError::Protocol)?;
    let _ = &response.result;
    if response.schema_version != 1
        || response.request_id != request_id
        || !matches!(
            response.status,
            CapacityResponseStatus::Completed | CapacityResponseStatus::Accepted
        )
    {
        return Err(CapacityClientError::Protocol);
    }
    Ok(())
}

fn next_request_id() -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("capacity-{}-{timestamp:x}-{sequence:x}", std::process::id())
}

fn load_tls(files: &TlsFiles) -> Result<ClientConfig, CapacityClientError> {
    validate_file(&files.client_ca, false)?;
    validate_file(&files.certificate, false)?;
    validate_file(&files.private_key, true)?;
    let authorities = CertificateDer::pem_file_iter(&files.client_ca)
        .map_err(|_| CapacityClientError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CapacityClientError::Tls)?;
    let mut roots = RootCertStore::empty();
    let (accepted, _) = roots.add_parsable_certificates(authorities);
    if accepted == 0 {
        return Err(CapacityClientError::Tls);
    }
    let certificates = CertificateDer::pem_file_iter(&files.certificate)
        .map_err(|_| CapacityClientError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CapacityClientError::Tls)?;
    if certificates.is_empty() {
        return Err(CapacityClientError::Tls);
    }
    let key =
        PrivateKeyDer::from_pem_file(&files.private_key).map_err(|_| CapacityClientError::Tls)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CapacityClientError::Tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .map_err(|_| CapacityClientError::Tls)
}

fn validate_file(path: &std::path::Path, private: bool) -> Result<(), CapacityClientError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| CapacityClientError::Tls)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(CapacityClientError::Tls);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o007 != 0 {
            return Err(CapacityClientError::Tls);
        }
    }
    Ok(())
}

fn read_response(stream: &mut impl Read) -> Result<HttpResponse, CapacityClientError> {
    let mut bytes = Vec::with_capacity(2_048);
    let mut chunk = [0_u8; 4_096];
    let header_end = loop {
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(CapacityClientError::ResponseTooLarge);
        }
        let count = stream
            .read(&mut chunk)
            .map_err(|_| CapacityClientError::Transport)?;
        if count == 0 {
            return Err(CapacityClientError::Protocol);
        }
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header =
        std::str::from_utf8(&bytes[..header_end]).map_err(|_| CapacityClientError::Protocol)?;
    let mut lines = header.split("\r\n");
    let mut status = lines
        .next()
        .ok_or(CapacityClientError::Protocol)?
        .split_whitespace();
    if status.next() != Some("HTTP/1.1") {
        return Err(CapacityClientError::Protocol);
    }
    let status = status
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(CapacityClientError::Protocol)?;
    let mut length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(CapacityClientError::Protocol)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(CapacityClientError::Protocol);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(CapacityClientError::Protocol);
            }
            length = value.trim().parse::<usize>().ok();
        }
    }
    let length = length
        .filter(|value| *value <= MAX_RESPONSE_BYTES)
        .ok_or(CapacityClientError::ResponseTooLarge)?;
    let mut body = bytes[header_end..].to_vec();
    while body.len() < length {
        let count = stream
            .read(&mut chunk)
            .map_err(|_| CapacityClientError::Transport)?;
        if count == 0 || body.len().saturating_add(count) > length {
            return Err(CapacityClientError::Protocol);
        }
        body.extend_from_slice(&chunk[..count]);
    }
    if body.len() != length {
        return Err(CapacityClientError::Protocol);
    }
    Ok(HttpResponse { status, body })
}

/// Capacity-demand configuration, transport, or protocol failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityClientError {
    /// Endpoint, demand, or resource policy is invalid.
    InvalidConfig,
    /// Client identity or controller certificate validation failed.
    Tls,
    /// Connect, write, or read failed within the deadline.
    Transport,
    /// The response framing or correlated response document was invalid.
    Protocol,
    /// Response headers or body exceeded a fixed bound.
    ResponseTooLarge,
    /// The controller did not durably accept the request.
    Rejected(u16),
}

impl fmt::Display for CapacityClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "capacity demand client error: {self:?}")
    }
}

impl std::error::Error for CapacityClientError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn accepts_only_correlated_durable_success() {
        let body = br#"{"schema_version":1,"request_id":"capacity-1","status":"accepted","result":{"command_state":"pending"}}"#;
        let wire = format!(
            "HTTP/1.1 202 Accepted\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        );
        let response = read_response(&mut Cursor::new(wire.into_bytes())).unwrap();
        assert_eq!(accept_response(response, "capacity-1"), Ok(()));
    }

    #[test]
    fn rejects_mismatched_or_non_durable_response() {
        let body = br#"{"schema_version":1,"request_id":"other","status":"rejected","result":{}}"#;
        assert_eq!(
            accept_response(
                HttpResponse {
                    status: 202,
                    body: body.to_vec(),
                },
                "capacity-1",
            ),
            Err(CapacityClientError::Protocol)
        );
        assert_eq!(
            accept_response(
                HttpResponse {
                    status: 503,
                    body: Vec::new(),
                },
                "capacity-1",
            ),
            Err(CapacityClientError::Rejected(503))
        );
    }

    #[test]
    fn retries_only_transient_transport_and_gateway_failures() {
        for error in [
            CapacityClientError::Transport,
            CapacityClientError::Rejected(502),
            CapacityClientError::Rejected(503),
            CapacityClientError::Rejected(504),
        ] {
            assert!(retryable_capacity_error(error));
        }
        for error in [
            CapacityClientError::InvalidConfig,
            CapacityClientError::Tls,
            CapacityClientError::Protocol,
            CapacityClientError::Rejected(400),
            CapacityClientError::Rejected(429),
        ] {
            assert!(!retryable_capacity_error(error));
        }
    }
}
