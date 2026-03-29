//! Revision-pinned mutual-TLS delivery through the trusted service router.

use crate::{
    async_dispatch::{AsyncDeliveryFailure, AuthorizedAsyncDelivery},
    production::{ProductionError, TlsFiles},
};
use faultkeep_functions::model::{FunctionRevision, Invocation, InvocationId, PayloadReference};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const ASYNC_CAPACITY_WAIT: Duration = Duration::from_secs(20);
const ASYNC_CAPACITY_POLL: Duration = Duration::from_millis(100);

/// Immutable trusted-service target encoded by a function revision handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceFunctionTarget {
    /// Stable service identity routed by the authenticated edge snapshot.
    pub service_id: String,
    /// Exact service revision accepted for this function revision.
    pub revision_id: String,
}

/// Parses `service:<service-id>@<revision-id>` without accepting ambiguous targets.
pub fn service_function_target(handler: &str) -> Option<ServiceFunctionTarget> {
    let target = handler.strip_prefix("service:")?;
    let (service_id, revision_id) = target.split_once('@')?;
    if !valid_id(service_id) || !valid_id(revision_id) || revision_id.contains('@') {
        return None;
    }
    Some(ServiceFunctionTarget {
        service_id: service_id.to_owned(),
        revision_id: revision_id.to_owned(),
    })
}

/// Fully bounded handler result returned by the authenticated router.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterInvocationResult {
    /// Application HTTP status.
    pub status: u16,
    /// Bounded response body.
    pub body: Vec<u8>,
}

/// Mutual-TLS client for the closed-beta trusted-service function adapter.
pub struct RouterInvocationClient {
    authority: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl RouterInvocationClient {
    /// Creates a client using the gateway identity and trusted router roots.
    ///
    /// # Errors
    /// Rejects non-HTTPS endpoints, malformed authority, unsafe timeout, or TLS material.
    pub fn new(
        endpoint: &str,
        tls: &TlsFiles,
        timeout: Duration,
    ) -> Result<Self, RouterDeliveryError> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(RouterDeliveryError::InvalidConfig);
        }
        let authority = endpoint
            .strip_prefix("https://")
            .ok_or(RouterDeliveryError::InvalidConfig)?;
        if authority.is_empty()
            || authority.len() > 2_048
            || authority.contains(['/', '?', '#', '@'])
            || authority.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(RouterDeliveryError::InvalidConfig);
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or(RouterDeliveryError::InvalidConfig)?;
        if !valid_host(host) || port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
            return Err(RouterDeliveryError::InvalidConfig);
        }
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| RouterDeliveryError::InvalidConfig)?;
        Ok(Self {
            authority: authority.to_owned(),
            server_name,
            tls: tls.load_client().map_err(RouterDeliveryError::Tls)?,
            timeout,
        })
    }

    /// Invokes one exact service revision and returns its bounded HTTP result.
    ///
    /// # Errors
    /// Rejects an invalid mapping, expired deadline, oversized payload/result,
    /// unauthenticated transport, or malformed response framing.
    pub fn invoke(
        &self,
        revision: &FunctionRevision,
        invocation_id: &InvocationId,
        deadline_ms: u64,
        body: &[u8],
    ) -> Result<RouterInvocationResult, RouterDeliveryError> {
        let target =
            service_function_target(&revision.handler).ok_or(RouterDeliveryError::InvalidTarget)?;
        if !valid_id(&invocation_id.0)
            || deadline_ms <= epoch_millis()
            || u64::try_from(body.len()).map_err(|_| RouterDeliveryError::PayloadTooLarge)?
                > revision.max_request_bytes
        {
            return Err(RouterDeliveryError::PayloadTooLarge);
        }
        let maximum_response = usize::try_from(revision.max_response_bytes)
            .map_err(|_| RouterDeliveryError::ResponseTooLarge)?
            .min(MAX_RESPONSE_BYTES);
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(RouterDeliveryError::Deadline)?;
        let addresses = self
            .authority
            .to_socket_addrs()
            .map_err(|_| RouterDeliveryError::Transport)?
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
        let stream = connected.ok_or(RouterDeliveryError::Transport)?;
        stream
            .set_read_timeout(deadline.checked_duration_since(Instant::now()))
            .map_err(|_| RouterDeliveryError::Transport)?;
        stream
            .set_write_timeout(deadline.checked_duration_since(Instant::now()))
            .map_err(|_| RouterDeliveryError::Transport)?;
        let connection = ClientConnection::new(Arc::clone(&self.tls), self.server_name.clone())
            .map_err(|_| RouterDeliveryError::TlsHandshake)?;
        let mut stream = StreamOwned::new(connection, stream);
        write!(
            stream,
            "POST / HTTP/1.1\r\nhost: {}\r\ncontent-type: application/octet-stream\r\nx-faultkeep-service: {}\r\nx-faultkeep-revision: {}\r\nx-faultkeep-invocation: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.authority,
            target.service_id,
            target.revision_id,
            invocation_id.0,
            body.len()
        )
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|_| RouterDeliveryError::Transport)?;
        if Instant::now() >= deadline || epoch_millis() >= deadline_ms {
            return Err(RouterDeliveryError::Deadline);
        }
        read_response(&mut stream, maximum_response)
    }
}

impl AuthorizedAsyncDelivery for RouterInvocationClient {
    fn deliver(
        &self,
        invocation: &Invocation,
        revision: &FunctionRevision,
    ) -> Result<PayloadReference, AsyncDeliveryFailure> {
        let PayloadReference::Inline { bytes, .. } = &invocation.payload else {
            return Err(AsyncDeliveryFailure::InvalidResponse);
        };
        let remaining =
            Duration::from_millis(invocation.deadline_ms.saturating_sub(epoch_millis()));
        let capacity_deadline = Instant::now()
            .checked_add(self.timeout.min(remaining).min(ASYNC_CAPACITY_WAIT))
            .ok_or(AsyncDeliveryFailure::Deadline)?;
        let result = loop {
            let result = self
                .invoke(revision, &invocation.id, invocation.deadline_ms, bytes)
                .map_err(map_async_error)?;
            if is_no_route(&result) && Instant::now() < capacity_deadline {
                std::thread::sleep(
                    ASYNC_CAPACITY_POLL
                        .min(capacity_deadline.saturating_duration_since(Instant::now())),
                );
                continue;
            }
            break result;
        };
        if let Some(failure) = async_response_failure(result.status) {
            return Err(failure);
        }
        Ok(PayloadReference::Inline {
            sha256: format!("{:x}", Sha256::digest(&result.body)),
            bytes: result.body,
        })
    }
}

fn is_no_route(result: &RouterInvocationResult) -> bool {
    result.status == 404 && result.body == br#"{"error":"no_route"}"#
}

fn async_response_failure(status: u16) -> Option<AsyncDeliveryFailure> {
    match status {
        200..=299 => None,
        404 | 408 | 425 | 429 | 500..=599 => Some(AsyncDeliveryFailure::Unavailable),
        409 => Some(AsyncDeliveryFailure::Fenced),
        _ => Some(AsyncDeliveryFailure::InvalidResponse),
    }
}

fn map_async_error(error: RouterDeliveryError) -> AsyncDeliveryFailure {
    match error {
        RouterDeliveryError::Deadline | RouterDeliveryError::PayloadTooLarge => {
            AsyncDeliveryFailure::Deadline
        }
        RouterDeliveryError::InvalidTarget
        | RouterDeliveryError::ResponseTooLarge
        | RouterDeliveryError::InvalidResponse => AsyncDeliveryFailure::InvalidResponse,
        RouterDeliveryError::InvalidConfig
        | RouterDeliveryError::Tls(_)
        | RouterDeliveryError::TlsHandshake
        | RouterDeliveryError::Transport => AsyncDeliveryFailure::Unavailable,
    }
}

fn read_response(
    stream: &mut impl Read,
    maximum_response: usize,
) -> Result<RouterInvocationResult, RouterDeliveryError> {
    let mut bytes = Vec::with_capacity(2_048);
    let mut buffer = [0_u8; 4_096];
    let header_end = loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|_| RouterDeliveryError::Transport)?;
        if read == 0 {
            return Err(RouterDeliveryError::InvalidResponse);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(RouterDeliveryError::InvalidResponse);
        }
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(RouterDeliveryError::InvalidResponse);
    }
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| RouterDeliveryError::InvalidResponse)?;
    let mut lines = header.split("\r\n");
    let mut status_line = lines
        .next()
        .ok_or(RouterDeliveryError::InvalidResponse)?
        .split_ascii_whitespace();
    if status_line.next() != Some("HTTP/1.1") {
        return Err(RouterDeliveryError::InvalidResponse);
    }
    let status = status_line
        .next()
        .ok_or(RouterDeliveryError::InvalidResponse)?
        .parse::<u16>()
        .map_err(|_| RouterDeliveryError::InvalidResponse)?;
    if !(100..=599).contains(&status) || status_line.next().is_none() {
        return Err(RouterDeliveryError::InvalidResponse);
    }
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or(RouterDeliveryError::InvalidResponse)?;
        if headers
            .insert(name.to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err(RouterDeliveryError::InvalidResponse);
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(RouterDeliveryError::InvalidResponse);
    }
    let content_length = headers
        .get("content-length")
        .ok_or(RouterDeliveryError::InvalidResponse)?
        .parse::<usize>()
        .map_err(|_| RouterDeliveryError::InvalidResponse)?;
    if content_length > maximum_response
        || content_length > MAX_RESPONSE_BYTES
        || bytes.len().saturating_sub(header_end) > content_length
    {
        return Err(RouterDeliveryError::ResponseTooLarge);
    }
    while bytes.len().saturating_sub(header_end) < content_length {
        let read = stream
            .read(&mut buffer)
            .map_err(|_| RouterDeliveryError::Transport)?;
        if read == 0 {
            return Err(RouterDeliveryError::InvalidResponse);
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len().saturating_sub(header_end) > content_length {
            return Err(RouterDeliveryError::InvalidResponse);
        }
    }
    Ok(RouterInvocationResult {
        status,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

/// Router delivery configuration or exchange failure.
#[derive(Debug)]
pub enum RouterDeliveryError {
    /// Endpoint, timeout, or TLS policy was malformed.
    InvalidConfig,
    /// Function handler does not identify a pinned trusted service.
    InvalidTarget,
    /// Request deadline elapsed.
    Deadline,
    /// Request exceeds the function revision bound.
    PayloadTooLarge,
    /// Response exceeds the function revision bound.
    ResponseTooLarge,
    /// TCP or DNS transport failed.
    Transport,
    /// TLS material could not be loaded.
    Tls(ProductionError),
    /// Router TLS handshake failed.
    TlsHandshake,
    /// HTTP response framing was invalid.
    InvalidResponse,
}

impl fmt::Display for RouterDeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfig => "invalid router delivery configuration",
            Self::InvalidTarget => "invalid pinned service function target",
            Self::Deadline => "router delivery deadline elapsed",
            Self::PayloadTooLarge => "router delivery payload exceeds bound",
            Self::ResponseTooLarge => "router delivery response exceeds bound",
            Self::Transport => "router delivery transport unavailable",
            Self::Tls(_) => "router delivery TLS configuration invalid",
            Self::TlsHandshake => "router delivery TLS handshake failed",
            Self::InvalidResponse => "router delivery response invalid",
        })
    }
}

impl Error for RouterDeliveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn service_target_is_explicit_and_revision_pinned() {
        assert_eq!(
            service_function_target("service:service-1@revision-2"),
            Some(ServiceFunctionTarget {
                service_id: "service-1".into(),
                revision_id: "revision-2".into(),
            })
        );
        assert!(service_function_target("service-1").is_none());
        assert!(service_function_target("service:service-1").is_none());
        assert!(service_function_target("service:service-1@revision-2@extra").is_none());
    }

    #[test]
    fn response_parser_enforces_length_and_revision_bound() {
        let response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec();
        assert_eq!(
            read_response(&mut Cursor::new(response), 2).unwrap(),
            RouterInvocationResult {
                status: 200,
                body: b"ok".to_vec(),
            }
        );
        let oversized = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc".to_vec();
        assert!(matches!(
            read_response(&mut Cursor::new(oversized), 2),
            Err(RouterDeliveryError::ResponseTooLarge)
        ));
    }

    #[test]
    fn async_delivery_waits_for_no_route_and_rejects_every_non_success_status() {
        assert!(is_no_route(&RouterInvocationResult {
            status: 404,
            body: br#"{"error":"no_route"}"#.to_vec(),
        }));
        assert!(!is_no_route(&RouterInvocationResult {
            status: 404,
            body: b"application-not-found".to_vec(),
        }));
        assert_eq!(async_response_failure(200), None);
        assert_eq!(async_response_failure(204), None);
        assert_eq!(
            async_response_failure(404),
            Some(AsyncDeliveryFailure::Unavailable)
        );
        assert_eq!(
            async_response_failure(503),
            Some(AsyncDeliveryFailure::Unavailable)
        );
        assert_eq!(
            async_response_failure(409),
            Some(AsyncDeliveryFailure::Fenced)
        );
        assert_eq!(
            async_response_failure(400),
            Some(AsyncDeliveryFailure::InvalidResponse)
        );
    }
}
