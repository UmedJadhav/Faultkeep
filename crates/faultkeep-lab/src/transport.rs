//! Shared bounded mutual-TLS HTTP admission for lab-only services.

use crossbeam_channel::{Receiver, TrySendError, bounded};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 128;
const WORKERS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(5);

/// Strict common direct flags for an mTLS service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsServiceOptions {
    /// TCP listener address.
    pub listen: SocketAddr,
    /// Trust bundle for client certificates.
    pub tls_ca: PathBuf,
    /// Server certificate chain.
    pub tls_certificate: PathBuf,
    /// Server private key.
    pub tls_private_key: PathBuf,
}

impl TlsServiceOptions {
    /// Parses exact `--listen`, `--tls-ca`, `--tls-cert`, and `--tls-key` flags.
    pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Self, TransportError> {
        let values = parse_flags(
            arguments,
            &["--listen", "--tls-ca", "--tls-cert", "--tls-key"],
        )?;
        let options = Self {
            listen: required(&values, "--listen")?
                .parse()
                .map_err(|_| TransportError::InvalidArguments)?,
            tls_ca: PathBuf::from(required(&values, "--tls-ca")?),
            tls_certificate: PathBuf::from(required(&values, "--tls-cert")?),
            tls_private_key: PathBuf::from(required(&values, "--tls-key")?),
        };
        options.validate()?;
        Ok(options)
    }

    /// Validates absolute credential paths and bounded certificate files.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_file(&self.tls_ca, false)?;
        validate_file(&self.tls_certificate, false)?;
        validate_file(&self.tls_private_key, true)
    }

    /// Parses all certificate material and constructs the mTLS policy.
    pub fn validate_material(&self) -> Result<(), TransportError> {
        self.validate()?;
        load_tls(self).map(|_| ())
    }
}

/// Parsed bounded HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    /// Uppercase method.
    pub method: String,
    /// Absolute request path without a query string.
    pub path: String,
    /// Lowercase, unique headers.
    pub headers: BTreeMap<String, String>,
    /// Bounded body bytes.
    pub body: Vec<u8>,
    /// SHA-256 identity of the authenticated leaf certificate.
    pub peer_certificate_sha256: String,
}

/// Bounded HTTP response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    /// Creates a response, rejecting oversized bodies.
    pub fn new(
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(TransportError::ResponseTooLarge);
        }
        Ok(Self {
            status,
            content_type,
            body,
        })
    }

    /// Small plain-text response.
    pub fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: body.as_bytes().to_vec(),
        }
    }

    /// HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Response body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Thread-safe request handler called only after mutual TLS and bounded parsing.
pub trait Handler: Send + Sync + 'static {
    /// Handles one authenticated request.
    fn handle(&self, request: Request) -> Response;
}

/// Runs a bounded mTLS service until SIGINT or SIGTERM.
pub fn run(options: TlsServiceOptions, handler: impl Handler) -> Result<(), TransportError> {
    options.validate()?;
    let tls = Arc::new(load_tls(&options)?);
    let listener = TcpListener::bind(options.listen).map_err(TransportError::Io)?;
    listener.set_nonblocking(true).map_err(TransportError::Io)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, Arc::clone(&shutdown)).map_err(TransportError::Io)?;
    flag::register(SIGINT, Arc::clone(&shutdown)).map_err(TransportError::Io)?;
    let handler: Arc<dyn Handler> = Arc::new(handler);
    let (sender, receiver) = bounded(MAX_CONNECTIONS);
    let mut workers = Vec::with_capacity(WORKERS);
    for index in 0..WORKERS {
        let receiver = receiver.clone();
        let tls = Arc::clone(&tls);
        let handler = Arc::clone(&handler);
        workers.push(
            thread::Builder::new()
                .name(format!("faultkeep-lab-{index}"))
                .spawn(move || {
                    worker(receiver, tls, handler);
                })
                .map_err(TransportError::Io)?,
        );
    }
    notify("READY=1\nSTATUS=accepting")?;
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => match sender.try_send(stream) {
                Ok(()) => {}
                Err(TrySendError::Full(stream)) => drop(stream),
                Err(TrySendError::Disconnected(_)) => break,
            },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(error) => return Err(TransportError::Io(error)),
        }
    }
    notify("STOPPING=1")?;
    drop(sender);
    for worker in workers {
        worker.join().map_err(|_| TransportError::WorkerPanicked)?;
    }
    Ok(())
}

fn worker(receiver: Receiver<TcpStream>, tls: Arc<ServerConfig>, handler: Arc<dyn Handler>) {
    while let Ok(stream) = receiver.recv() {
        if let Err(error) = serve(stream, Arc::clone(&tls), handler.as_ref()) {
            eprintln!("faultkeep lab request rejected: {error}");
        }
    }
}

fn serve(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    handler: &dyn Handler,
) -> Result<(), TransportError> {
    stream
        .set_read_timeout(Some(DEADLINE))
        .map_err(TransportError::Io)?;
    stream
        .set_write_timeout(Some(DEADLINE))
        .map_err(TransportError::Io)?;
    let connection = ServerConnection::new(tls).map_err(|_| TransportError::Tls)?;
    let mut stream = StreamOwned::new(connection, stream);
    let mut request = read_request(&mut stream)?;
    let certificate = stream
        .conn
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(TransportError::Tls)?;
    request.peer_certificate_sha256 = format!("{:x}", Sha256::digest(certificate.as_ref()));
    let response = handler.handle(request);
    write_response(&mut stream, response)
}

fn read_request(stream: &mut impl Read) -> Result<Request, TransportError> {
    let mut bytes = Vec::with_capacity(1024);
    let mut buffer = [0_u8; 1024];
    let header_end = loop {
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(TransportError::RequestTooLarge);
        }
        let count = stream.read(&mut buffer).map_err(TransportError::Io)?;
        if count == 0 {
            return Err(TransportError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| TransportError::Protocol)?;
    let mut lines = header.split("\r\n");
    let mut request_line = lines
        .next()
        .ok_or(TransportError::Protocol)?
        .split_whitespace();
    let method = request_line
        .next()
        .ok_or(TransportError::Protocol)?
        .to_owned();
    let target = request_line.next().ok_or(TransportError::Protocol)?;
    if request_line.next() != Some("HTTP/1.1") || request_line.next().is_some() {
        return Err(TransportError::Protocol);
    }
    if !matches!(method.as_str(), "GET" | "PUT" | "POST")
        || !target.starts_with('/')
        || target.len() > 2048
    {
        return Err(TransportError::Protocol);
    }
    let path = target
        .split('?')
        .next()
        .ok_or(TransportError::Protocol)?
        .to_owned();
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(TransportError::Protocol)?;
        let name = name.to_ascii_lowercase();
        if name.len() > 64
            || value.len() > 4096
            || headers.insert(name, value.trim().to_owned()).is_some()
        {
            return Err(TransportError::Protocol);
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(TransportError::Protocol);
    }
    let length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>().map_err(|_| TransportError::Protocol))
        .transpose()?
        .unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(TransportError::RequestTooLarge);
    }
    while bytes.len().saturating_sub(header_end) < length {
        let count = stream.read(&mut buffer).map_err(TransportError::Io)?;
        if count == 0 {
            return Err(TransportError::Protocol);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len().saturating_sub(header_end) > MAX_BODY_BYTES {
            return Err(TransportError::RequestTooLarge);
        }
    }
    let body = bytes[header_end..header_end + length].to_vec();
    Ok(Request {
        method,
        path,
        headers,
        body,
        peer_certificate_sha256: String::new(),
    })
}

fn write_response(stream: &mut impl Write, response: Response) -> Result<(), TransportError> {
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        507 => "Insufficient Storage",
        _ => "Service Unavailable",
    };
    write!(stream, "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n", response.status, response.content_type, response.body.len()).map_err(TransportError::Io)?;
    stream
        .write_all(&response.body)
        .map_err(TransportError::Io)?;
    stream.flush().map_err(TransportError::Io)
}

fn load_tls(options: &TlsServiceOptions) -> Result<ServerConfig, TransportError> {
    let mut roots = RootCertStore::empty();
    let authorities = CertificateDer::pem_file_iter(&options.tls_ca)
        .map_err(|_| TransportError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::Tls)?;
    if authorities.is_empty() {
        return Err(TransportError::Tls);
    }
    let (accepted, _) = roots.add_parsable_certificates(authorities);
    if accepted == 0 {
        return Err(TransportError::Tls);
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_| TransportError::Tls)?;
    let certificates = CertificateDer::pem_file_iter(&options.tls_certificate)
        .map_err(|_| TransportError::Tls)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::Tls)?;
    let key =
        PrivateKeyDer::from_pem_file(&options.tls_private_key).map_err(|_| TransportError::Tls)?;
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TransportError::Tls)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|_| TransportError::Tls)
}

/// Parses a strict sequence of unique flag/value pairs.
pub fn parse_flags(
    arguments: impl IntoIterator<Item = String>,
    allowed: &[&str],
) -> Result<BTreeMap<String, String>, TransportError> {
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    if arguments.len() % 2 != 0 {
        return Err(TransportError::InvalidArguments);
    }
    let mut values = BTreeMap::new();
    for pair in arguments.chunks_exact(2) {
        if !allowed.contains(&pair[0].as_str())
            || pair[1].is_empty()
            || values.insert(pair[0].clone(), pair[1].clone()).is_some()
        {
            return Err(TransportError::InvalidArguments);
        }
    }
    Ok(values)
}

/// Gets one required flag.
pub fn required<'a>(
    values: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, TransportError> {
    values
        .get(name)
        .map(String::as_str)
        .ok_or(TransportError::InvalidArguments)
}

/// Validates and creates a private absolute service root.
pub fn prepare_root(path: &Path) -> Result<(), TransportError> {
    if !path.is_absolute() {
        return Err(TransportError::UnsafePath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(TransportError::Io)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path).map_err(TransportError::Io)?;
    let metadata = fs::symlink_metadata(path).map_err(TransportError::Io)?;
    if !metadata.file_type().is_dir() || peer_writable(&metadata) {
        return Err(TransportError::UnsafePath);
    }
    Ok(())
}

/// Rejects symlinks and returns a regular file strictly below `root`.
pub fn safe_file(root: &Path, components: &[&str]) -> Result<PathBuf, TransportError> {
    if components.is_empty() || components.iter().any(|value| !safe_component(value)) {
        return Err(TransportError::UnsafePath);
    }
    let mut path = root.to_path_buf();
    for component in components {
        path.push(component);
    }
    let canonical_root = fs::canonicalize(root).map_err(TransportError::Io)?;
    let canonical = fs::canonicalize(&path).map_err(TransportError::Io)?;
    if !canonical.starts_with(&canonical_root) {
        return Err(TransportError::UnsafePath);
    }
    let metadata = fs::symlink_metadata(&path).map_err(TransportError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(TransportError::UnsafePath);
    }
    Ok(path)
}

/// Recovers a poisoned mutex while preserving owned state.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn validate_file(path: &Path, private: bool) -> Result<(), TransportError> {
    if !path.is_absolute() {
        return Err(TransportError::UnsafePath);
    }
    let metadata = fs::symlink_metadata(path).map_err(TransportError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err(TransportError::UnsafePath);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o007 != 0 {
            return Err(TransportError::UnsafePath);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn peer_writable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o022 != 0
}
#[cfg(not(unix))]
fn peer_writable(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn notify(message: &str) -> Result<(), TransportError> {
    use std::os::unix::net::UnixDatagram;
    let Some(value) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let path = Path::new(&value);
    if !path.is_absolute() {
        return Err(TransportError::UnsafePath);
    }
    UnixDatagram::unbound()
        .and_then(|socket| socket.send_to(message.as_bytes(), path))
        .map(|_| ())
        .map_err(TransportError::Io)
}
#[cfg(not(unix))]
fn notify(_message: &str) -> Result<(), TransportError> {
    Ok(())
}

/// Redacted service transport failures.
#[derive(Debug)]
pub enum TransportError {
    /// CLI shape or value is invalid.
    InvalidArguments,
    /// A filesystem trust boundary was violated.
    UnsafePath,
    /// An inbound request exceeded a hard bound.
    RequestTooLarge,
    /// A handler attempted an oversized response.
    ResponseTooLarge,
    /// HTTP framing or grammar is invalid.
    Protocol,
    /// TLS material or peer authentication failed.
    Tls,
    /// A bounded worker panicked.
    WorkerPanicked,
    /// An operating-system operation failed.
    Io(io::Error),
}
impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidArguments => "invalid service arguments",
            Self::UnsafePath => "service path rejected",
            Self::RequestTooLarge => "request exceeds service bounds",
            Self::ResponseTooLarge => "response exceeds service bounds",
            Self::Protocol => "request protocol rejected",
            Self::Tls => "mutual TLS configuration or handshake failed",
            Self::WorkerPanicked => "service worker failed",
            Self::Io(_) => "service operating-system operation failed",
        })
    }
}
impl Error for TransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
