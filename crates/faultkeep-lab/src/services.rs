//! Immutable object, scoped secret, observability, and sample service handlers.

use crate::transport::{
    Handler, Request, Response, TlsServiceOptions, TransportError, lock, parse_flags, prepare_root,
    required, safe_file,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SECRET_BYTES: u64 = 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const MAX_OBSERVABILITY_BYTES: u64 = 64 * 1024 * 1024;
static NEXT_FILE: AtomicU64 = AtomicU64::new(1);

/// Common provider command-line options.
pub struct ProviderOptions {
    /// mTLS listener options.
    pub tls: TlsServiceOptions,
    /// Absolute protected storage root.
    pub root: PathBuf,
}

impl ProviderOptions {
    /// Parses exact provider flags.
    pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Self, TransportError> {
        let values = parse_flags(
            arguments,
            &["--listen", "--root", "--tls-ca", "--tls-cert", "--tls-key"],
        )?;
        let options = Self {
            tls: TlsServiceOptions {
                listen: required(&values, "--listen")?
                    .parse()
                    .map_err(|_| TransportError::InvalidArguments)?,
                tls_ca: PathBuf::from(required(&values, "--tls-ca")?),
                tls_certificate: PathBuf::from(required(&values, "--tls-cert")?),
                tls_private_key: PathBuf::from(required(&values, "--tls-key")?),
            },
            root: PathBuf::from(required(&values, "--root")?),
        };
        options.tls.validate_material()?;
        prepare_root(&options.root)?;
        Ok(options)
    }
}

/// Immutable content-addressed object provider.
pub struct ObjectProvider {
    root: PathBuf,
}
impl ObjectProvider {
    /// Creates a provider rooted at a validated directory.
    pub fn new(root: PathBuf) -> Result<Self, TransportError> {
        prepare_root(&root)?;
        Ok(Self { root })
    }
}
impl Handler for ObjectProvider {
    fn handle(&self, request: Request) -> Response {
        if request.method == "GET" && matches!(request.path.as_str(), "/health" | "/ready") {
            return Response::text(200, "ready\n");
        }
        let Some((key, digest, signature)) = object_key(&request.path) else {
            return Response::text(404, "not-found\n");
        };
        if !valid_digest(digest) {
            return Response::text(400, "invalid-digest\n");
        }
        match request.method.as_str() {
            "GET" => match safe_file(&self.root, &[key])
                .and_then(|path| fs::read(path).map_err(TransportError::Io))
            {
                Ok(bytes)
                    if bytes.len() <= MAX_OBJECT_BYTES && (!signature || bytes.len() == 64) =>
                {
                    Response::new(200, "application/octet-stream", bytes)
                        .unwrap_or_else(|_| Response::text(503, "unavailable\n"))
                }
                Ok(_) => Response::text(413, "too-large\n"),
                Err(_) => Response::text(404, "not-found\n"),
            },
            "PUT" if signature && request.body.len() != 64 => {
                Response::text(409, "invalid-signature\n")
            }
            "PUT" => match publish_object(&self.root, key, digest, signature, &request.body) {
                Ok(true) => Response::text(201, "created\n"),
                Ok(false) => Response::text(204, ""),
                Err(PublishError::Digest) => Response::text(409, "digest-mismatch\n"),
                Err(PublishError::Io) => Response::text(503, "unavailable\n"),
            },
            _ => Response::text(400, "invalid-method\n"),
        }
    }
}

fn object_key(path: &str) -> Option<(&str, &str, bool)> {
    let key = path
        .strip_prefix("/v1/objects/")
        .or_else(|| path.strip_prefix("/v1/artifacts/"))?;
    let (digest, signature) = key
        .strip_suffix(".sig")
        .map_or((key, false), |digest| (digest, true));
    Some((key, digest, signature))
}

fn publish_object(
    root: &Path,
    key: &str,
    digest: &str,
    signature: bool,
    body: &[u8],
) -> Result<bool, PublishError> {
    if body.len() > MAX_OBJECT_BYTES
        || (!signature && format!("{:x}", Sha256::digest(body)) != digest)
    {
        return Err(PublishError::Digest);
    }
    let destination = root.join(key);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_file() => {
            return fs::read(destination)
                .map(|existing| existing == body)
                .map_err(|_| PublishError::Io)
                .and_then(|same| {
                    if same {
                        Ok(false)
                    } else {
                        Err(PublishError::Digest)
                    }
                });
        }
        Ok(_) => return Err(PublishError::Io),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(PublishError::Io),
    }
    let temporary = root.join(format!(
        ".upload-{}-{}",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(|_| PublishError::Io)?;
        file.write_all(body)
            .and_then(|()| file.sync_all())
            .map_err(|_| PublishError::Io)?;
        match fs::hard_link(&temporary, &destination) {
            Ok(()) => {
                File::open(root)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|_| PublishError::Io)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) => Err(PublishError::Io),
        }
    })();
    let _ = fs::remove_file(temporary);
    result
}
enum PublishError {
    Digest,
    Io,
}

/// Version-exact scoped secret provider.
pub struct SecretProvider {
    root: PathBuf,
    authorizations: BTreeMap<String, BTreeSet<String>>,
}
impl SecretProvider {
    /// Creates a provider rooted at a validated directory.
    pub fn new(root: PathBuf) -> Result<Self, TransportError> {
        prepare_root(&root)?;
        let authorization_path = root.join("authorizations.json");
        let authorizations = match fs::read(&authorization_path) {
            Ok(bytes) if bytes.len() <= 1024 * 1024 => {
                let document: AuthorizationDocument =
                    serde_json::from_slice(&bytes).map_err(|_| TransportError::Protocol)?;
                if document.schema_version != 1
                    || document.identities.len() > 4_096
                    || document.identities.iter().any(|(identity, scopes)| {
                        !valid_digest(identity)
                            || scopes.is_empty()
                            || scopes.len() > 64
                            || scopes.iter().any(|scope| !valid_token(scope, 128))
                    })
                {
                    return Err(TransportError::Protocol);
                }
                document.identities
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            _ => return Err(TransportError::UnsafePath),
        };
        Ok(Self {
            root,
            authorizations,
        })
    }
}
impl Handler for SecretProvider {
    fn handle(&self, request: Request) -> Response {
        if request.method == "GET" && matches!(request.path.as_str(), "/health" | "/ready") {
            return Response::text(200, "ready\n");
        }
        if request.method != "GET" {
            return Response::text(400, "invalid-method\n");
        }
        let Some(path) = request.path.strip_prefix("/v1/secrets/") else {
            return Response::text(404, "not-found\n");
        };
        let components = path.split('/').collect::<Vec<_>>();
        if components.len() != 3 {
            return Response::text(400, "invalid-reference\n");
        }
        let scope = request.headers.get("x-faultkeep-scope").map(String::as_str);
        let authorized = self
            .authorizations
            .get(&request.peer_certificate_sha256)
            .is_some_and(|scopes| scopes.contains(components[0]));
        if !authorized || scope != Some(components[0]) {
            return Response::text(403, "forbidden\n");
        }
        match safe_file(&self.root, &components).and_then(|file| {
            let metadata = fs::metadata(&file).map_err(TransportError::Io)?;
            if metadata.len() > MAX_SECRET_BYTES {
                return Err(TransportError::ResponseTooLarge);
            }
            fs::read(file).map_err(TransportError::Io)
        }) {
            Ok(secret) => Response::new(200, "application/octet-stream", secret)
                .unwrap_or_else(|_| Response::text(503, "unavailable\n")),
            Err(_) => Response::text(404, "not-found\n"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationDocument {
    schema_version: u32,
    identities: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservationRecord {
    schema_version: u32,
    kind: String,
    source: String,
    timestamp_epoch: u64,
    labels: BTreeMap<String, String>,
    value: i64,
}

/// Bounded structured observability sink.
pub struct ObservabilitySink {
    root: PathBuf,
    writer: Mutex<()>,
}
impl ObservabilitySink {
    /// Creates a sink rooted at a validated directory.
    pub fn new(root: PathBuf) -> Result<Self, TransportError> {
        prepare_root(&root)?;
        Ok(Self {
            root,
            writer: Mutex::new(()),
        })
    }
}
impl Handler for ObservabilitySink {
    fn handle(&self, request: Request) -> Response {
        if request.method == "GET" && matches!(request.path.as_str(), "/health" | "/ready") {
            return Response::text(200, "ready\n");
        }
        if request.method != "POST" || request.path != "/v1/records" {
            return Response::text(404, "not-found\n");
        }
        let Ok(record) = serde_json::from_slice::<ObservationRecord>(&request.body) else {
            return Response::text(400, "invalid-record\n");
        };
        if !valid_record(&record) {
            return Response::text(400, "invalid-record\n");
        }
        let Ok(mut encoded) = serde_json::to_vec(&record) else {
            return Response::text(400, "invalid-record\n");
        };
        encoded.push(b'\n');
        if encoded.len() as u64 > MAX_RECORD_BYTES {
            return Response::text(413, "too-large\n");
        }
        let _guard = lock(&self.writer);
        let path = self.root.join("records.jsonl");
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Response::text(503, "unavailable\n");
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Response::text(503, "unavailable\n"),
        }
        let current = fs::metadata(&path).map(|value| value.len()).unwrap_or(0);
        if current.saturating_add(encoded.len() as u64) > MAX_OBSERVABILITY_BYTES {
            return Response::text(507, "capacity\n");
        }
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(&encoded).and_then(|()| file.sync_data()))
        {
            Ok(()) => Response::text(201, "recorded\n"),
            Err(_) => Response::text(503, "unavailable\n"),
        }
    }
}

fn valid_record(record: &ObservationRecord) -> bool {
    record.schema_version == 1
        && valid_token(&record.kind, 64)
        && valid_token(&record.source, 128)
        && record.timestamp_epoch > 0
        && record.labels.len() <= 16
        && record
            .labels
            .iter()
            .all(|(key, value)| valid_token(key, 64) && valid_token(value, 128))
}
fn valid_token(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.is_ascii()
        && !value.contains(['\n', '\r', '\0'])
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Healthy sample HTTP workload.
pub struct SampleHttp;
impl Handler for SampleHttp {
    fn handle(&self, request: Request) -> Response {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") => Response::text(200, "faultkeep-sample-http\n"),
            ("GET", "/health" | "/ready") => Response::text(200, "ready\n"),
            ("POST", "/") if request.body == b"poison" => Response::text(503, "injected-failure\n"),
            ("POST", "/") => Response::new(200, "application/octet-stream", request.body)
                .unwrap_or_else(|_| Response::text(500, "response-failed\n")),
            _ => Response::text(404, "not-found\n"),
        }
    }
}

/// Parses passive sample flags, validates mTLS material, and runs lifecycle work.
pub fn run_passive(
    arguments: impl IntoIterator<Item = String>,
    workload: &'static str,
) -> Result<(), TransportError> {
    let values = parse_flags(arguments, &["--tls-ca", "--tls-cert", "--tls-key"])?;
    let options = TlsServiceOptions {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        tls_ca: PathBuf::from(required(&values, "--tls-ca")?),
        tls_certificate: PathBuf::from(required(&values, "--tls-cert")?),
        tls_private_key: PathBuf::from(required(&values, "--tls-key")?),
    };
    options.validate_material()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, Arc::clone(&shutdown)).map_err(TransportError::Io)?;
    flag::register(SIGINT, Arc::clone(&shutdown)).map_err(TransportError::Io)?;
    let mut sequence = 0u64;
    while !shutdown.load(Ordering::Acquire) {
        sequence = sequence.wrapping_add(1);
        let digest = Sha256::digest(format!("{workload}:{sequence}"));
        std::hint::black_box(digest);
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

#[cfg(test)]
mod sample_http_tests {
    use super::*;

    fn request(body: &[u8]) -> Request {
        Request {
            method: "POST".into(),
            path: "/".into(),
            headers: BTreeMap::new(),
            body: body.to_vec(),
            peer_certificate_sha256: "aa".repeat(32),
        }
    }

    #[test]
    fn sample_http_echoes_function_payload_and_supports_failure_injection() {
        let success = SampleHttp.handle(request(b"echo-body"));
        assert_eq!(success.status(), 200);
        assert_eq!(success.body(), b"echo-body");
        let failure = SampleHttp.handle(request(b"poison"));
        assert_eq!(failure.status(), 503);
        assert_eq!(failure.body(), b"injected-failure\n");
    }
}
