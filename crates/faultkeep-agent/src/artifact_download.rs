//! Streamed artifact verification and private staging policy.

use crate::artifact_store::Sha256Digest;
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// Network and size limits enforced for one artifact download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownloadPolicy {
    /// Connection establishment deadline.
    pub connect_timeout: Duration,
    /// Deadline between response progress events.
    pub request_timeout: Duration,
    /// Overall end-to-end deadline.
    pub overall_timeout: Duration,
    /// Maximum compressed bytes.
    pub maximum_compressed_bytes: u64,
    /// Maximum concurrent downloads in this process.
    pub maximum_concurrency: usize,
    /// Maximum redirects accepted.
    pub maximum_redirects: usize,
    /// Whether HTTPS redirects may change origin.
    pub allow_cross_origin_redirects: bool,
}

impl DownloadPolicy {
    /// Validates all bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero deadlines, sizes, or concurrency.
    pub fn validate(self) -> Result<Self, DownloadError> {
        if self.connect_timeout.is_zero()
            || self.request_timeout.is_zero()
            || self.overall_timeout.is_zero()
            || self.maximum_compressed_bytes == 0
            || self.maximum_concurrency == 0
        {
            return Err(DownloadError::InvalidPolicy);
        }
        if self.connect_timeout > self.overall_timeout
            || self.request_timeout > self.overall_timeout
        {
            return Err(DownloadError::InvalidPolicy);
        }
        Ok(self)
    }
}

/// Immutable request passed to a transport backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadRequest {
    /// Initial artifact locator.
    pub locator: String,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-request progress timeout.
    pub request_timeout: Duration,
    /// Overall absolute deadline.
    pub deadline: Instant,
}

/// Transport metadata returned after streaming.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadReceipt {
    /// Final locator after redirects.
    pub final_locator: String,
    /// Redirect chain, excluding the initial locator and including each target.
    pub redirects: Vec<String>,
}

/// Sink for transport chunks.
pub trait ChunkSink {
    /// Accepts one non-empty response chunk.
    ///
    /// # Errors
    ///
    /// Returns a deadline, quota, or filesystem error.
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), DownloadError>;
}

/// Injectable network transport that must honor request deadlines.
pub trait DownloadBackend: Send + Sync {
    /// Streams one response into `sink`.
    ///
    /// # Errors
    ///
    /// Returns a transport or sink error without publishing partial bytes.
    fn fetch(
        &self,
        request: &DownloadRequest,
        sink: &mut dyn ChunkSink,
    ) -> Result<DownloadReceipt, DownloadError>;
}

/// Optional signature verification policy.
pub trait SignaturePolicy: Send + Sync {
    /// Validates signed metadata against the expected digest.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadError::SignatureRejected`] for untrusted metadata.
    fn verify(&self, expected: &Sha256Digest) -> Result<(), DownloadError>;
}

/// Signature policy for deployments where signatures are not required.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSignature;

impl SignaturePolicy for NoSignature {
    fn verify(&self, _expected: &Sha256Digest) -> Result<(), DownloadError> {
        Ok(())
    }
}

/// Successfully verified private staging file.
#[derive(Debug)]
pub struct VerifiedDownload {
    /// Path to the durable private file.
    pub path: PathBuf,
    /// Number of streamed bytes.
    pub bytes: u64,
    /// Verified digest.
    pub digest: Sha256Digest,
}

/// Bounded downloader shared by reconciliation calls.
#[derive(Debug)]
pub struct SecureDownloader<B, S = NoSignature> {
    backend: B,
    signature: S,
    policy: DownloadPolicy,
    in_flight: Arc<AtomicUsize>,
}

impl<B> SecureDownloader<B, NoSignature>
where
    B: DownloadBackend,
{
    /// Creates a downloader without mandatory signature validation.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid policy.
    pub fn new(backend: B, policy: DownloadPolicy) -> Result<Self, DownloadError> {
        Self::with_signature(backend, NoSignature, policy)
    }
}

impl<B, S> SecureDownloader<B, S>
where
    B: DownloadBackend,
    S: SignaturePolicy,
{
    /// Creates a downloader with explicit signed-metadata policy.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid policy.
    pub fn with_signature(
        backend: B,
        signature: S,
        policy: DownloadPolicy,
    ) -> Result<Self, DownloadError> {
        Ok(Self {
            backend,
            signature,
            policy: policy.validate()?,
            in_flight: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Downloads, hashes, verifies, and durably syncs a new private staging file.
    ///
    /// # Errors
    ///
    /// Rejects overload, redirect violations, deadlines, size overflow, digest
    /// mismatch, signature failure, and filesystem errors. Partial files are removed.
    pub fn download(
        &self,
        locator: &str,
        expected: &Sha256Digest,
        staging_file: &Path,
    ) -> Result<VerifiedDownload, DownloadError> {
        let _slot = Slot::claim(&self.in_flight, self.policy.maximum_concurrency)?;
        validate_locator(locator)?;
        self.signature.verify(expected)?;
        let parent = staging_file.parent().ok_or(DownloadError::UnsafePath)?;
        fs::create_dir_all(parent).map_err(DownloadError::Io)?;
        set_private_directory(parent)?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(staging_file)
            .map_err(DownloadError::Io)?;
        set_private_file(staging_file)?;
        let deadline = Instant::now() + self.policy.overall_timeout;
        let mut sink = HashingFile {
            file,
            hasher: Sha256::new(),
            bytes: 0,
            maximum: self.policy.maximum_compressed_bytes,
            deadline,
        };
        let request = DownloadRequest {
            locator: locator.to_owned(),
            connect_timeout: self.policy.connect_timeout,
            request_timeout: self.policy.request_timeout,
            deadline,
        };
        let result = self.backend.fetch(&request, &mut sink).and_then(|receipt| {
            validate_redirects(locator, &receipt, self.policy)?;
            if Instant::now() > deadline {
                return Err(DownloadError::DeadlineExceeded);
            }
            sink.file.sync_all().map_err(DownloadError::Io)?;
            let actual = Sha256Digest::new(&format!("{:x}", sink.hasher.finalize()))
                .map_err(|_| DownloadError::DigestMismatch)?;
            if &actual != expected {
                return Err(DownloadError::DigestMismatch);
            }
            Ok(VerifiedDownload {
                path: staging_file.to_path_buf(),
                bytes: sink.bytes,
                digest: actual,
            })
        });
        if result.is_err() {
            let _remove_result = fs::remove_file(staging_file);
        }
        result
    }
}

struct Slot<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> Slot<'a> {
    fn claim(counter: &'a AtomicUsize, maximum: usize) -> Result<Self, DownloadError> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < maximum).then_some(current + 1)
            })
            .map_err(|_| DownloadError::Overloaded)?;
        Ok(Self { counter })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HashingFile {
    file: File,
    hasher: Sha256,
    bytes: u64,
    maximum: u64,
    deadline: Instant,
}

impl ChunkSink for HashingFile {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), DownloadError> {
        if Instant::now() > self.deadline {
            return Err(DownloadError::DeadlineExceeded);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let length = u64::try_from(bytes.len()).map_err(|_| DownloadError::CompressedTooLarge)?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .ok_or(DownloadError::CompressedTooLarge)?;
        if self.bytes > self.maximum {
            return Err(DownloadError::CompressedTooLarge);
        }
        self.file.write_all(bytes).map_err(DownloadError::Io)?;
        self.hasher.update(bytes);
        Ok(())
    }
}

fn validate_locator(locator: &str) -> Result<(), DownloadError> {
    if locator.len() > 2_048 || !locator.starts_with("https://") {
        return Err(DownloadError::UnsafeLocator);
    }
    Ok(())
}

fn validate_redirects(
    original: &str,
    receipt: &DownloadReceipt,
    policy: DownloadPolicy,
) -> Result<(), DownloadError> {
    if receipt.redirects.len() > policy.maximum_redirects {
        return Err(DownloadError::RedirectRejected);
    }
    validate_locator(&receipt.final_locator)?;
    let original_origin = origin(original).ok_or(DownloadError::UnsafeLocator)?;
    for target in &receipt.redirects {
        validate_locator(target)?;
        if !policy.allow_cross_origin_redirects
            && origin(target).as_deref() != Some(original_origin.as_str())
        {
            return Err(DownloadError::RedirectRejected);
        }
    }
    Ok(())
}

fn origin(locator: &str) -> Option<String> {
    locator
        .strip_prefix("https://")?
        .split('/')
        .next()
        .filter(|authority| !authority.is_empty() && !authority.contains('@'))
        .map(str::to_ascii_lowercase)
}

#[cfg(unix)]
fn set_private_directory(path: &Path) -> Result<(), DownloadError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(DownloadError::Io)
}

#[cfg(not(unix))]
fn set_private_directory(_path: &Path) -> Result<(), DownloadError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file(path: &Path) -> Result<(), DownloadError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(DownloadError::Io)
}

#[cfg(not(unix))]
fn set_private_file(_path: &Path) -> Result<(), DownloadError> {
    Ok(())
}

/// Download or verification failure.
#[derive(Debug)]
pub enum DownloadError {
    /// Download policy is internally inconsistent.
    InvalidPolicy,
    /// Concurrency capacity is exhausted.
    Overloaded,
    /// Locator is not bounded HTTPS.
    UnsafeLocator,
    /// Redirect chain violates policy.
    RedirectRejected,
    /// Overall deadline elapsed.
    DeadlineExceeded,
    /// Compressed size exceeds policy.
    CompressedTooLarge,
    /// Streamed digest differs from desired state.
    DigestMismatch,
    /// Signed metadata policy rejected the artifact.
    SignatureRejected,
    /// Staging path has no safe parent.
    UnsafePath,
    /// Transport failure.
    Transport(String),
    /// Filesystem failure.
    Io(io::Error),
}

impl fmt::Display for DownloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "download policy is invalid",
            Self::Overloaded => "download concurrency is exhausted",
            Self::UnsafeLocator => "artifact locator is unsafe",
            Self::RedirectRejected => "artifact redirect was rejected",
            Self::DeadlineExceeded => "artifact download deadline elapsed",
            Self::CompressedTooLarge => "artifact compressed size limit was exceeded",
            Self::DigestMismatch => "artifact digest did not match",
            Self::SignatureRejected => "artifact signature was rejected",
            Self::UnsafePath => "artifact staging path is unsafe",
            Self::Transport(_) => "artifact transport failed",
            Self::Io(_) => "artifact staging filesystem operation failed",
        })
    }
}

impl Error for DownloadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
