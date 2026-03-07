//! Streamed artifact verification and hostile-archive staging policy.

use crate::artifact_store::Sha256Digest;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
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

/// Archive member kind reported by an archive reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveMemberKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Hard link.
    Hardlink,
    /// Device node.
    Device,
    /// Named pipe.
    Fifo,
    /// Socket.
    Socket,
}

/// Metadata required to validate an archive member before extraction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveMember {
    /// Member path.
    pub path: PathBuf,
    /// Member kind.
    pub kind: ArchiveMemberKind,
    /// Link target for symbolic and hard links.
    pub link_target: Option<PathBuf>,
    /// Expanded file bytes.
    pub expanded_size: u64,
    /// Unix permission bits.
    pub mode: u32,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
}

/// Strict archive extraction limits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchivePolicy {
    /// Maximum number of members.
    pub maximum_files: usize,
    /// Maximum size of any regular file.
    pub maximum_file_bytes: u64,
    /// Maximum total expanded regular-file bytes.
    pub maximum_expanded_bytes: u64,
    /// Required stored owner.
    pub expected_uid: u32,
    /// Required stored group.
    pub expected_gid: u32,
    /// Case-fold paths before collision checks.
    pub case_insensitive_paths: bool,
    /// Reserved paths owned by reconciliation rather than the release.
    pub reserved_paths: BTreeSet<PathBuf>,
}

impl ArchivePolicy {
    /// Validates every member and returns normalized relative paths.
    ///
    /// # Errors
    ///
    /// Rejects traversal, escaping links, special nodes, collisions, reserved
    /// paths, size/count excess, unexpected ownership, and privilege bits.
    pub fn validate(&self, members: &[ArchiveMember]) -> Result<Vec<PathBuf>, ArchiveError> {
        if self.maximum_files == 0
            || self.maximum_file_bytes == 0
            || self.maximum_expanded_bytes == 0
        {
            return Err(ArchiveError::InvalidPolicy);
        }
        if members.len() > self.maximum_files {
            return Err(ArchiveError::TooManyFiles);
        }
        let mut normalized = Vec::with_capacity(members.len());
        let mut seen = BTreeSet::new();
        let mut expanded = 0_u64;
        for member in members {
            let path = normalize_relative(&member.path)?;
            if path.as_os_str().is_empty() || self.is_reserved(&path) {
                return Err(ArchiveError::ReservedPath);
            }
            let collision_key = if self.case_insensitive_paths {
                path.to_string_lossy().to_ascii_lowercase()
            } else {
                path.to_string_lossy().into_owned()
            };
            if !seen.insert(collision_key) {
                return Err(ArchiveError::PathCollision);
            }
            if member.uid != self.expected_uid || member.gid != self.expected_gid {
                return Err(ArchiveError::UnexpectedOwner);
            }
            if member.mode & 0o6_000 != 0 || member.mode & !0o777 != 0 {
                return Err(ArchiveError::UnsafeMode);
            }
            match member.kind {
                ArchiveMemberKind::File => {
                    if member.expanded_size > self.maximum_file_bytes {
                        return Err(ArchiveError::FileTooLarge);
                    }
                    expanded = expanded
                        .checked_add(member.expanded_size)
                        .ok_or(ArchiveError::ExpandedTooLarge)?;
                    if expanded > self.maximum_expanded_bytes {
                        return Err(ArchiveError::ExpandedTooLarge);
                    }
                    if member.link_target.is_some() {
                        return Err(ArchiveError::InvalidLink);
                    }
                }
                ArchiveMemberKind::Directory => {
                    if member.expanded_size != 0 || member.link_target.is_some() {
                        return Err(ArchiveError::InvalidDirectory);
                    }
                }
                ArchiveMemberKind::Symlink | ArchiveMemberKind::Hardlink => {
                    let target = member
                        .link_target
                        .as_ref()
                        .ok_or(ArchiveError::InvalidLink)?;
                    let parent = path.parent().unwrap_or_else(|| Path::new(""));
                    normalize_joined(parent, target)?;
                }
                ArchiveMemberKind::Device | ArchiveMemberKind::Fifo | ArchiveMemberKind::Socket => {
                    return Err(ArchiveError::SpecialFile);
                }
            }
            normalized.push(path);
        }
        Ok(normalized)
    }

    fn is_reserved(&self, path: &Path) -> bool {
        const BUILT_IN: [&str; 10] = [
            "state",
            "current",
            "previous",
            ".disabled",
            ".update-pending",
            ".remove-pending",
            ".switching",
            "activation.intent",
            "agent.ready",
            ".remove",
        ];
        BUILT_IN
            .iter()
            .map(Path::new)
            .chain(self.reserved_paths.iter().map(PathBuf::as_path))
            .any(|reserved| path == reserved || path.starts_with(reserved))
    }
}

fn normalize_relative(path: &Path) -> Result<PathBuf, ArchiveError> {
    if path.is_absolute() {
        return Err(ArchiveError::PathTraversal);
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ArchiveError::PathTraversal);
            }
        }
    }
    Ok(result)
}

fn normalize_joined(parent: &Path, target: &Path) -> Result<PathBuf, ArchiveError> {
    if target.is_absolute() {
        return Err(ArchiveError::EscapingLink);
    }
    let mut parts = parent
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_os_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    for component in target.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(ArchiveError::EscapingLink);
                }
            }
            Component::RootDir | Component::Prefix(_) => return Err(ArchiveError::EscapingLink),
        }
    }
    Ok(parts.into_iter().collect())
}

/// Archive reader/extractor boundary implemented by a concrete archive crate.
pub trait ArchiveBackend {
    /// Inspects all member metadata without extracting content.
    ///
    /// # Errors
    ///
    /// Returns an archive-format error.
    fn inspect(&mut self, archive: &Path) -> Result<Vec<ArchiveMember>, ArchiveError>;

    /// Extracts previously validated members beneath `destination` without following links.
    ///
    /// # Errors
    ///
    /// Returns an archive-format or filesystem error.
    fn extract_validated(
        &mut self,
        archive: &Path,
        destination: &Path,
        normalized_paths: &[PathBuf],
    ) -> Result<(), ArchiveError>;
}

#[derive(Clone, Debug)]
struct TarEntry {
    member: ArchiveMember,
    data_offset: u64,
}

/// Concrete safe backend for uncompressed POSIX tar archives.
///
/// Extended headers and sparse encodings are deliberately unsupported. The
/// backend re-hashes the archive before extraction, never follows archive
/// links, and creates regular files with `create_new` beneath a private root.
#[derive(Debug, Default)]
pub struct TarArchiveBackend {
    entries: Vec<TarEntry>,
    inspected_digest: Option<[u8; 32]>,
}

impl ArchiveBackend for TarArchiveBackend {
    fn inspect(&mut self, archive: &Path) -> Result<Vec<ArchiveMember>, ArchiveError> {
        self.entries.clear();
        self.inspected_digest = Some(file_digest(archive)?);
        let mut file = File::open(archive).map_err(ArchiveError::Io)?;
        let archive_length = file.metadata().map_err(ArchiveError::Io)?.len();
        let mut offset = 0_u64;
        let mut zero_blocks = 0_u8;
        while offset
            .checked_add(512)
            .is_some_and(|end| end <= archive_length)
        {
            file.seek(SeekFrom::Start(offset))
                .map_err(ArchiveError::Io)?;
            let mut header = [0_u8; 512];
            file.read_exact(&mut header).map_err(ArchiveError::Io)?;
            if header.iter().all(|byte| *byte == 0) {
                zero_blocks = zero_blocks.saturating_add(1);
                offset = offset
                    .checked_add(512)
                    .ok_or(ArchiveError::Format("tar offset overflow".to_owned()))?;
                if zero_blocks == 2 {
                    break;
                }
                continue;
            }
            zero_blocks = 0;
            validate_tar_checksum(&header)?;
            let name = tar_text(&header[0..100])?;
            let prefix = tar_text(&header[345..500])?;
            let path = if prefix.is_empty() {
                PathBuf::from(name)
            } else {
                PathBuf::from(prefix).join(name)
            };
            let mode = parse_tar_octal(&header[100..108])?;
            let uid = parse_tar_octal(&header[108..116])?;
            let gid = parse_tar_octal(&header[116..124])?;
            let size = u64::from(parse_tar_octal(&header[124..136])?);
            let link = tar_text(&header[157..257])?;
            let type_flag = header[156];
            let kind = match type_flag {
                0 | b'0' => ArchiveMemberKind::File,
                b'5' => ArchiveMemberKind::Directory,
                b'2' => ArchiveMemberKind::Symlink,
                b'1' => ArchiveMemberKind::Hardlink,
                b'3' | b'4' => ArchiveMemberKind::Device,
                b'6' => ArchiveMemberKind::Fifo,
                _ => {
                    return Err(ArchiveError::Format(
                        "unsupported tar entry type".to_owned(),
                    ));
                }
            };
            let link_target = matches!(
                kind,
                ArchiveMemberKind::Symlink | ArchiveMemberKind::Hardlink
            )
            .then(|| PathBuf::from(link));
            let data_offset = offset
                .checked_add(512)
                .ok_or_else(|| ArchiveError::Format("tar data offset overflow".to_owned()))?;
            let padded = size
                .checked_add(511)
                .map(|value| value / 512 * 512)
                .ok_or_else(|| ArchiveError::Format("tar size overflow".to_owned()))?;
            offset = data_offset
                .checked_add(padded)
                .ok_or_else(|| ArchiveError::Format("tar size overflow".to_owned()))?;
            if offset > archive_length {
                return Err(ArchiveError::Format("truncated tar entry".to_owned()));
            }
            let member = ArchiveMember {
                path,
                kind,
                link_target,
                expanded_size: size,
                mode,
                uid,
                gid,
            };
            self.entries.push(TarEntry {
                member,
                data_offset,
            });
        }
        if zero_blocks < 2 {
            return Err(ArchiveError::Format("tar end marker is missing".to_owned()));
        }
        Ok(self
            .entries
            .iter()
            .map(|entry| entry.member.clone())
            .collect())
    }

    fn extract_validated(
        &mut self,
        archive: &Path,
        destination: &Path,
        normalized_paths: &[PathBuf],
    ) -> Result<(), ArchiveError> {
        if self.inspected_digest != Some(file_digest(archive)?)
            || normalized_paths.len() != self.entries.len()
        {
            return Err(ArchiveError::ArchiveChanged);
        }
        let mut archive_file = File::open(archive).map_err(ArchiveError::Io)?;
        for (entry, normalized) in self.entries.iter().zip(normalized_paths) {
            match entry.member.kind {
                ArchiveMemberKind::Directory => {
                    create_safe_directories(destination, normalized)?;
                }
                ArchiveMemberKind::File => {
                    let parent = normalized.parent().unwrap_or_else(|| Path::new(""));
                    create_safe_directories(destination, parent)?;
                    let target = destination.join(normalized);
                    ensure_beneath(destination, &target)?;
                    let mut output = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&target)
                        .map_err(ArchiveError::Io)?;
                    archive_file
                        .seek(SeekFrom::Start(entry.data_offset))
                        .map_err(ArchiveError::Io)?;
                    let mut limited = (&mut archive_file).take(entry.member.expanded_size);
                    let copied = io::copy(&mut limited, &mut output).map_err(ArchiveError::Io)?;
                    if copied != entry.member.expanded_size {
                        return Err(ArchiveError::Format("truncated tar entry data".to_owned()));
                    }
                    set_archive_mode(&target, entry.member.mode)?;
                    output.sync_all().map_err(ArchiveError::Io)?;
                }
                ArchiveMemberKind::Symlink | ArchiveMemberKind::Hardlink => {
                    return Err(ArchiveError::LinksUnsupported);
                }
                ArchiveMemberKind::Device | ArchiveMemberKind::Fifo | ArchiveMemberKind::Socket => {
                    return Err(ArchiveError::SpecialFile);
                }
            }
        }
        sync_tree_directories(destination)?;
        Ok(())
    }
}

fn file_digest(path: &Path) -> Result<[u8; 32], ArchiveError> {
    let mut file = File::open(path).map_err(ArchiveError::Io)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(ArchiveError::Io)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().into())
}

fn validate_tar_checksum(header: &[u8; 512]) -> Result<(), ArchiveError> {
    let expected = u64::from(parse_tar_octal(&header[148..156])?);
    let actual = header
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(*byte)
            }
        })
        .sum::<u64>();
    if expected == actual {
        Ok(())
    } else {
        Err(ArchiveError::Format(
            "tar header checksum mismatch".to_owned(),
        ))
    }
}

fn parse_tar_octal(field: &[u8]) -> Result<u32, ArchiveError> {
    let text = std::str::from_utf8(field)
        .map_err(|_| ArchiveError::Format("tar numeric field is not UTF-8".to_owned()))?
        .trim_matches(['\0', ' ']);
    if text.is_empty() {
        return Ok(0);
    }
    u32::from_str_radix(text, 8)
        .map_err(|_| ArchiveError::Format("tar numeric field is invalid".to_owned()))
}

fn tar_text(field: &[u8]) -> Result<&str, ArchiveError> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end])
        .map_err(|_| ArchiveError::Format("tar path is not UTF-8".to_owned()))
}

fn create_safe_directories(root: &Path, relative: &Path) -> Result<(), ArchiveError> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(ArchiveError::PathTraversal);
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return Err(ArchiveError::PathTraversal),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(ArchiveError::Io)?;
                set_private_directory(&current).map_err(download_to_archive_error)?;
            }
            Err(error) => return Err(ArchiveError::Io(error)),
        }
    }
    Ok(())
}

fn ensure_beneath(root: &Path, target: &Path) -> Result<(), ArchiveError> {
    let canonical_root = fs::canonicalize(root).map_err(ArchiveError::Io)?;
    let parent = target.parent().ok_or(ArchiveError::PathTraversal)?;
    let canonical_parent = fs::canonicalize(parent).map_err(ArchiveError::Io)?;
    if canonical_parent.starts_with(canonical_root) {
        Ok(())
    } else {
        Err(ArchiveError::PathTraversal)
    }
}

fn download_to_archive_error(error: DownloadError) -> ArchiveError {
    match error {
        DownloadError::Io(source) => ArchiveError::Io(source),
        _ => ArchiveError::InvalidPolicy,
    }
}

#[cfg(unix)]
fn set_archive_mode(path: &Path, mode: u32) -> Result<(), ArchiveError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o755)).map_err(ArchiveError::Io)
}

#[cfg(not(unix))]
fn set_archive_mode(_path: &Path, _mode: u32) -> Result<(), ArchiveError> {
    Ok(())
}

fn sync_tree_directories(root: &Path) -> Result<(), ArchiveError> {
    let mut directories = vec![root.to_path_buf()];
    let mut index = 0;
    while index < directories.len() {
        let directory = directories[index].clone();
        index += 1;
        for entry in fs::read_dir(&directory).map_err(ArchiveError::Io)? {
            let entry = entry.map_err(ArchiveError::Io)?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(ArchiveError::Io)?;
            if metadata.file_type().is_dir() {
                directories.push(entry.path());
            }
        }
    }
    for directory in directories.into_iter().rev() {
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(ArchiveError::Io)?;
    }
    Ok(())
}

/// Inspects and extracts an archive into a newly-created private directory.
///
/// # Errors
///
/// Rejects an existing destination, invalid metadata, or backend extraction failure.
pub fn stage_archive(
    backend: &mut impl ArchiveBackend,
    archive: &Path,
    destination: &Path,
    policy: &ArchivePolicy,
) -> Result<(), ArchiveError> {
    fs::create_dir(destination).map_err(ArchiveError::Io)?;
    set_private_directory(destination).map_err(|error| match error {
        DownloadError::Io(source) => ArchiveError::Io(source),
        _ => ArchiveError::InvalidPolicy,
    })?;
    let result = backend.inspect(archive).and_then(|members| {
        let normalized = policy.validate(&members)?;
        backend.extract_validated(archive, destination, &normalized)
    });
    if result.is_err() {
        let _remove_result = fs::remove_dir_all(destination);
    }
    result
}

/// Atomically publishes a fully validated staging directory.
///
/// # Errors
///
/// Rejects an existing destination or a filesystem failure.
pub fn publish_staging(staging: &Path, destination: &Path) -> Result<(), ArchiveError> {
    if destination.exists() {
        return Err(ArchiveError::DestinationExists);
    }
    fs::rename(staging, destination).map_err(ArchiveError::Io)?;
    let parent = destination.parent().ok_or(ArchiveError::PathTraversal)?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(ArchiveError::Io)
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

/// Archive policy violation.
#[derive(Debug)]
pub enum ArchiveError {
    /// Archive limits are zero.
    InvalidPolicy,
    /// Member path is absolute or traverses upward.
    PathTraversal,
    /// Link target escapes the release root.
    EscapingLink,
    /// Link metadata is inconsistent.
    InvalidLink,
    /// Directory metadata is inconsistent.
    InvalidDirectory,
    /// Device, FIFO, or socket was present.
    SpecialFile,
    /// Normalized paths collide.
    PathCollision,
    /// Member overlaps protected mutable or marker state.
    ReservedPath,
    /// Archive has too many members.
    TooManyFiles,
    /// One member is too large.
    FileTooLarge,
    /// Expanded total is too large.
    ExpandedTooLarge,
    /// Member owner or group differs from policy.
    UnexpectedOwner,
    /// Mode contains unsupported or privilege bits.
    UnsafeMode,
    /// Publication target already exists.
    DestinationExists,
    /// Concrete archive format failed.
    Format(String),
    /// Archive changed between inspection and extraction.
    ArchiveChanged,
    /// Concrete backend intentionally does not materialize links.
    LinksUnsupported,
    /// Filesystem failure.
    Io(io::Error),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "archive policy is invalid",
            Self::PathTraversal => "archive path escapes its release root",
            Self::EscapingLink => "archive link escapes its release root",
            Self::InvalidLink => "archive link metadata is invalid",
            Self::InvalidDirectory => "archive directory metadata is invalid",
            Self::SpecialFile => "archive contains an unsupported special file",
            Self::PathCollision => "archive contains colliding normalized paths",
            Self::ReservedPath => "archive overlaps protected state",
            Self::TooManyFiles => "archive member count limit was exceeded",
            Self::FileTooLarge => "archive member size limit was exceeded",
            Self::ExpandedTooLarge => "archive expanded size limit was exceeded",
            Self::UnexpectedOwner => "archive member owner is unexpected",
            Self::UnsafeMode => "archive member mode is unsafe",
            Self::DestinationExists => "archive publication destination already exists",
            Self::Format(_) => "archive format is invalid",
            Self::ArchiveChanged => "archive changed after validation",
            Self::LinksUnsupported => "archive links are not supported by this extractor",
            Self::Io(_) => "archive filesystem operation failed",
        })
    }
}

impl Error for ArchiveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}
