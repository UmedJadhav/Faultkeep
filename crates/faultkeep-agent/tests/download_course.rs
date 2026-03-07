//! Temporary stage checks for streamed artifact downloads.

use faultkeep_agent::{
    artifact_download::{
        ArchiveBackend, ArchiveError, ArchiveMember, ArchiveMemberKind, ArchivePolicy, ChunkSink,
        DownloadBackend, DownloadError, DownloadPolicy, DownloadReceipt, DownloadRequest,
        SecureDownloader, SignaturePolicy, publish_staging, stage_archive,
    },
    artifact_store::Sha256Digest,
};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "faultkeep-download-stage-{name}-{}-{}",
            process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("unique root");
        Self(path)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != io::ErrorKind::NotFound
        {
            panic!("failed cleanup: {error}");
        }
    }
}

struct BytesBackend {
    bytes: Vec<u8>,
    receipt: DownloadReceipt,
}

impl DownloadBackend for BytesBackend {
    fn fetch(
        &self,
        _request: &DownloadRequest,
        sink: &mut dyn ChunkSink,
    ) -> Result<DownloadReceipt, DownloadError> {
        for chunk in self.bytes.chunks(2) {
            sink.write_chunk(chunk)?;
        }
        Ok(self.receipt.clone())
    }
}

fn download_policy() -> DownloadPolicy {
    DownloadPolicy {
        connect_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(1),
        overall_timeout: Duration::from_secs(2),
        maximum_compressed_bytes: 8,
        maximum_concurrency: 1,
        maximum_redirects: 1,
        allow_cross_origin_redirects: false,
    }
}

#[test]
fn streamed_download_verifies_digest_and_fsyncs_private_staging() {
    let root = TestRoot::new("download");
    let locator = "https://artifacts.example/object";
    let backend = BytesBackend {
        bytes: b"hello".to_vec(),
        receipt: DownloadReceipt {
            final_locator: locator.to_owned(),
            redirects: Vec::new(),
        },
    };
    let downloader = SecureDownloader::new(backend, download_policy()).expect("policy");
    let digest =
        Sha256Digest::new("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
            .expect("digest");
    let staging = root.0.join("private/artifact.tmp");
    let verified = downloader
        .download(locator, &digest, &staging)
        .expect("verified stream");
    assert_eq!(verified.bytes, 5);
    assert_eq!(fs::read(staging).expect("staged bytes"), b"hello");
}

#[test]
fn digest_size_and_redirect_policy_fail_closed_and_remove_partials() {
    let root = TestRoot::new("fail-closed");
    let locator = "https://artifacts.example/object";
    let digest = Sha256Digest::new(&"0".repeat(64)).expect("digest");
    let backend = BytesBackend {
        bytes: vec![7; 9],
        receipt: DownloadReceipt {
            final_locator: "https://other.example/object".to_owned(),
            redirects: vec!["https://other.example/object".to_owned()],
        },
    };
    let downloader = SecureDownloader::new(backend, download_policy()).expect("policy");
    let staging = root.0.join("private/artifact.tmp");
    assert!(matches!(
        downloader.download(locator, &digest, &staging),
        Err(DownloadError::CompressedTooLarge)
    ));
    assert!(!staging.exists());
}

struct BlockingBackend {
    started: mpsc::SyncSender<()>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl DownloadBackend for BlockingBackend {
    fn fetch(
        &self,
        request: &DownloadRequest,
        sink: &mut dyn ChunkSink,
    ) -> Result<DownloadReceipt, DownloadError> {
        self.started
            .send(())
            .map_err(|error| DownloadError::Transport(error.to_string()))?;
        let (lock, condition) = &*self.release;
        let mut released = lock
            .lock()
            .map_err(|error| DownloadError::Transport(error.to_string()))?;
        while !*released {
            released = condition
                .wait(released)
                .map_err(|error| DownloadError::Transport(error.to_string()))?;
        }
        sink.write_chunk(b"hello")?;
        Ok(DownloadReceipt {
            final_locator: request.locator.clone(),
            redirects: Vec::new(),
        })
    }
}

#[test]
fn concurrent_downloads_fail_fast_at_the_configured_bound() {
    let root = TestRoot::new("download-overload");
    let (started_sender, started_receiver) = mpsc::sync_channel(1);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let downloader = Arc::new(
        SecureDownloader::new(
            BlockingBackend {
                started: started_sender,
                release: Arc::clone(&release),
            },
            download_policy(),
        )
        .expect("policy"),
    );
    let digest =
        Sha256Digest::new("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
            .expect("digest");
    let first_downloader = Arc::clone(&downloader);
    let first_digest = digest.clone();
    let first_path = root.0.join("first/artifact.tmp");
    let first = thread::spawn(move || {
        first_downloader.download(
            "https://artifacts.example/object",
            &first_digest,
            &first_path,
        )
    });
    started_receiver.recv().expect("first request started");
    assert!(matches!(
        downloader.download(
            "https://artifacts.example/object",
            &digest,
            &root.0.join("second/artifact.tmp"),
        ),
        Err(DownloadError::Overloaded)
    ));
    let (lock, condition) = &*release;
    *lock.lock().expect("release lock") = true;
    condition.notify_all();
    first
        .join()
        .expect("download thread")
        .expect("first download");
}

const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn backend(final_locator: &str, redirects: &[&str]) -> BytesBackend {
    BytesBackend {
        bytes: b"hello".to_vec(),
        receipt: DownloadReceipt {
            final_locator: final_locator.to_owned(),
            redirects: redirects.iter().map(|value| (*value).to_owned()).collect(),
        },
    }
}

struct RejectSignature;

impl SignaturePolicy for RejectSignature {
    fn verify(&self, _expected: &Sha256Digest) -> Result<(), DownloadError> {
        Err(DownloadError::SignatureRejected)
    }
}

#[test]
fn locator_redirect_digest_signature_and_policy_rejections_fail_closed() {
    let root = TestRoot::new("stage-rejections");
    let locator = "https://artifacts.example/object";
    let digest = Sha256Digest::new(HELLO).expect("digest");
    let mut invalid = download_policy();
    invalid.request_timeout = Duration::from_secs(3);
    assert!(matches!(
        SecureDownloader::new(backend(locator, &[]), invalid),
        Err(DownloadError::InvalidPolicy)
    ));
    let downloader =
        SecureDownloader::new(backend(locator, &[]), download_policy()).expect("policy");
    assert!(matches!(
        downloader.download(
            "http://artifacts.example/object",
            &digest,
            &root.0.join("plain/a")
        ),
        Err(DownloadError::UnsafeLocator)
    ));
    let mismatch = Sha256Digest::new(&"0".repeat(64)).expect("digest");
    let staging = root.0.join("mismatch/artifact");
    assert!(matches!(
        downloader.download(locator, &mismatch, &staging),
        Err(DownloadError::DigestMismatch)
    ));
    assert!(!staging.exists());
    let other = "https://other.example/object";
    let redirect =
        SecureDownloader::new(backend(other, &[other]), download_policy()).expect("policy");
    let staging = root.0.join("redirect/artifact");
    assert!(matches!(
        redirect.download(locator, &digest, &staging),
        Err(DownloadError::RedirectRejected)
    ));
    assert!(!staging.exists());
    let signed =
        SecureDownloader::with_signature(backend(locator, &[]), RejectSignature, download_policy())
            .expect("policy");
    let staging = root.0.join("signature/artifact");
    assert!(matches!(
        signed.download(locator, &digest, &staging),
        Err(DownloadError::SignatureRejected)
    ));
    assert!(!staging.exists());
}

#[cfg(unix)]
#[test]
fn staging_file_and_parent_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let root = TestRoot::new("stage-private");
    let locator = "https://artifacts.example/object";
    let downloader =
        SecureDownloader::new(backend(locator, &[]), download_policy()).expect("policy");
    let staging = root.0.join("private/artifact");
    downloader
        .download(
            locator,
            &Sha256Digest::new(HELLO).expect("digest"),
            &staging,
        )
        .expect("download");
    let parent_mode = fs::metadata(root.0.join("private"))
        .expect("parent")
        .permissions()
        .mode();
    let file_mode = fs::metadata(staging).expect("file").permissions().mode();
    assert_eq!(parent_mode & 0o777, 0o700);
    assert_eq!(file_mode & 0o777, 0o600);
}

fn archive_policy() -> ArchivePolicy {
    ArchivePolicy {
        maximum_files: 4,
        maximum_file_bytes: 32,
        maximum_expanded_bytes: 64,
        expected_uid: 0,
        expected_gid: 0,
        case_insensitive_paths: true,
        reserved_paths: BTreeSet::from([
            PathBuf::from("state"),
            PathBuf::from(".disabled"),
            PathBuf::from("current"),
        ]),
    }
}

fn member(path: &str) -> ArchiveMember {
    ArchiveMember {
        path: PathBuf::from(path),
        kind: ArchiveMemberKind::File,
        link_target: None,
        expanded_size: 4,
        mode: 0o755,
        uid: 0,
        gid: 0,
    }
}

#[test]
fn hostile_archive_members_are_rejected_before_extraction() {
    let policy = archive_policy();
    let cases = [
        (vec![member("/absolute")], ArchiveError::PathTraversal),
        (vec![member("../escape")], ArchiveError::PathTraversal),
        (vec![member("state/secret")], ArchiveError::ReservedPath),
        (
            vec![member("Bin/run"), member("bin/run")],
            ArchiveError::PathCollision,
        ),
        (
            vec![ArchiveMember {
                kind: ArchiveMemberKind::Device,
                ..member("device")
            }],
            ArchiveError::SpecialFile,
        ),
        (
            vec![ArchiveMember {
                mode: 0o4_755,
                ..member("setuid")
            }],
            ArchiveError::UnsafeMode,
        ),
        (
            vec![ArchiveMember {
                uid: 1,
                ..member("owner")
            }],
            ArchiveError::UnexpectedOwner,
        ),
        (
            vec![ArchiveMember {
                expanded_size: 33,
                ..member("large")
            }],
            ArchiveError::FileTooLarge,
        ),
        (
            vec![ArchiveMember {
                kind: ArchiveMemberKind::Symlink,
                link_target: Some(PathBuf::from("../../outside")),
                expanded_size: 0,
                ..member("dir/link")
            }],
            ArchiveError::EscapingLink,
        ),
    ];
    for (members, expected) in cases {
        let actual = policy
            .validate(&members)
            .expect_err("hostile archive rejected");
        assert_eq!(
            std::mem::discriminant(&actual),
            std::mem::discriminant(&expected)
        );
    }
}

struct FakeArchive {
    members: Vec<ArchiveMember>,
    extracted: bool,
}

impl ArchiveBackend for FakeArchive {
    fn inspect(&mut self, _archive: &Path) -> Result<Vec<ArchiveMember>, ArchiveError> {
        Ok(self.members.clone())
    }

    fn extract_validated(
        &mut self,
        _archive: &Path,
        destination: &Path,
        normalized_paths: &[PathBuf],
    ) -> Result<(), ArchiveError> {
        self.extracted = true;
        for path in normalized_paths {
            let target = destination.join(path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(ArchiveError::Io)?;
            }
            fs::write(target, b"safe").map_err(ArchiveError::Io)?;
        }
        Ok(())
    }
}

#[test]
fn validation_precedes_private_staging_extraction() {
    let root = TestRoot::new("staging");
    let destination = root.0.join("private-stage");
    let mut backend = FakeArchive {
        members: vec![member("bin/plugin")],
        extracted: false,
    };
    stage_archive(
        &mut backend,
        &root.0.join("archive"),
        &destination,
        &archive_policy(),
    )
    .expect("safe archive staged");
    assert!(backend.extracted);
    assert_eq!(
        fs::read(destination.join("bin/plugin")).expect("file"),
        b"safe"
    );
}

#[test]
fn rejected_staging_is_removed_and_publication_does_not_replace_existing_release() {
    let root = TestRoot::new("stage-staging");
    let rejected = root.0.join("rejected");
    let mut hostile = FakeArchive {
        members: vec![member("../escape")],
        extracted: false,
    };
    assert!(matches!(
        stage_archive(
            &mut hostile,
            &root.0.join("archive"),
            &rejected,
            &archive_policy()
        ),
        Err(ArchiveError::PathTraversal)
    ));
    assert!(!hostile.extracted);
    assert!(!rejected.exists());

    let staging = root.0.join("staging");
    let mut safe = FakeArchive {
        members: vec![member("./bin/plugin")],
        extracted: false,
    };
    stage_archive(
        &mut safe,
        &root.0.join("archive"),
        &staging,
        &archive_policy(),
    )
    .expect("stage");
    let release = root.0.join("release");
    publish_staging(&staging, &release).expect("publish");
    assert_eq!(
        fs::read(release.join("bin/plugin")).expect("published file"),
        b"safe"
    );
    fs::create_dir(&staging).expect("second staging");
    assert!(matches!(
        publish_staging(&staging, &release),
        Err(ArchiveError::DestinationExists)
    ));
}
