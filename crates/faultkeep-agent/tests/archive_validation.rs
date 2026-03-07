//! Streamed verification and hostile archive validation coverage.

use faultkeep_agent::{
    artifact_download::{
        ArchiveBackend, ArchiveError, ArchiveMember, ArchiveMemberKind, ArchivePolicy, ChunkSink,
        DownloadBackend, DownloadError, DownloadPolicy, DownloadReceipt, DownloadRequest,
        SecureDownloader, TarArchiveBackend, stage_archive,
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
            "faultkeep-archive-{name}-{}-{}",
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

fn tar_archive(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut header[100..108], 0o755);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(
        &mut header[124..136],
        u64::try_from(data.len()).expect("fixture size"),
    );
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].fill(b' ');
    let checksum = header.iter().map(|byte| u64::from(*byte)).sum::<u64>();
    let encoded = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(encoded.as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(data);
    let padding = (512 - data.len() % 512) % 512;
    archive.resize(archive.len() + padding + 1024, 0);
    archive
}

fn write_octal(field: &mut [u8], value: u64) {
    field.fill(0);
    let encoded = format!("{:0width$o}", value, width = field.len() - 1);
    field[..encoded.len()].copy_from_slice(encoded.as_bytes());
}

#[test]
fn concrete_tar_backend_extracts_safe_files_and_rejects_real_traversal_fixture() {
    let root = TestRoot::new("real-tar");
    let safe_archive = root.0.join("safe.tar");
    fs::write(&safe_archive, tar_archive("bin/plugin", b"executable")).expect("safe tar");
    let mut safe_backend = TarArchiveBackend::default();
    let safe_stage = root.0.join("safe-stage");
    stage_archive(
        &mut safe_backend,
        &safe_archive,
        &safe_stage,
        &archive_policy(),
    )
    .expect("safe tar extraction");
    assert_eq!(
        fs::read(safe_stage.join("bin/plugin")).expect("safe output"),
        b"executable"
    );

    let hostile_archive = root.0.join("hostile.tar");
    fs::write(&hostile_archive, tar_archive("../escape", b"owned")).expect("hostile tar");
    let mut hostile_backend = TarArchiveBackend::default();
    let hostile_stage = root.0.join("hostile-stage");
    assert!(matches!(
        stage_archive(
            &mut hostile_backend,
            &hostile_archive,
            &hostile_stage,
            &archive_policy(),
        ),
        Err(ArchiveError::PathTraversal)
    ));
    assert!(!root.0.join("escape").exists());
    assert!(!hostile_stage.exists());
}
