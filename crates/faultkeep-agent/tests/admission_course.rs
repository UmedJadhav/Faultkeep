//! Portable tests for local launch identity contracts.

#[cfg(unix)]
use faultkeep_agent::admission::validate_socket_access;
use faultkeep_agent::admission::{
    AdmissionError, AdmissionRegistry, AdmittedIdentity, FirstMessage, Generation,
    LaunchExpectation, PeerCredentials, ProcessIdentity, Registration,
};
use faultkeep_agent::admission::{SocketAccessError, SocketAccessPolicy};
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::protocol::{Envelope, MessageKind};
use std::error::Error;
use std::path::PathBuf;

#[cfg(unix)]
#[test]
fn ipc_metadata_rejects_symlinks_owners_and_extra_permissions() {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("fk-ipc-{}-{unique}", std::process::id()));
    fs::create_dir(&directory).expect("create owned fixture");
    let socket = directory.join("agent.sock");
    let link = directory.join("link.sock");
    struct OwnedFixture(PathBuf, PathBuf, PathBuf);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.1);
            let _ = fs::remove_file(&self.2);
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _fixture = OwnedFixture(directory.clone(), socket.clone(), link.clone());
    let _listener = UnixListener::bind(&socket).expect("bind");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).expect("mode");
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).expect("mode");
    let metadata = fs::metadata(&directory).expect("metadata");
    let policy = SocketAccessPolicy {
        uid: metadata.uid(),
        gid: metadata.gid(),
        directory_mode: 0o750,
        socket_mode: 0o660,
    };
    validate_socket_access(&directory, &socket, policy).expect("safe exact metadata");
    assert!(matches!(
        validate_socket_access(
            &directory,
            &socket,
            SocketAccessPolicy {
                directory_mode: 0o777,
                ..policy
            }
        ),
        Err(SocketAccessError::UnsafePolicy {
            component: "directory",
            ..
        })
    ));
    assert!(matches!(
        validate_socket_access(
            &directory,
            &socket,
            SocketAccessPolicy {
                socket_mode: 0o666,
                ..policy
            }
        ),
        Err(SocketAccessError::UnsafePolicy {
            component: "socket",
            ..
        })
    ));
    assert!(matches!(
        validate_socket_access(
            &directory,
            &socket,
            SocketAccessPolicy {
                uid: policy.uid.wrapping_add(1),
                ..policy
            }
        ),
        Err(SocketAccessError::WrongOwner { .. })
    ));
    assert!(matches!(
        validate_socket_access(
            &directory,
            &socket,
            SocketAccessPolicy {
                gid: policy.gid.wrapping_add(1),
                ..policy
            }
        ),
        Err(SocketAccessError::WrongOwner { .. })
    ));
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).expect("mode");
    assert!(matches!(
        validate_socket_access(&directory, &socket, policy),
        Err(SocketAccessError::WrongMode { .. })
    ));
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).expect("restore");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).expect("mode");
    assert!(matches!(
        validate_socket_access(&directory, &socket, policy),
        Err(SocketAccessError::WrongMode { .. })
    ));
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).expect("restore");
    symlink(&socket, &link).expect("symlink");
    assert!(matches!(
        validate_socket_access(&directory, &link, policy),
        Err(SocketAccessError::WrongFileType { .. })
    ));
    assert!(matches!(
        validate_socket_access(&link, &socket, policy),
        Err(SocketAccessError::WrongFileType { .. })
    ));
    assert!(matches!(
        validate_socket_access(&directory, &directory, policy),
        Err(SocketAccessError::WrongFileType { .. })
    ));
    assert!(matches!(
        validate_socket_access(&directory, &directory.join("missing"), policy),
        Err(SocketAccessError::Io { .. })
    ));
}

#[test]
fn socket_policy_retains_exact_owner_and_modes() {
    let policy = SocketAccessPolicy {
        uid: 100,
        gid: 200,
        directory_mode: 0o750,
        socket_mode: 0o660,
    };
    assert_eq!(policy.uid, 100);
    assert_eq!(policy.gid, 200);
    assert_eq!(policy.directory_mode, 0o750);
    assert_eq!(policy.socket_mode, 0o660);
    assert_eq!(policy, policy.clone());
}

#[test]
fn metadata_errors_preserve_underlying_io_source() {
    let error = SocketAccessError::Io {
        path: PathBuf::from("ipc/socket"),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
    };
    assert!(error.to_string().contains("ipc/socket"));
    assert_eq!(error.source().expect("source").to_string(), "missing");
    let wrong = SocketAccessError::WrongMode {
        path: PathBuf::from("ipc/socket"),
        expected: 0o660,
        actual: 0o666,
    };
    assert!(wrong.source().is_none());
    assert!(matches!(
        wrong,
        SocketAccessError::WrongMode {
            expected: 0o660,
            actual: 0o666,
            ..
        }
    ));
}

#[test]
fn decoded_envelopes_validate_identity_before_consuming() {
    let now = Instant::now();
    let expected = launch(7, now + Duration::from_secs(1));
    let registry = AdmissionRegistry::new();
    registry.install(expected.clone()).expect("install");
    let mut envelope = Envelope::current();
    envelope.plugin_id = "worker".to_owned();
    envelope.generation = 7;
    for kind in [MessageKind::Request as i32, 999] {
        envelope.message_kind = kind;
        assert_eq!(
            registry.admit_envelope(&envelope, peer(), now),
            Err(AdmissionError::RegistrationRequired)
        );
    }
    envelope.message_kind = MessageKind::Registration as i32;
    envelope.generation = 0;
    assert_eq!(
        registry.admit_envelope(&envelope, peer(), now),
        Err(AdmissionError::InvalidRegistration)
    );
    envelope.generation = 7;
    envelope.plugin_id = "../worker".to_owned();
    assert_eq!(
        registry.admit_envelope(&envelope, peer(), now),
        Err(AdmissionError::InvalidRegistration)
    );
    envelope.plugin_id = "worker".to_owned();
    assert_eq!(
        registry.admit_envelope(&envelope, PeerCredentials { pid: 124, ..peer() }, now),
        Err(AdmissionError::ProcessMismatch)
    );
    assert_eq!(
        registry
            .admit_envelope(&envelope, peer(), now)
            .expect("admit")
            .generation,
        expected.generation
    );
    assert_eq!(
        registry.admit_envelope(&envelope, peer(), now),
        Err(AdmissionError::NoExpectation)
    );
}

#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn non_linux_credential_acquisition_fails_explicitly() {
    let (socket, _other) = std::os::unix::net::UnixStream::pair().expect("pair");
    assert_eq!(
        PeerCredentials::from_socket(&socket)
            .expect_err("unsupported")
            .kind(),
        std::io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_credential_acquisition_reads_connected_peer_pid() {
    let (socket, _other) = std::os::unix::net::UnixStream::pair().expect("pair");
    assert_eq!(
        PeerCredentials::from_socket(&socket)
            .expect("credentials")
            .pid,
        std::process::id()
    );
}
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
use std::time::Instant;

fn launch(value: u64, expires_at: Instant) -> LaunchExpectation {
    LaunchExpectation {
        plugin: PluginId::new("worker").expect("valid plugin"),
        generation: Generation::new(value).expect("nonzero"),
        process: ProcessIdentity::new(123, value).expect("valid process"),
        uid: 456,
        gid: 789,
        expires_at,
    }
}

fn peer() -> PeerCredentials {
    PeerCredentials {
        pid: 123,
        uid: 456,
        gid: 789,
    }
}

fn claim(expected: &LaunchExpectation) -> FirstMessage<'_> {
    FirstMessage::Registration(Registration {
        plugin: &expected.plugin,
        generation: expected.generation,
    })
}

#[test]
fn rejection_does_not_consume_but_success_and_expiry_do() {
    let now = Instant::now();
    let expected = launch(1, now + Duration::from_secs(1));
    let registry = AdmissionRegistry::new();
    registry.install(expected.clone()).expect("install");
    assert_eq!(
        registry.admit(FirstMessage::Other, peer(), now),
        Err(AdmissionError::RegistrationRequired)
    );
    let mismatches = [
        (
            PeerCredentials { pid: 124, ..peer() },
            AdmissionError::ProcessMismatch,
        ),
        (
            PeerCredentials { uid: 457, ..peer() },
            AdmissionError::UserMismatch,
        ),
        (
            PeerCredentials { gid: 790, ..peer() },
            AdmissionError::GroupMismatch,
        ),
    ];
    for (wrong, error) in mismatches {
        assert_eq!(registry.admit(claim(&expected), wrong, now), Err(error));
    }
    let unknown = PluginId::new("unknown").expect("valid");
    assert_eq!(
        registry.admit(
            FirstMessage::Registration(Registration {
                plugin: &unknown,
                generation: expected.generation
            }),
            peer(),
            now
        ),
        Err(AdmissionError::NoExpectation)
    );
    let admitted = registry
        .admit(claim(&expected), peer(), now)
        .expect("admit");
    assert_eq!(admitted.process, expected.process);
    assert_eq!(
        registry.admit(claim(&expected), peer(), now),
        Err(AdmissionError::NoExpectation)
    );
    let expired = launch(2, now);
    registry.install(expired.clone()).expect("install");
    assert_eq!(
        registry.admit(claim(&expired), peer(), now),
        Err(AdmissionError::ExpectationExpired)
    );
    assert_eq!(
        registry.admit(claim(&expired), peer(), now),
        Err(AdmissionError::NoExpectation)
    );
}

#[test]
fn replacements_fence_previously_decoded_claims() {
    let now = Instant::now();
    let old = launch(1, now + Duration::from_secs(1));
    let next = launch(2, old.expires_at);
    let registry = AdmissionRegistry::new();
    registry.install(old.clone()).expect("install");
    let decoded = claim(&old);
    registry.install(next.clone()).expect("replace");
    assert_eq!(
        registry.admit(decoded, peer(), now),
        Err(AdmissionError::GenerationMismatch)
    );
    for stale in [old, next.clone()] {
        assert_eq!(
            registry.install(stale.clone()),
            Err(AdmissionError::StaleExpectation {
                current: next.generation,
                proposed: stale.generation
            })
        );
    }
    assert_eq!(
        registry
            .admit(claim(&next), peer(), now)
            .expect("admit")
            .process
            .nonce(),
        2
    );
}

#[test]
fn concurrent_claims_have_one_winner() {
    let now = Instant::now();
    let expected = launch(1, now + Duration::from_secs(1));
    let registry = Arc::new(AdmissionRegistry::new());
    registry.install(expected.clone()).expect("install");
    let barrier = Arc::new(Barrier::new(8));
    let racers: Vec<_> = (0..8)
        .map(|_| {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            let expected = expected.clone();
            thread::spawn(move || {
                barrier.wait();
                registry.admit(claim(&expected), peer(), now)
            })
        })
        .collect();
    let outcomes: Vec<_> = racers
        .into_iter()
        .map(|racer| racer.join().expect("join"))
        .collect();
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| **result == Err(AdmissionError::NoExpectation))
            .count(),
        7
    );
}

#[test]
fn generations_are_nonzero_and_ordered() {
    assert_eq!(Generation::new(0), None);
    let first = Generation::new(1).expect("nonzero");
    let next = Generation::new(2).expect("nonzero");
    assert!(first < next);
    assert_eq!(Generation::new(u64::MAX).expect("maximum").get(), u64::MAX);
}

#[test]
fn process_identity_retains_owner_nonce_even_when_pid_is_reused() {
    assert_eq!(ProcessIdentity::new(0, 1), None);
    assert_eq!(ProcessIdentity::new(1, 0), None);
    let old = ProcessIdentity::new(123, 7).expect("valid identity");
    let replacement = ProcessIdentity::new(123, 8).expect("valid identity");
    assert_ne!(old, replacement);
    assert_eq!(old.pid(), 123);
    assert_eq!(old.nonce(), 7);
}

#[test]
fn registration_claims_and_launch_expectations_are_distinct() {
    let plugin = PluginId::new("worker").expect("valid plugin");
    let generation = Generation::new(3).expect("nonzero");
    let process = ProcessIdentity::new(123, 9).expect("valid process");
    let peer = PeerCredentials {
        pid: 123,
        uid: 456,
        gid: 789,
    };
    let expected = LaunchExpectation {
        plugin: plugin.clone(),
        generation,
        process,
        uid: peer.uid,
        gid: peer.gid,
        expires_at: Instant::now(),
    };
    let first = FirstMessage::Registration(Registration {
        plugin: &plugin,
        generation,
    });
    let FirstMessage::Registration(claim) = first else {
        panic!("registration");
    };
    assert_eq!(claim.plugin, &expected.plugin);
    assert_eq!(claim.generation, expected.generation);
    let admitted = AdmittedIdentity {
        plugin,
        generation,
        process,
    };
    assert_eq!(admitted.process, expected.process);
    assert!(matches!(FirstMessage::Other, FirstMessage::Other));
}
