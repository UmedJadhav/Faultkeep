//! Linux peer-credential and one-shot admission integration tests.

#![cfg(target_os = "linux")]

use faultkeep_agent::admission::{
    AdmissionError, AdmissionRegistry, FirstMessage, Generation, LaunchExpectation,
    PeerCredentials, ProcessIdentity, Registration, SocketAccessError, SocketAccessPolicy,
    validate_socket_access,
};
use faultkeep_agent::manifest::PluginId;
use faultkeep_agent::protocol::{Envelope, MessageKind};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn plugin(value: &str) -> PluginId {
    PluginId::new(value).expect("test plugin ID is valid")
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("test generation is non-zero")
}

fn process(pid: u32, nonce: u64) -> ProcessIdentity {
    ProcessIdentity::new(pid, nonce).expect("test process identity is valid")
}

fn expectation(
    plugin: PluginId,
    generation: Generation,
    peer: PeerCredentials,
    nonce: u64,
    expires_at: Instant,
) -> LaunchExpectation {
    LaunchExpectation {
        plugin,
        generation,
        process: process(peer.pid, nonce),
        uid: peer.uid,
        gid: peer.gid,
        expires_at,
    }
}

fn registration(plugin: &PluginId, generation: Generation) -> FirstMessage<'_> {
    FirstMessage::Registration(Registration { plugin, generation })
}

#[test]
fn first_message_must_be_registration() {
    let registry = AdmissionRegistry::new();
    let result = registry.admit(
        FirstMessage::Other,
        PeerCredentials {
            pid: 1,
            uid: 2,
            gid: 3,
        },
        Instant::now(),
    );

    assert_eq!(result, Err(AdmissionError::RegistrationRequired));
}

#[test]
fn decoded_registration_envelope_is_bound_to_kernel_credentials() {
    let now = Instant::now();
    let id = plugin("worker");
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let registry = AdmissionRegistry::new();
    registry
        .install(expectation(
            id.clone(),
            generation(7),
            peer,
            11,
            now + Duration::from_secs(1),
        ))
        .expect("expectation installs");
    let mut envelope = Envelope::current();
    envelope.plugin_id = id.to_string();
    envelope.generation = 7;
    envelope.message_kind = MessageKind::Registration as i32;

    let admitted = registry
        .admit_envelope(&envelope, peer, now)
        .expect("current launch registration is admitted");
    assert_eq!(admitted.plugin, id);
    assert_eq!(admitted.generation, generation(7));
}

#[test]
fn malformed_or_non_registration_envelope_is_rejected() {
    let registry = AdmissionRegistry::new();
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let mut envelope = Envelope::current();
    envelope.plugin_id = "worker".to_owned();
    envelope.generation = 1;
    envelope.message_kind = MessageKind::Request as i32;
    assert_eq!(
        registry.admit_envelope(&envelope, peer, Instant::now()),
        Err(AdmissionError::RegistrationRequired)
    );

    envelope.message_kind = MessageKind::Registration as i32;
    envelope.generation = 0;
    assert_eq!(
        registry.admit_envelope(&envelope, peer, Instant::now()),
        Err(AdmissionError::InvalidRegistration)
    );
}

#[test]
fn wrong_kernel_credentials_and_plugin_are_rejected_without_consuming() {
    let now = Instant::now();
    let expected_plugin = plugin("worker");
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let registry = AdmissionRegistry::new();
    registry
        .install(expectation(
            expected_plugin.clone(),
            generation(7),
            peer,
            11,
            now + Duration::from_secs(1),
        ))
        .expect("expectation installs");

    let wrong_plugin = plugin("impostor");
    assert_eq!(
        registry.admit(registration(&wrong_plugin, generation(7)), peer, now),
        Err(AdmissionError::NoExpectation)
    );
    assert_eq!(
        registry.admit(
            registration(&expected_plugin, generation(7)),
            PeerCredentials { pid: 102, ..peer },
            now,
        ),
        Err(AdmissionError::ProcessMismatch)
    );
    assert_eq!(
        registry.admit(
            registration(&expected_plugin, generation(7)),
            PeerCredentials { uid: 203, ..peer },
            now,
        ),
        Err(AdmissionError::UserMismatch)
    );
    assert_eq!(
        registry.admit(
            registration(&expected_plugin, generation(7)),
            PeerCredentials { gid: 304, ..peer },
            now,
        ),
        Err(AdmissionError::GroupMismatch)
    );

    let admitted = registry
        .admit(registration(&expected_plugin, generation(7)), peer, now)
        .expect("matching kernel credentials are admitted");
    assert_eq!(admitted.plugin, expected_plugin);
    assert_eq!(admitted.process.nonce(), 11);
}

#[test]
fn timeout_and_successful_admission_prevent_replay() {
    let now = Instant::now();
    let id = plugin("worker");
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let registry = AdmissionRegistry::new();
    registry
        .install(expectation(id.clone(), generation(1), peer, 1, now))
        .expect("expectation installs");
    assert_eq!(
        registry.admit(registration(&id, generation(1)), peer, now),
        Err(AdmissionError::ExpectationExpired)
    );
    assert_eq!(
        registry.admit(registration(&id, generation(1)), peer, now),
        Err(AdmissionError::NoExpectation)
    );

    registry
        .install(expectation(
            id.clone(),
            generation(2),
            peer,
            2,
            now + Duration::from_secs(1),
        ))
        .expect("replacement expectation installs");
    registry
        .admit(registration(&id, generation(2)), peer, now)
        .expect("first registration succeeds");
    assert_eq!(
        registry.admit(registration(&id, generation(2)), peer, now),
        Err(AdmissionError::NoExpectation)
    );
}

#[test]
fn racing_connections_consume_one_expectation_once() {
    const RACERS: usize = 16;
    let now = Instant::now();
    let id = plugin("worker");
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let registry = Arc::new(AdmissionRegistry::new());
    registry
        .install(expectation(
            id.clone(),
            generation(1),
            peer,
            1,
            now + Duration::from_secs(1),
        ))
        .expect("expectation installs");
    let barrier = Arc::new(Barrier::new(RACERS));
    let threads = (0..RACERS)
        .map(|_| {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            let id = id.clone();
            thread::spawn(move || {
                barrier.wait();
                registry.admit(registration(&id, generation(1)), peer, now)
            })
        })
        .collect::<Vec<_>>();

    let results = threads
        .into_iter()
        .map(|thread| thread.join().expect("racer does not panic"))
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(AdmissionError::NoExpectation))
            .count(),
        RACERS - 1
    );
}

#[test]
fn replacement_rejects_old_generation_and_stale_expectations() {
    let now = Instant::now();
    let id = plugin("worker");
    let peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let registry = AdmissionRegistry::new();
    registry
        .install(expectation(
            id.clone(),
            generation(4),
            peer,
            4,
            now + Duration::from_secs(1),
        ))
        .expect("expectation installs");
    registry
        .install(expectation(
            id.clone(),
            generation(5),
            peer,
            5,
            now + Duration::from_secs(1),
        ))
        .expect("new generation replaces old generation");

    assert_eq!(
        registry.admit(registration(&id, generation(4)), peer, now),
        Err(AdmissionError::GenerationMismatch)
    );
    assert_eq!(
        registry.install(expectation(
            id.clone(),
            generation(4),
            peer,
            44,
            now + Duration::from_secs(1),
        )),
        Err(AdmissionError::StaleExpectation {
            current: generation(5),
            proposed: generation(4),
        })
    );
    let admitted = registry
        .admit(registration(&id, generation(5)), peer, now)
        .expect("current generation remains admissible");
    assert_eq!(admitted.process.nonce(), 5);
}

#[test]
fn expectation_change_during_registration_uses_current_generation() {
    let now = Instant::now();
    let id = plugin("worker");
    let old_peer = PeerCredentials {
        pid: 101,
        uid: 202,
        gid: 303,
    };
    let new_peer = PeerCredentials {
        pid: 102,
        uid: 202,
        gid: 303,
    };
    let registry = AdmissionRegistry::new();
    registry
        .install(expectation(
            id.clone(),
            generation(1),
            old_peer,
            1,
            now + Duration::from_secs(1),
        ))
        .expect("old expectation installs");

    let decoded_old_registration = registration(&id, generation(1));
    registry
        .install(expectation(
            id.clone(),
            generation(2),
            new_peer,
            2,
            now + Duration::from_secs(1),
        ))
        .expect("new expectation wins before admission");

    assert_eq!(
        registry.admit(decoded_old_registration, old_peer, now),
        Err(AdmissionError::GenerationMismatch)
    );
    let admitted = registry
        .admit(registration(&id, generation(2)), new_peer, now)
        .expect("replacement expectation was not consumed");
    assert_eq!(admitted.generation, generation(2));
}

#[test]
fn kernel_peer_credentials_are_read_from_connected_socket() {
    let fixture = SocketFixture::new();
    let listener = UnixListener::bind(&fixture.socket).expect("bind test socket");
    let client = UnixStream::connect(&fixture.socket).expect("connect test socket");
    let (server, _) = listener.accept().expect("accept test socket");

    let credentials = PeerCredentials::from_socket(&server).expect("read peer credentials");
    assert_eq!(credentials.pid, std::process::id());
    let client_metadata = fs::metadata("/proc/self").expect("read process metadata");
    assert_eq!(credentials.uid, client_metadata.uid());
    assert_eq!(credentials.gid, client_metadata.gid());
    drop(client);
}

#[test]
fn unsafe_directory_and_socket_permissions_are_rejected() {
    let fixture = SocketFixture::new();
    let listener = UnixListener::bind(&fixture.socket).expect("bind test socket");
    let metadata = fs::metadata(&fixture.directory).expect("read directory metadata");
    let policy = SocketAccessPolicy {
        uid: metadata.uid(),
        gid: metadata.gid(),
        directory_mode: 0o750,
        socket_mode: 0o660,
    };
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o777))
        .expect("change directory mode");
    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o660))
        .expect("set socket mode");
    assert!(matches!(
        validate_socket_access(&fixture.directory, &fixture.socket, policy),
        Err(SocketAccessError::WrongMode { .. })
    ));
    assert!(matches!(
        validate_socket_access(
            &fixture.directory,
            &fixture.socket,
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

    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o750))
        .expect("set directory mode");
    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o666))
        .expect("change socket mode");
    assert!(matches!(
        validate_socket_access(&fixture.directory, &fixture.socket, policy),
        Err(SocketAccessError::WrongMode { .. })
    ));
    assert!(matches!(
        validate_socket_access(
            &fixture.directory,
            &fixture.socket,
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

    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o660))
        .expect("restore socket mode");
    validate_socket_access(&fixture.directory, &fixture.socket, policy)
        .expect("explicit safe access is accepted");
    drop(listener);
}

struct SocketFixture {
    directory: PathBuf,
    socket: PathBuf,
}

impl SocketFixture {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock follows Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "faultkeep-peer-admission-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&directory).expect("create test directory");
        let socket = directory.join("agent.sock");
        Self { directory, socket }
    }
}

impl Drop for SocketFixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir(&self.directory);
    }
}
