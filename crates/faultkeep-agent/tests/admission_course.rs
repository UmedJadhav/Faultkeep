//! Portable tests for local launch identity contracts.

use faultkeep_agent::admission::{
    AdmittedIdentity, FirstMessage, Generation, LaunchExpectation, PeerCredentials,
    ProcessIdentity, Registration,
};
use faultkeep_agent::manifest::PluginId;
use std::time::Instant;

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
