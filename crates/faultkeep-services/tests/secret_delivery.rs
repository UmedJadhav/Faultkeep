//! Configuration and secret delivery boundaries.

use faultkeep_services::configuration::*;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
};

#[derive(Default)]
struct MemoryStore {
    values: BTreeMap<(u64, String), (Vec<u8>, FilePolicy)>,
}
impl GenerationStore for MemoryStore {
    fn write(
        &mut self,
        generation: u64,
        name: &str,
        value: &[u8],
        policy: FilePolicy,
    ) -> Result<(), ConfigError> {
        self.values
            .insert((generation, name.to_owned()), (value.to_vec(), policy));
        Ok(())
    }
    fn cleanup(&mut self, generation: u64) -> Result<(), ConfigError> {
        self.values.retain(|(item, _), _| *item != generation);
        Ok(())
    }
}

#[test]
fn immutable_configuration_digest_changes_with_content() {
    let mut first = BTreeMap::new();
    first.insert("public.conf".to_owned(), b"a".to_vec());
    let a = ConfigRevision::new(first.clone()).expect("config");
    first.insert("public.conf".to_owned(), b"b".to_vec());
    let b = ConfigRevision::new(first).expect("config");
    assert_ne!(a.digest, b.digest);
}

#[test]
fn scoped_delivery_preserves_exact_policy_rotates_and_cleans_generation() {
    let reference = SecretReference::new("database-password", "v1").expect("reference");
    let identity = WorkloadIdentity {
        project: "red".into(),
        service: "api".into(),
        placement: "p1".into(),
        generation: 7,
    };
    let mut provider = DevelopmentProvider::default();
    provider
        .insert("red", &reference, b"one".to_vec())
        .expect("insert");
    let (value, audit) = provider.fetch(&identity, &reference).expect("fetch");
    assert_eq!(format!("{value:?}"), "SecretValue([REDACTED])");
    assert!(audit.allowed);
    let mut store = MemoryStore::default();
    let policy = FilePolicy {
        uid: 1000,
        gid: 1000,
        mode: 0o400,
    };
    store
        .write(7, "password", value.expose(), policy)
        .expect("write");
    assert_eq!(
        store.values.get(&(7, "password".into())).expect("file").1,
        policy
    );
    let rotated = SecretReference::new("database-password", "v2").expect("reference");
    provider
        .insert("red", &rotated, b"two".to_vec())
        .expect("insert");
    let (value, _) = provider.fetch(&identity, &rotated).expect("rotate");
    store
        .write(8, "password", value.expose(), policy)
        .expect("write");
    store.cleanup(7).expect("cleanup");
    assert!(!store.values.keys().any(|(generation, _)| *generation == 7));
}

#[test]
fn missing_or_cross_project_reference_fails_closed_without_value_in_diagnostic() {
    let reference = SecretReference::new("token", "v1").expect("reference");
    let identity = WorkloadIdentity {
        project: "other".into(),
        service: "api".into(),
        placement: "p1".into(),
        generation: 1,
    };
    let mut provider = DevelopmentProvider::default();
    provider
        .insert("red", &reference, b"never-print".to_vec())
        .expect("insert");
    let error = provider.fetch(&identity, &reference).expect_err("denied");
    assert_eq!(error.to_string(), "required secret is unavailable");
    assert!(!error.to_string().contains("never-print"));
}

struct ProviderTransport {
    expected: WorkloadIdentity,
}
impl ExternalSecretTransport for ProviderTransport {
    fn exchange(&mut self, request: ExternalSecretRequest) -> Result<Vec<u8>, ConfigError> {
        if request.identity != self.expected {
            return Err(ConfigError::MissingSecret);
        }
        assert_eq!(request.reference.version, "release-9");
        Ok(b"external".to_vec())
    }
}
#[test]
fn production_provider_shaped_adapter_passes_authenticated_identity_and_bounds_output() {
    let identity = WorkloadIdentity {
        project: "red".into(),
        service: "api".into(),
        placement: "p9".into(),
        generation: 9,
    };
    let mut provider = ExternalProvider::new(ProviderTransport {
        expected: identity.clone(),
    });
    let reference = SecretReference::new("signing-key", "release-9").expect("reference");
    let (value, audit) = provider.fetch(&identity, &reference).expect("provider");
    assert_eq!(value.expose(), b"external");
    assert_eq!(audit.reference, "signing-key");
    let mut confused = identity.clone();
    confused.project = "blue".into();
    assert!(matches!(
        provider.fetch(&confused, &reference),
        Err(ConfigError::MissingSecret)
    ));
}

#[cfg(unix)]
#[test]
fn filesystem_delivery_applies_exact_mode_and_owner_then_removes_generation() {
    let root = std::env::temp_dir().join(format!("faultkeep-secret-test-{}", std::process::id()));
    fs::create_dir_all(&root).expect("test root");
    let owner = fs::metadata(&root).expect("metadata");
    let policy = FilePolicy {
        uid: owner.uid(),
        gid: owner.gid(),
        mode: 0o400,
    };
    let mut store = FileGenerationStore::new(&root);
    store.write(11, "token", b"value", policy).expect("write");
    let metadata = fs::metadata(root.join("11/token")).expect("file metadata");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o400);
    assert_eq!((metadata.uid(), metadata.gid()), (policy.uid, policy.gid));
    store.cleanup(11).expect("cleanup");
    assert!(!root.join("11").exists());
    fs::remove_dir(&root).expect("remove test root");
}

#[test]
fn three_replica_rotation_keeps_old_until_atomic_convergence_and_never_exposes_plaintext() {
    let old = SecretReference::new("database-password", "v1").expect("old reference");
    let new = SecretReference::new("database-password", "v2").expect("new reference");
    let mut provider = DevelopmentProvider::default();
    provider
        .insert("red", &old, b"old-plaintext".to_vec())
        .expect("old value");
    provider
        .insert("red", &new, b"new-plaintext".to_vec())
        .expect("new value");
    let desired = DesiredConfiguration::new(
        digest_bytes(b"public"),
        BTreeMap::from([("password".into(), new.clone())]),
    )
    .expect("desired state");
    assert!(!format!("{desired:?}").contains("new-plaintext"));

    let replicas = ["replica-1", "replica-2", "replica-3"];
    let mut stores: BTreeMap<&str, MemoryStore> = replicas
        .iter()
        .map(|replica| (*replica, MemoryStore::default()))
        .collect();
    let policy = FilePolicy {
        uid: 1000,
        gid: 1000,
        mode: 0o400,
    };
    for replica in replicas {
        let identity = WorkloadIdentity {
            project: "red".into(),
            service: "api".into(),
            placement: replica.into(),
            generation: 1,
        };
        let (value, audit) = provider.fetch(&identity, &old).expect("old fetch");
        assert!(!format!("{audit:?}").contains("old-plaintext"));
        stores
            .get_mut(replica)
            .expect("store")
            .write(1, "password", value.expose(), policy)
            .expect("old delivery");
    }

    let mut rotation =
        RotationCoordinator::new(2, replicas.iter().map(|replica| (*replica).to_owned()))
            .expect("rotation");
    for replica in replicas {
        let identity = WorkloadIdentity {
            project: "red".into(),
            service: "api".into(),
            placement: replica.into(),
            generation: 2,
        };
        let (value, audit) = provider.fetch(&identity, &new).expect("new fetch");
        assert!(!format!("{value:?}{audit:?}").contains("new-plaintext"));
        let store = stores.get_mut(replica).expect("store");
        store
            .write(2, "password", value.expose(), policy)
            .expect("atomic replacement delivery");
        rotation.record_delivered(replica, 2).expect("acknowledge");
        if !rotation.is_converged() {
            assert!(store.values.contains_key(&(1, "password".into())));
            assert!(!rotation.cleanup_old(store, 1).expect("defer cleanup"));
        }
    }
    assert!(rotation.is_converged());
    for store in stores.values_mut() {
        assert!(rotation.cleanup_old(store, 1).expect("cleanup old"));
        assert!(!store.values.contains_key(&(1, "password".into())));
        assert_eq!(
            store.values.get(&(2, "password".into())).expect("new").0,
            b"new-plaintext"
        );
    }
}
