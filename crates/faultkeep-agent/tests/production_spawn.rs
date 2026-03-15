//! Production-spawn policy tests.

use std::{collections::BTreeSet, ffi::OsString, num::NonZeroUsize, path::PathBuf};

use faultkeep_agent::{
    process::{ChildIdentity, SpawnSpec},
    production::{
        LinuxCapability, ManifestPrivileges, ProductionProcessSpawner, ProductionSpawnError,
        ProductionSpawnPolicy, TrustedLauncherSpawner,
    },
};

#[derive(Clone, Copy, Debug)]
struct UnusedLauncher;

impl TrustedLauncherSpawner for UnusedLauncher {
    async fn spawn_launcher(
        &self,
        _spec: SpawnSpec,
    ) -> Result<faultkeep_agent::process::SpawnedPlugin, faultkeep_agent::process::SpawnError> {
        panic!("validation tests never invoke the launcher")
    }
}

fn policy() -> ProductionSpawnPolicy {
    ProductionSpawnPolicy::deny_by_default(
        PathBuf::from("/not/consulted/by/early/validation"),
        PathBuf::from("/usr/libexec/faultkeep-launcher"),
        1_000,
    )
}

fn spec(path: &str) -> SpawnSpec {
    let mut spec = SpawnSpec::new(path);
    spec.identity = Some(ChildIdentity::new(1_000, 1_000).expect("non-root identity"));
    spec.output_capacity = NonZeroUsize::new(4_096).expect("non-zero output capacity");
    spec
}

#[test]
fn rejects_release_traversal_before_touching_disk() {
    let spawner =
        ProductionProcessSpawner::new(policy(), ManifestPrivileges::default(), UnusedLauncher);
    let error = spawner
        .prepare(spec("../outside"))
        .expect_err("parent traversal must be rejected");
    assert_eq!(error, ProductionSpawnError::InvalidPath);
}

#[test]
fn rejects_sensitive_environment_even_when_host_allowlists_name() {
    let mut policy = policy();
    policy
        .allowed_environment
        .insert(OsString::from("LD_PRELOAD"));
    let spawner =
        ProductionProcessSpawner::new(policy, ManifestPrivileges::default(), UnusedLauncher);
    let mut request = spec("program");
    request.environment.push((
        OsString::from("LD_PRELOAD"),
        OsString::from("/tmp/inject.so"),
    ));
    let error = spawner
        .prepare(request)
        .expect_err("loader injection variables must always be rejected");
    assert_eq!(error, ProductionSpawnError::InvalidEnvironment);
}

#[test]
fn capability_requires_host_and_manifest_agreement() {
    let manifest = ManifestPrivileges {
        supplementary_groups: Vec::new(),
        capabilities: BTreeSet::from([LinuxCapability::NetBindService]),
    };
    let spawner = ProductionProcessSpawner::new(policy(), manifest, UnusedLauncher);
    let error = spawner
        .prepare(spec("program"))
        .expect_err("manifest-only capability must be denied");
    assert_eq!(error, ProductionSpawnError::CapabilityDenied);
}

#[test]
fn root_identity_is_never_admitted() {
    let spawner =
        ProductionProcessSpawner::new(policy(), ManifestPrivileges::default(), UnusedLauncher);
    let mut request = SpawnSpec::new("program");
    request.identity = None;
    let error = spawner
        .prepare(request)
        .expect_err("implicit identity must be rejected");
    assert_eq!(error, ProductionSpawnError::MissingIdentity);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_launcher_applies_identity_environment_umask_and_capabilities() {
    use std::{
        future::Future,
        os::unix::fs::PermissionsExt,
        pin::pin,
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
    };

    use faultkeep_agent::{
        process::{ExitCause, ProcessScope, ProcessSpawner},
        production::{IsolatedProductionProcessSpawner, OwnedTrustedLauncherSpawner},
        resources::{NoopResourceIsolator, ResourceLimits, ScopeName},
    };
    use std::num::NonZeroU64;

    if !rustix::process::geteuid().is_root() {
        return;
    }

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _result = std::fs::remove_dir_all(&self.0);
        }
    }
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    fn block_on<F: Future>(future: F) -> F::Output {
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    let release = PathBuf::from(format!(
        "/root/faultkeep-production-test-{}",
        std::process::id()
    ));
    std::fs::create_dir(&release).expect("create secure release root");
    let _cleanup = Cleanup(release.clone());
    let shell = release.join("workload");
    std::fs::copy("/bin/sh", &shell).expect("copy test workload");
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755))
        .expect("make workload executable");
    let leaked_descriptor =
        std::fs::File::create(release.join("fd-leak-marker")).expect("create descriptor marker");
    rustix::io::fcntl_setfd(&leaked_descriptor, rustix::io::FdFlags::empty())
        .expect("make descriptor inheritable for the leak probe");

    let launcher = PathBuf::from(env!("CARGO_BIN_EXE_faultkeep-launcher"));
    let mut policy = ProductionSpawnPolicy::deny_by_default(&release, launcher, 0);
    policy.allowed_environment =
        BTreeSet::from([OsString::from("PATH"), OsString::from("VISIBLE")]);
    let process = ProductionProcessSpawner::new(
        policy,
        ManifestPrivileges::default(),
        OwnedTrustedLauncherSpawner,
    );
    let limits = ResourceLimits::new(
        NonZeroU64::new(64 * 1024 * 1024).expect("memory"),
        NonZeroU64::new(16).expect("tasks"),
        100,
        None,
    )
    .expect("resource limits");
    let spawner = IsolatedProductionProcessSpawner::new(
        process,
        NoopResourceIsolator,
        ScopeName::parse("faultkeep-plugin-launch-test.scope").expect("scope"),
        limits,
    );
    let mut request = spec("workload");
    request.identity = Some(ChildIdentity::new(65_534, 65_534).expect("nobody identity"));
    request.scope = ProcessScope::Leader;
    request.environment = vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("VISIBLE"), OsString::from("yes")),
    ];
    request.arguments = vec![
        OsString::from("-c"),
        OsString::from(
            "printf 'uid=%s\\ngid=%s\\ngroups=%s\\numask=%s\\nhome=%s\\nvisible=%s\\ncaps=%s\\nleaked=%s\\n' \"$(id -u)\" \"$(id -g)\" \"$(id -G)\" \"$(umask)\" \"${HOME-unset}\" \"$VISIBLE\" \"$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)\" \"$(readlink /proc/self/fd/* 2>/dev/null | grep -c fd-leak-marker || true)\"",
        ),
    ];

    let child = block_on(spawner.spawn(request)).expect("production launch");
    let report = child.exit.wait_blocking();
    assert_eq!(report.cause, ExitCause::Code(0));
    let stdout = String::from_utf8(report.stdout.bytes).expect("UTF-8 probe output");
    assert!(stdout.contains("uid=65534\n"));
    assert!(stdout.contains("gid=65534\n"));
    assert!(stdout.contains("groups=65534\n"));
    assert!(stdout.contains("umask=0027\n"));
    assert!(stdout.contains("home=unset\n"));
    assert!(stdout.contains("visible=yes\n"));
    assert!(stdout.contains("caps=0000000000000000\n"));
    assert!(stdout.contains("leaked=0\n"));
}
