//! Measured probe signing, complete evidence merging, and bounded fault helpers.

use faultkeep_acceptance::{
    evidence::{LabEvidenceBundle, LabTopology, SignedObservation, TrustBundle, sign_observation},
    report::{RecoveryBudgets, ReportVersion},
};
use faultkeep_agent::{
    admission::{
        AdmissionError, AdmissionRegistry, FirstMessage, Generation, LaunchExpectation,
        PeerCredentials, ProcessIdentity, Registration,
    },
    manifest::PluginId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

/// Measured result of the production admission-path expiration probe.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExpiredAssignmentProbe {
    /// Probe schema.
    pub schema_version: u16,
    /// Expired authorization was rejected with the exact typed reason.
    pub expired_rejected: bool,
    /// Rejected authorization was consumed and could not be replayed.
    pub replay_rejected: bool,
}

/// Exercises the production one-shot admission registry with an expired assignment.
///
/// # Errors
/// Returns an error if the production registry accepts the expired assignment or
/// leaves it available for replay.
pub fn probe_expired_assignment() -> Result<ExpiredAssignmentProbe, LabToolError> {
    let plugin =
        PluginId::new("acceptance-expired-assignment").map_err(|_| LabToolError::InvalidInput)?;
    let generation = Generation::new(1).ok_or(LabToolError::InvalidInput)?;
    let process = ProcessIdentity::new(1, 1).ok_or(LabToolError::InvalidInput)?;
    let now = std::time::Instant::now();
    let expires_at = now
        .checked_sub(std::time::Duration::from_millis(1))
        .ok_or(LabToolError::Clock)?;
    let registry = AdmissionRegistry::new();
    registry
        .install(LaunchExpectation {
            plugin: plugin.clone(),
            generation,
            process,
            uid: 1,
            gid: 1,
            expires_at,
        })
        .map_err(|_| LabToolError::InvalidInput)?;
    let registration = FirstMessage::Registration(Registration {
        plugin: &plugin,
        generation,
    });
    let peer = PeerCredentials {
        pid: 1,
        uid: 1,
        gid: 1,
    };
    let expired_rejected = matches!(
        registry.admit(registration, peer, now),
        Err(AdmissionError::ExpectationExpired)
    );
    let replay_rejected = matches!(
        registry.admit(registration, peer, now),
        Err(AdmissionError::NoExpectation)
    );
    if !expired_rejected || !replay_rejected {
        return Err(LabToolError::EvidenceRejected);
    }
    Ok(ExpiredAssignmentProbe {
        schema_version: 1,
        expired_rejected,
        replay_rejected,
    })
}

const MAX_JSON_BYTES: u64 = 1024 * 1024;
const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
const REQUIRED_FAILURES: [&str; 8] = [
    "failure-db-primary",
    "failure-network-partition",
    "failure-object-provider",
    "failure-secret-provider",
    "failure-router-restart",
    "failure-control-outage",
    "failure-controller-upgrade",
    "failure-stale-assignment",
];

/// Explicit external probe result accepted by `observe`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResult {
    /// Probe schema.
    pub schema_version: u32,
    /// Measured outcome, never inferred by the evidence tool.
    pub passed: bool,
    /// Measured elapsed time.
    pub elapsed_millis: u64,
    /// Optional measured recovery-point loss.
    pub rpo_millis: Option<u64>,
    /// Optional measured recovery time.
    pub rto_millis: Option<u64>,
    /// Optional endpoint withdrawal time.
    pub endpoint_withdrawal_millis: Option<u64>,
    /// Digest of non-secret probe output.
    pub artifact_digest: String,
}

impl ProbeResult {
    fn validate(&self) -> Result<(), LabToolError> {
        if self.schema_version != 1
            || self.elapsed_millis > 3_600_000
            || !valid_digest(&self.artifact_digest)
        {
            return Err(LabToolError::InvalidInput);
        }
        for value in [
            self.rpo_millis,
            self.rto_millis,
            self.endpoint_withdrawal_millis,
        ]
        .into_iter()
        .flatten()
        {
            if value > 3_600_000 {
                return Err(LabToolError::InvalidInput);
            }
        }
        Ok(())
    }
}

/// Signs exactly one supplied measured probe result.
pub fn observe(
    run_id: &str,
    case_id: &str,
    source: &str,
    key_id: &str,
    key_path: &Path,
    probe_path: &Path,
) -> Result<SignedObservation, LabToolError> {
    if !valid_identifier(run_id, 128)
        || !required_cases().contains(case_id)
        || !valid_identifier(source, 128)
        || !valid_identifier(key_id, 128)
    {
        return Err(LabToolError::InvalidInput);
    }
    let probe: ProbeResult = read_json(probe_path)?;
    probe.validate()?;
    let key = read_key(key_path)?;
    let observed_at_epoch = now_epoch()?;
    let mut observation = SignedObservation {
        case_id: case_id.to_owned(),
        source_id: source.to_owned(),
        observed_at_epoch,
        elapsed_millis: probe.elapsed_millis,
        rpo_millis: probe.rpo_millis,
        rto_millis: probe.rto_millis,
        endpoint_withdrawal_millis: probe.endpoint_withdrawal_millis,
        passed: probe.passed,
        artifact_digest: probe.artifact_digest,
        key_id: key_id.to_owned(),
        authentication: String::new(),
    };
    observation.authentication = sign_observation(&key, run_id, &observation);
    Ok(observation)
}

/// Merges and fully verifies a complete evidence directory before publication.
pub fn merge(
    run_id: String,
    started: u64,
    finished: u64,
    topology_path: &Path,
    inputs: &Path,
    trust_path: &Path,
    output: &Path,
) -> Result<LabEvidenceBundle, LabToolError> {
    if !valid_identifier(&run_id, 128)
        || started == 0
        || finished < started
        || !inputs.is_absolute()
        || !output.is_absolute()
    {
        return Err(LabToolError::InvalidInput);
    }
    let topology = translate_topology(read_json::<RawTopology>(topology_path)?)?;
    let mut paths = fs::read_dir(inputs)
        .map_err(LabToolError::Io)?
        .map(|entry| entry.map(|value| value.path()).map_err(LabToolError::Io))
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    if paths.len() != required_cases().len() {
        return Err(LabToolError::IncompleteEvidence);
    }
    let mut observations = Vec::with_capacity(paths.len());
    for path in paths {
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            return Err(LabToolError::InvalidInput);
        }
        observations.push(read_json::<SignedObservation>(&path)?);
    }
    let bundle = LabEvidenceBundle {
        version: ReportVersion { major: 1, minor: 0 },
        run_id,
        started_at_epoch: started,
        finished_at_epoch: finished,
        budgets: RecoveryBudgets::default(),
        topology,
        observations,
    };
    let trust: TrustBundle = read_json(trust_path)?;
    trust
        .verifier(3_600)
        .map_err(|_| LabToolError::EvidenceRejected)?
        .verify(&bundle, now_epoch()?)
        .map_err(|_| LabToolError::EvidenceRejected)?;
    write_new_json(output, &bundle)?;
    Ok(bundle)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTopology {
    schema: u32,
    r#box: String,
    box_version: String,
    network: String,
    nodes: Vec<RawNode>,
    workloads: BTreeSet<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    name: String,
    role: String,
    ip: String,
    memory: u64,
    cpus: u32,
}

fn translate_topology(raw: RawTopology) -> Result<LabTopology, LabToolError> {
    if raw.schema != 1
        || raw.r#box.is_empty()
        || raw.box_version.is_empty()
        || !valid_network_prefix(&raw.network)
        || raw.nodes.len() > 64
    {
        return Err(LabToolError::InvalidInput);
    }
    let mut controllers = Vec::new();
    let mut workers = Vec::new();
    let mut databases = Vec::new();
    let mut object_provider = None;
    let mut secret_provider = None;
    let mut router = None;
    let mut load_balancer = None;
    let mut observability_sink = None;
    let mut names = BTreeSet::new();
    for node in raw.nodes {
        if !valid_identifier(&node.name, 128)
            || !names.insert(node.name.clone())
            || node.ip.parse::<IpAddr>().is_err()
            || node.memory == 0
            || node.cpus == 0
        {
            return Err(LabToolError::InvalidInput);
        }
        match node.role.as_str() {
            "controller" => controllers.push(node.name),
            "worker" => workers.push(node.name),
            "database-primary" | "database-standby" => databases.push(node.name),
            "object-provider" => set_once(&mut object_provider, node.name)?,
            "secret-provider" => set_once(&mut secret_provider, node.name)?,
            "router" => set_once(&mut router, node.name)?,
            "load-balancer" => set_once(&mut load_balancer, node.name)?,
            "observability" => set_once(&mut observability_sink, node.name)?,
            _ => return Err(LabToolError::InvalidInput),
        }
    }
    let systemd_cgroup_v2_workers = workers.iter().cloned().collect();
    Ok(LabTopology {
        controllers,
        workers,
        systemd_cgroup_v2_workers,
        databases,
        object_provider: object_provider.ok_or(LabToolError::InvalidInput)?,
        secret_provider: secret_provider.ok_or(LabToolError::InvalidInput)?,
        router: router.ok_or(LabToolError::InvalidInput)?,
        load_balancer: load_balancer.ok_or(LabToolError::InvalidInput)?,
        observability_sink: observability_sink.ok_or(LabToolError::InvalidInput)?,
        workloads: raw.workloads,
    })
}

fn set_once(slot: &mut Option<String>, value: String) -> Result<(), LabToolError> {
    if slot.replace(value).is_some() {
        Err(LabToolError::InvalidInput)
    } else {
        Ok(())
    }
}

/// Produces a bounded PostgreSQL custom-format backup.
pub fn database_backup(database: &str, output: &Path) -> Result<(), LabToolError> {
    if !valid_database(database) || !output.is_absolute() {
        return Err(LabToolError::InvalidInput);
    }
    let mut child = Command::new("pg_dump")
        .args(["--format=custom", "--no-password", database])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(LabToolError::Io)?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or(LabToolError::Subprocess)?
        .take(MAX_BACKUP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(LabToolError::Io)?;
    if bytes.len() as u64 > MAX_BACKUP_BYTES {
        let _ = child.kill();
        return Err(LabToolError::Capacity);
    }
    if !child.wait().map_err(LabToolError::Io)?.success() || bytes.is_empty() {
        return Err(LabToolError::Subprocess);
    }
    write_new(output, &bytes)
}

/// Restores a bounded PostgreSQL custom-format backup.
pub fn database_restore(database: &str, input: &Path) -> Result<(), LabToolError> {
    if !valid_database(database) || !input.is_absolute() {
        return Err(LabToolError::InvalidInput);
    }
    let metadata = fs::symlink_metadata(input).map_err(LabToolError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > MAX_BACKUP_BYTES {
        return Err(LabToolError::InvalidInput);
    }
    let status = Command::new("pg_restore")
        .args([
            "--exit-on-error",
            "--clean",
            "--if-exists",
            "--no-password",
            "--dbname",
            database,
        ])
        .arg(input)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(LabToolError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(LabToolError::Subprocess)
    }
}

/// Applies then removes one bounded outbound firewall fault.
pub fn inject_network_partition(peer: IpAddr, duration_seconds: u64) -> Result<(), LabToolError> {
    if !(1..=60).contains(&duration_seconds) {
        return Err(LabToolError::InvalidInput);
    }
    let peer = peer.to_string();
    match command_status("iptables", &["-I", "OUTPUT", "-d", &peer, "-j", "DROP"]) {
        Ok(()) => {
            std::thread::sleep(std::time::Duration::from_secs(duration_seconds));
            command_status("iptables", &["-D", "OUTPUT", "-d", &peer, "-j", "DROP"])
        }
        Err(LabToolError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            let (prefix, next_hop) = ipv4_partition_route(&peer)?;
            command_status("ip", &["route", "add", &prefix, "via", &next_hop])?;
            std::thread::sleep(std::time::Duration::from_secs(duration_seconds));
            command_status("ip", &["route", "del", &prefix, "via", &next_hop])
        }
        Err(error) => Err(error),
    }
}

fn ipv4_partition_route(peer: &str) -> Result<(String, String), LabToolError> {
    let address = peer
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| LabToolError::InvalidInput)?;
    let [first, second, third, _] = address.octets();
    Ok((
        format!("{address}/32"),
        format!("{first}.{second}.{third}.254"),
    ))
}

fn command_status(program: &str, arguments: &[&str]) -> Result<(), LabToolError> {
    let status = Command::new(program)
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(LabToolError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(LabToolError::Subprocess)
    }
}
fn valid_database(value: &str) -> bool {
    valid_identifier(value, 63)
}
fn valid_network_prefix(value: &str) -> bool {
    let octets = value.split('.').collect::<Vec<_>>();
    octets.len() == 3 && octets.iter().all(|octet| octet.parse::<u8>().is_ok())
}
fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn required_cases() -> BTreeSet<String> {
    (1..=15)
        .map(|number| format!("criterion-{number:02}"))
        .chain(REQUIRED_FAILURES.map(str::to_owned))
        .collect()
}
fn now_epoch() -> Result<u64, LabToolError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| LabToolError::Clock)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, LabToolError> {
    let mut bytes = Vec::new();
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        io::stdin()
            .take(MAX_JSON_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(LabToolError::Io)?;
    } else {
        let metadata = fs::symlink_metadata(path).map_err(LabToolError::Io)?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_JSON_BYTES {
            return Err(LabToolError::InvalidInput);
        }
        File::open(path)
            .map_err(LabToolError::Io)?
            .take(MAX_JSON_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(LabToolError::Io)?;
    }
    if bytes.len() as u64 > MAX_JSON_BYTES {
        return Err(LabToolError::Capacity);
    }
    serde_json::from_slice(&bytes).map_err(|_| LabToolError::InvalidInput)
}

fn read_key(path: &Path) -> Result<[u8; 32], LabToolError> {
    let metadata = fs::symlink_metadata(path).map_err(LabToolError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() > 128 {
        return Err(LabToolError::InvalidInput);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(LabToolError::InvalidInput);
        }
    }
    let value = fs::read_to_string(path).map_err(LabToolError::Io)?;
    let value = value.trim();
    if value.len() != 64 {
        return Err(LabToolError::InvalidInput);
    }
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(output)
}
fn nibble(value: u8) -> Result<u8, LabToolError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(LabToolError::InvalidInput),
    }
}
fn write_new_json(path: &Path, value: &impl Serialize) -> Result<(), LabToolError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|_| LabToolError::InvalidInput)?;
    write_new(path, &bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), LabToolError> {
    if !path.is_absolute() {
        return Err(LabToolError::InvalidInput);
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(LabToolError::Io)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(LabToolError::Io)
}

/// Redacted evidence-tool failure.
#[derive(Debug)]
pub enum LabToolError {
    /// Input shape, path, or value is invalid.
    InvalidInput,
    /// Required observations are absent.
    IncompleteEvidence,
    /// Cryptographic or semantic evidence verification failed.
    EvidenceRejected,
    /// A hard memory, file, or cardinality bound was exceeded.
    Capacity,
    /// A required host command failed.
    Subprocess,
    /// Wall-clock time is invalid.
    Clock,
    /// An operating-system operation failed.
    Io(io::Error),
}
impl fmt::Display for LabToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "lab tool input rejected",
            Self::IncompleteEvidence => "lab evidence is incomplete",
            Self::EvidenceRejected => "lab evidence verification failed",
            Self::Capacity => "lab tool capacity exceeded",
            Self::Subprocess => "host operation failed",
            Self::Clock => "system clock is invalid",
            Self::Io(_) => "lab tool operating-system operation failed",
        })
    }
}
impl Error for LabToolError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ipv4_partition_route;

    #[test]
    fn partition_route_uses_reserved_address_in_peer_subnet() {
        assert_eq!(
            ipv4_partition_route("192.168.56.21").expect("IPv4 route"),
            ("192.168.56.21/32".to_owned(), "192.168.56.254".to_owned())
        );
        assert!(ipv4_partition_route("2001:db8::1").is_err());
    }
}
