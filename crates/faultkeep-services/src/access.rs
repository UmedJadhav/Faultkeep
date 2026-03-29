//! Project isolation, short-lived identity, transactional quota, and tamper evidence.

use crate::configuration::{ContentDigest, digest_bytes};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    num::NonZeroU64,
};

/// Project ownership boundary.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProjectId(pub String);
/// Authenticated OIDC subject.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SubjectId(pub String);
/// Correlation identity attached to one API request.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestId(pub String);

/// Platform role.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    /// May administer all projects.
    PlatformAdmin,
    /// May administer its project.
    ProjectAdmin,
    /// May mutate workloads in its project.
    Deployer,
    /// May read project resources.
    Viewer,
    /// Machine identity restricted to assigned node actions.
    Node,
}
/// Server-side action checked for every request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Read one resource.
    Get,
    /// Read a filtered collection.
    List,
    /// Open a filtered watch.
    Watch,
    /// Create or change desired state.
    Mutate,
    /// Delete desired state.
    Delete,
    /// Act as an enrolled node.
    NodeReport,
}

/// Validated short-lived authentication claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claims {
    /// OIDC issuer.
    pub issuer: String,
    /// OIDC audience.
    pub audience: String,
    /// Subject identity.
    pub subject: SubjectId,
    /// Expiration epoch seconds.
    pub expires_at: u64,
    /// Identity version used to revoke deleted subjects.
    pub identity_version: u64,
    /// Global roles asserted by the verified provider mapping.
    pub global_roles: BTreeSet<Role>,
    /// Scoped project roles.
    pub roles: BTreeMap<ProjectId, BTreeSet<Role>>,
    /// Optional enrolled node identity.
    pub node_id: Option<String>,
}

/// Company OIDC integration boundary. Implementations verify signature, issuer,
/// audience, and parse only mapped roles into [`Claims`].
pub trait OidcVerifier {
    /// Verifies one encoded short-lived operator token.
    fn verify(&mut self, token: &str, now_epoch: u64) -> Result<Claims, AccessError>;
}

/// Server-side authorization database.
pub struct Authorizer {
    issuer: String,
    audience: String,
    identities: BTreeMap<SubjectId, u64>,
}
impl Authorizer {
    /// Creates an issuer/audience-bound authorizer.
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            identities: BTreeMap::new(),
        }
    }
    /// Registers or rotates an identity version.
    pub fn register(&mut self, subject: SubjectId, version: u64) {
        self.identities.insert(subject, version);
    }
    /// Revokes a deleted identity immediately.
    pub fn delete(&mut self, subject: &SubjectId) {
        self.identities.remove(subject);
    }
    /// Authenticates and authorizes one API action against its target project.
    /// # Errors
    /// Rejects wrong issuer/audience, expired or deleted identities, and insufficient scope.
    pub fn authorize(
        &self,
        claims: &Claims,
        project: &ProjectId,
        action: Action,
        now_epoch: u64,
    ) -> Result<(), AccessError> {
        if claims.issuer != self.issuer || claims.audience != self.audience {
            return Err(AccessError::InvalidToken);
        }
        if claims.expires_at <= now_epoch {
            return Err(AccessError::ExpiredToken);
        }
        if self.identities.get(&claims.subject) != Some(&claims.identity_version) {
            return Err(AccessError::DeletedIdentity);
        }
        if claims.global_roles.contains(&Role::PlatformAdmin) {
            return Ok(());
        }
        let roles = claims.roles.get(project).ok_or(AccessError::Denied)?;
        let permitted = roles.iter().any(|role| match (role, action) {
            (Role::PlatformAdmin, _) | (Role::ProjectAdmin, _) => true,
            (Role::Deployer, Action::Get | Action::List | Action::Watch | Action::Mutate) => true,
            (Role::Viewer, Action::Get | Action::List | Action::Watch) => true,
            (Role::Node, Action::NodeReport) => claims.node_id.is_some(),
            _ => false,
        });
        if permitted {
            Ok(())
        } else {
            Err(AccessError::Denied)
        }
    }

    /// Verifies an OIDC token and authorizes one action in a single server-side boundary.
    ///
    /// # Errors
    /// Returns verifier, token-lifetime, revocation, or role failures.
    pub fn authenticate_and_authorize(
        &self,
        verifier: &mut impl OidcVerifier,
        token: &str,
        project: &ProjectId,
        action: Action,
        now_epoch: u64,
    ) -> Result<Claims, AccessError> {
        let claims = verifier.verify(token, now_epoch)?;
        self.authorize(&claims, project, action, now_epoch)?;
        Ok(claims)
    }
    /// Filters list/watch rows before they leave the server.
    #[must_use]
    pub fn filter<'a, T>(
        &self,
        claims: &Claims,
        rows: impl IntoIterator<Item = (&'a ProjectId, T)>,
        action: Action,
        now: u64,
    ) -> Vec<T> {
        rows.into_iter()
            .filter_map(|(project, row)| {
                self.authorize(claims, project, action, now)
                    .ok()
                    .map(|()| row)
            })
            .collect()
    }
}

/// Integer requested resources reserved with a desired-state transaction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaUsage {
    /// Desired replicas.
    pub replicas: u64,
    /// Requested CPU units.
    pub cpu_units: u64,
    /// Requested memory bytes.
    pub memory_bytes: u64,
    /// Service count.
    pub services: u64,
    /// Named ports.
    pub ports: u64,
    /// Active rollouts.
    pub rollouts: u64,
    /// Artifact/cache bytes.
    pub artifact_bytes: u64,
}
impl QuotaUsage {
    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            replicas: self.replicas.checked_add(other.replicas)?,
            cpu_units: self.cpu_units.checked_add(other.cpu_units)?,
            memory_bytes: self.memory_bytes.checked_add(other.memory_bytes)?,
            services: self.services.checked_add(other.services)?,
            ports: self.ports.checked_add(other.ports)?,
            rollouts: self.rollouts.checked_add(other.rollouts)?,
            artifact_bytes: self.artifact_bytes.checked_add(other.artifact_bytes)?,
        })
    }
    fn fits(self, limit: Self) -> bool {
        self.replicas <= limit.replicas
            && self.cpu_units <= limit.cpu_units
            && self.memory_bytes <= limit.memory_bytes
            && self.services <= limit.services
            && self.ports <= limit.ports
            && self.rollouts <= limit.rollouts
            && self.artifact_bytes <= limit.artifact_bytes
    }
}
/// Transaction token coupled to a desired state version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuotaReservation {
    project: ProjectId,
    request: RequestId,
    desired_version: NonZeroU64,
    amount: QuotaUsage,
}
/// Serialized quota ledger. A durable repository should commit this with desired state.
#[derive(Clone, Default)]
pub struct QuotaLedger {
    limits: BTreeMap<ProjectId, QuotaUsage>,
    used: BTreeMap<ProjectId, QuotaUsage>,
    pending: BTreeMap<(ProjectId, RequestId), QuotaReservation>,
}
impl QuotaLedger {
    /// Sets project limits.
    pub fn set_limit(&mut self, project: ProjectId, limit: QuotaUsage) {
        self.limits.insert(project, limit);
    }
    /// Returns currently reserved and committed usage for a project.
    #[must_use]
    pub fn used_for(&self, project: &ProjectId) -> QuotaUsage {
        self.used.get(project).copied().unwrap_or_default()
    }
    /// Atomically checks and reserves quota, deduplicated by project/request.
    /// # Errors
    /// Rejects over-quota, arithmetic failure, missing project, or conflicting replay.
    pub fn reserve(
        &mut self,
        project: ProjectId,
        request: RequestId,
        desired_version: NonZeroU64,
        amount: QuotaUsage,
    ) -> Result<QuotaReservation, AccessError> {
        let key = (project.clone(), request.clone());
        if let Some(existing) = self.pending.get(&key) {
            if existing.amount == amount && existing.desired_version == desired_version {
                return Ok(existing.clone());
            }
            return Err(AccessError::ReservationConflict);
        }
        let limit = *self
            .limits
            .get(&project)
            .ok_or(AccessError::UnknownProject)?;
        let next = self
            .used
            .get(&project)
            .copied()
            .unwrap_or_default()
            .checked_add(amount)
            .ok_or(AccessError::QuotaExceeded)?;
        if !next.fits(limit) {
            return Err(AccessError::QuotaExceeded);
        }
        let reservation = QuotaReservation {
            project: project.clone(),
            request,
            desired_version,
            amount,
        };
        self.used.insert(project.clone(), next);
        self.pending.insert(key, reservation.clone());
        Ok(reservation)
    }
    /// Commits a reservation after the desired-state transaction succeeds.
    /// # Errors
    /// Rejects stale or unknown reservations.
    pub fn commit(&mut self, reservation: &QuotaReservation) -> Result<(), AccessError> {
        let key = (reservation.project.clone(), reservation.request.clone());
        if self.pending.remove(&key).as_ref() != Some(reservation) {
            return Err(AccessError::ReservationConflict);
        }
        Ok(())
    }
    /// Rolls back a failed desired-state transaction.
    /// # Errors
    /// Rejects an unknown reservation or arithmetic inconsistency.
    pub fn rollback(&mut self, reservation: &QuotaReservation) -> Result<(), AccessError> {
        let key = (reservation.project.clone(), reservation.request.clone());
        if self.pending.remove(&key).as_ref() != Some(reservation) {
            return Err(AccessError::ReservationConflict);
        }
        let used = self
            .used
            .get_mut(&reservation.project)
            .ok_or(AccessError::ReservationConflict)?;
        *used = sub_usage(*used, reservation.amount)?;
        Ok(())
    }

    /// Releases quota after a deletion or scale-down transaction commits.
    ///
    /// The repository must invoke this in the same serialized commit boundary as
    /// the desired-state version change. Checked subtraction fences duplicate or
    /// stale release attempts instead of silently underflowing usage.
    ///
    /// # Errors
    /// Rejects an unknown project or a release larger than committed usage.
    pub fn release_committed(
        &mut self,
        project: &ProjectId,
        amount: QuotaUsage,
    ) -> Result<(), AccessError> {
        let used = self
            .used
            .get_mut(project)
            .ok_or(AccessError::UnknownProject)?;
        *used = sub_usage(*used, amount)?;
        Ok(())
    }
}
fn sub_usage(a: QuotaUsage, b: QuotaUsage) -> Result<QuotaUsage, AccessError> {
    Ok(QuotaUsage {
        replicas: a
            .replicas
            .checked_sub(b.replicas)
            .ok_or(AccessError::ReservationConflict)?,
        cpu_units: a
            .cpu_units
            .checked_sub(b.cpu_units)
            .ok_or(AccessError::ReservationConflict)?,
        memory_bytes: a
            .memory_bytes
            .checked_sub(b.memory_bytes)
            .ok_or(AccessError::ReservationConflict)?,
        services: a
            .services
            .checked_sub(b.services)
            .ok_or(AccessError::ReservationConflict)?,
        ports: a
            .ports
            .checked_sub(b.ports)
            .ok_or(AccessError::ReservationConflict)?,
        rollouts: a
            .rollouts
            .checked_sub(b.rollouts)
            .ok_or(AccessError::ReservationConflict)?,
        artifact_bytes: a
            .artifact_bytes
            .checked_sub(b.artifact_bytes)
            .ok_or(AccessError::ReservationConflict)?,
    })
}

/// Authorization decision stored in the audit chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Server authorized the action.
    Allowed,
    /// Server rejected the action.
    Denied,
}
/// Secret-free audit input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    /// Actor identity.
    pub actor: SubjectId,
    /// Action name.
    pub action: String,
    /// Resource identity, never a resource body.
    pub resource: String,
    /// Prior resource version.
    pub old_version: Option<u64>,
    /// Resulting resource version.
    pub new_version: Option<u64>,
    /// Authorization decision.
    pub decision: Decision,
    /// Request correlation.
    pub request: RequestId,
    /// Timestamp supplied by the trusted server clock.
    pub timestamp_epoch: u64,
}
/// Hash-chained audit record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// Sequence number.
    pub sequence: u64,
    /// Previous record hash.
    pub previous: ContentDigest,
    /// Current record hash.
    pub hash: ContentDigest,
    /// Secret-free event.
    pub event: AuditEvent,
}
/// Export destination contract.
pub trait AuditSink {
    /// Exports an immutable record in sequence order.
    fn export(&mut self, record: &AuditRecord) -> Result<(), AccessError>;
}
/// Restricted append-only audit chain.
pub struct AuditChain<S> {
    records: Vec<AuditRecord>,
    sink: S,
    max_records: usize,
}
impl<S: AuditSink> AuditChain<S> {
    /// Creates a bounded chain and export sink.
    /// # Errors
    /// Rejects a zero bound.
    pub fn new(sink: S, max_records: usize) -> Result<Self, AccessError> {
        if max_records == 0 {
            return Err(AccessError::AuditFull);
        }
        Ok(Self {
            records: Vec::with_capacity(max_records),
            sink,
            max_records,
        })
    }

    /// Restores a persisted chain after controller failover and verifies every link.
    ///
    /// Existing records are not re-exported; subsequent appends continue the
    /// recovered sequence and use the supplied active sink.
    ///
    /// # Errors
    /// Rejects a zero or undersized bound and any invalid persisted chain.
    pub fn recover(
        sink: S,
        max_records: usize,
        records: Vec<AuditRecord>,
    ) -> Result<Self, AccessError> {
        if max_records == 0 || records.len() > max_records {
            return Err(AccessError::AuditFull);
        }
        let chain = Self {
            records,
            sink,
            max_records,
        };
        if !chain.verify() {
            return Err(AccessError::AuditRejected);
        }
        Ok(chain)
    }

    /// Returns immutable records for durable storage or export reconciliation.
    #[must_use]
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }
    /// Appends and exports a redacted event.
    /// # Errors
    /// Rejects secret-shaped fields, capacity overflow, or sink failure.
    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AccessError> {
        if self.records.len() == self.max_records
            || [&event.action, &event.resource, &event.request.0]
                .iter()
                .any(|value| {
                    value.len() > 256
                        || value.contains('\n')
                        || value.to_ascii_lowercase().contains("secret=")
                })
        {
            return Err(AccessError::AuditRejected);
        }
        let previous = self
            .records
            .last()
            .map_or(ContentDigest([0; 32]), |record| record.hash);
        let sequence = u64::try_from(self.records.len())
            .map_err(|_| AccessError::AuditFull)?
            .checked_add(1)
            .ok_or(AccessError::AuditFull)?;
        let encoded = format!(
            "{sequence}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{}|{}",
            previous.0,
            event.actor.0,
            event.action,
            event.resource,
            event.old_version,
            event.new_version,
            event.decision,
            event.request.0,
            event.timestamp_epoch
        );
        let record = AuditRecord {
            sequence,
            previous,
            hash: digest_bytes(encoded.as_bytes()),
            event,
        };
        self.sink.export(&record)?;
        self.records.push(record);
        Ok(self.records.last().expect("record was just appended"))
    }
    /// Verifies the complete chain after failover or export replay.
    #[must_use]
    pub fn verify(&self) -> bool {
        let mut previous = ContentDigest([0; 32]);
        for record in &self.records {
            if record.previous != previous {
                return false;
            }
            let event = &record.event;
            let encoded = format!(
                "{}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{}|{}",
                record.sequence,
                previous.0,
                event.actor.0,
                event.action,
                event.resource,
                event.old_version,
                event.new_version,
                event.decision,
                event.request.0,
                event.timestamp_epoch
            );
            if digest_bytes(encoded.as_bytes()) != record.hash {
                return false;
            }
            previous = record.hash;
        }
        true
    }
}

/// Authentication, authorization, quota, or audit failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccessError {
    /// Token issuer or audience is invalid.
    InvalidToken,
    /// Token has expired.
    ExpiredToken,
    /// Identity was deleted or rotated.
    DeletedIdentity,
    /// Action is outside the project role.
    Denied,
    /// Project has no quota policy.
    UnknownProject,
    /// Limit or arithmetic was exceeded.
    QuotaExceeded,
    /// Reservation replay differs or is stale.
    ReservationConflict,
    /// Audit storage is full.
    AuditFull,
    /// Event may contain sensitive or unbounded content.
    AuditRejected,
    /// Export sink failed.
    ExportFailed,
}
impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidToken => "invalid authentication token",
            Self::ExpiredToken => "authentication token expired",
            Self::DeletedIdentity => "identity is no longer active",
            Self::Denied => "access denied",
            Self::UnknownProject => "unknown project quota",
            Self::QuotaExceeded => "project quota exceeded",
            Self::ReservationConflict => "quota reservation conflict",
            Self::AuditFull => "audit capacity exhausted",
            Self::AuditRejected => "audit event rejected",
            Self::ExportFailed => "audit export failed",
        })
    }
}
impl Error for AccessError {}
