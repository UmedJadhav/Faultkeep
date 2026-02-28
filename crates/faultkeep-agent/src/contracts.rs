//! Validated plugin contracts and authorization-first proxy admission.

use crate::admission::Generation;
use crate::manifest::PluginId;
use crate::routing::{RequestId, RouteOutcome};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

/// A validated contract protocol version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractVersion {
    /// Incompatible schema revision.
    pub major: u32,
    /// Backwards-compatible schema revision.
    pub minor: u32,
}

impl ContractVersion {
    /// Creates a version with a non-zero major revision.
    ///
    /// # Errors
    ///
    /// Rejects major revision zero.
    pub fn new(major: u32, minor: u32) -> Result<Self, ContractError> {
        if major == 0 {
            return Err(ContractError::InvalidVersion);
        }
        Ok(Self { major, minor })
    }
}

/// A registered, size-bounded payload type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadSchema {
    type_url: String,
    max_bytes: NonZeroUsize,
}

impl PayloadSchema {
    /// Validates a type URL and its maximum encoded size.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, whitespace-containing, or opaque type names.
    pub fn new(type_url: &str, max_bytes: NonZeroUsize) -> Result<Self, ContractError> {
        if !valid_name(type_url, 256) || type_url.eq_ignore_ascii_case("google.protobuf.Any") {
            return Err(ContractError::InvalidPayloadType);
        }
        Ok(Self {
            type_url: type_url.to_owned(),
            max_bytes,
        })
    }

    /// Registered type URL.
    #[must_use]
    pub fn type_url(&self) -> &str {
        &self.type_url
    }

    /// Maximum encoded size for this type.
    #[must_use]
    pub const fn max_bytes(&self) -> NonZeroUsize {
        self.max_bytes
    }
}

/// A validated operation exposed by a plugin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationContract {
    name: String,
    request_type: String,
    response_type: String,
    max_request_bytes: NonZeroUsize,
    max_deadline: Duration,
    max_concurrency: NonZeroUsize,
    supports_cancellation: bool,
}

impl OperationContract {
    /// Builds one bounded operation declaration.
    ///
    /// # Errors
    ///
    /// Rejects invalid names or a zero deadline.
    pub fn new(
        name: &str,
        request_type: &str,
        response_type: &str,
        max_request_bytes: NonZeroUsize,
        max_deadline: Duration,
        max_concurrency: NonZeroUsize,
        supports_cancellation: bool,
    ) -> Result<Self, ContractError> {
        if !valid_name(name, 128) {
            return Err(ContractError::InvalidOperation);
        }
        if !valid_name(request_type, 256) || !valid_name(response_type, 256) {
            return Err(ContractError::InvalidPayloadType);
        }
        if max_deadline.is_zero() {
            return Err(ContractError::InvalidDeadline);
        }
        Ok(Self {
            name: name.to_owned(),
            request_type: request_type.to_owned(),
            response_type: response_type.to_owned(),
            max_request_bytes,
            max_deadline,
            max_concurrency,
            supports_cancellation,
        })
    }

    /// Stable operation name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Registered request type.
    #[must_use]
    pub fn request_type(&self) -> &str {
        &self.request_type
    }

    /// Registered response type.
    #[must_use]
    pub fn response_type(&self) -> &str {
        &self.response_type
    }

    /// Whether caller cancellation should be forwarded to the plugin.
    #[must_use]
    pub const fn supports_cancellation(&self) -> bool {
        self.supports_cancellation
    }
}

/// A fully validated plugin wire contract.
#[derive(Clone, Debug)]
pub struct PluginContract {
    version: ContractVersion,
    minimum_compatible_minor: u32,
    schemas: BTreeMap<String, PayloadSchema>,
    operations: BTreeMap<String, OperationContract>,
}

impl PluginContract {
    /// Validates schema uniqueness, operation uniqueness, and all references.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent versions, duplicates, unregistered payload types,
    /// and operation limits larger than the referenced schema limit.
    pub fn new(
        version: ContractVersion,
        minimum_compatible_minor: u32,
        schemas: impl IntoIterator<Item = PayloadSchema>,
        operations: impl IntoIterator<Item = OperationContract>,
    ) -> Result<Self, ContractError> {
        if minimum_compatible_minor > version.minor {
            return Err(ContractError::InvalidVersion);
        }
        let mut schema_map = BTreeMap::new();
        for schema in schemas {
            if schema_map.insert(schema.type_url.clone(), schema).is_some() {
                return Err(ContractError::DuplicatePayloadType);
            }
        }
        if schema_map.is_empty() {
            return Err(ContractError::UnregisteredPayloadType);
        }

        let mut operation_map = BTreeMap::new();
        for operation in operations {
            let request_schema = schema_map
                .get(&operation.request_type)
                .ok_or(ContractError::UnregisteredPayloadType)?;
            if !schema_map.contains_key(&operation.response_type) {
                return Err(ContractError::UnregisteredPayloadType);
            }
            if operation.max_request_bytes > request_schema.max_bytes {
                return Err(ContractError::PayloadLimitMismatch);
            }
            if operation_map
                .insert(operation.name.clone(), operation)
                .is_some()
            {
                return Err(ContractError::DuplicateOperation);
            }
        }
        if operation_map.is_empty() {
            return Err(ContractError::InvalidOperation);
        }
        Ok(Self {
            version,
            minimum_compatible_minor,
            schemas: schema_map,
            operations: operation_map,
        })
    }

    /// Checks whether a requested version can use this contract.
    #[must_use]
    pub fn is_compatible(&self, requested: ContractVersion) -> bool {
        requested.major == self.version.major
            && requested.minor >= self.minimum_compatible_minor
            && requested.minor <= self.version.minor
    }

    /// Finds a declared operation.
    #[must_use]
    pub fn operation(&self, name: &str) -> Option<&OperationContract> {
        self.operations.get(name)
    }

    /// Finds a registered payload schema.
    #[must_use]
    pub fn schema(&self, type_url: &str) -> Option<&PayloadSchema> {
        self.schemas.get(type_url)
    }
}

/// Contract construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContractError {
    /// Version bounds are inconsistent.
    InvalidVersion,
    /// A type URL is unsafe or malformed.
    InvalidPayloadType,
    /// A type URL was repeated.
    DuplicatePayloadType,
    /// An operation is unsafe, malformed, or absent.
    InvalidOperation,
    /// An operation name was repeated.
    DuplicateOperation,
    /// An operation references no registered schema.
    UnregisteredPayloadType,
    /// An operation permits more bytes than its schema.
    PayloadLimitMismatch,
    /// A deadline is zero.
    InvalidDeadline,
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidVersion => "contract version is invalid",
            Self::InvalidPayloadType => "payload type is invalid",
            Self::DuplicatePayloadType => "payload type is duplicated",
            Self::InvalidOperation => "operation is invalid",
            Self::DuplicateOperation => "operation is duplicated",
            Self::UnregisteredPayloadType => "payload type is not registered",
            Self::PayloadLimitMismatch => "operation exceeds its payload schema limit",
            Self::InvalidDeadline => "deadline is invalid",
        })
    }
}

impl Error for ContractError {}

/// An authenticated caller principal safe to include in audit records.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CallerIdentity(String);

impl CallerIdentity {
    /// Validates an audit-safe principal identifier.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, control-character, or whitespace values.
    pub fn new(value: &str) -> Result<Self, ProxyConfigurationError> {
        if !valid_name(value, 256) {
            return Err(ProxyConfigurationError::InvalidCallerIdentity);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the principal identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Transport exposure accepted by the external proxy.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TransportSecurity {
    /// Local operating-system transport only.
    LocalOnly,
    /// Off-host transport with both peer identities authenticated.
    MutualTls {
        /// Expected identity namespace for both authenticated peers.
        trust_domain: String,
    },
}

impl TransportSecurity {
    /// Creates a remote policy that requires mutual TLS.
    ///
    /// # Errors
    ///
    /// Rejects an invalid trust-domain name.
    pub fn remote_mutual_tls(trust_domain: &str) -> Result<Self, ProxyConfigurationError> {
        if !valid_name(trust_domain, 253) {
            return Err(ProxyConfigurationError::InvalidTrustDomain);
        }
        Ok(Self::MutualTls {
            trust_domain: trust_domain.to_owned(),
        })
    }
}

/// Global proxy limits and remote-transport policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyPolicy {
    /// Maximum bytes accepted before contract-specific validation.
    pub max_body_bytes: NonZeroUsize,
    /// Maximum caller deadline accepted before contract-specific validation.
    pub max_deadline: Duration,
    /// Maximum requests concurrently admitted by this proxy.
    pub max_concurrency: NonZeroUsize,
    /// Allowed endpoint exposure.
    pub transport: TransportSecurity,
}

impl ProxyPolicy {
    /// Validates the policy.
    ///
    /// # Errors
    ///
    /// Rejects a zero maximum deadline.
    pub fn validate(&self) -> Result<(), ProxyConfigurationError> {
        if self.max_deadline.is_zero() {
            return Err(ProxyConfigurationError::InvalidDeadline);
        }
        if let TransportSecurity::MutualTls { trust_domain } = &self.transport
            && !valid_name(trust_domain, 253)
        {
            return Err(ProxyConfigurationError::InvalidTrustDomain);
        }
        Ok(())
    }
}

/// Proxy configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProxyConfigurationError {
    /// Caller principal is not audit-safe.
    InvalidCallerIdentity,
    /// Remote trust domain is invalid.
    InvalidTrustDomain,
    /// Maximum deadline is zero.
    InvalidDeadline,
}

impl fmt::Display for ProxyConfigurationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCallerIdentity => "caller identity is invalid",
            Self::InvalidTrustDomain => "trust domain is invalid",
            Self::InvalidDeadline => "proxy deadline is invalid",
        })
    }
}

impl Error for ProxyConfigurationError {}

/// Authorization decision point invoked before contract or route lookup.
pub trait Authorizer {
    /// Returns whether `caller` may invoke `operation` on `plugin`.
    fn authorize(&self, caller: &CallerIdentity, plugin: &PluginId, operation: &str) -> bool;
}

/// External caller request before authorization and contract validation.
#[derive(Clone, Debug)]
pub struct ProxyRequest {
    /// Correlation identifier passed to the router.
    pub request_id: RequestId,
    /// Authenticated caller.
    pub caller: CallerIdentity,
    /// Requested destination.
    pub plugin: PluginId,
    /// Requested active generation.
    pub generation: Generation,
    /// Requested operation.
    pub operation: String,
    /// Claimed request payload type.
    pub payload_type: String,
    /// Encoded request body.
    pub body: Vec<u8>,
    /// Requested contract revision.
    pub contract_version: ContractVersion,
    /// Requested relative deadline.
    pub deadline: Duration,
}

/// Request ready for generation-fenced routing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedRoute {
    /// Correlation identifier.
    pub request_id: RequestId,
    /// Destination plugin.
    pub plugin: PluginId,
    /// Exact destination generation.
    pub generation: Generation,
    /// Validated operation.
    pub operation: String,
    /// Registered request type.
    pub payload_type: String,
    /// Validated encoded body.
    pub body: Vec<u8>,
    /// Deadline fixed when proxy admission succeeds.
    pub deadline: Instant,
}

/// Successful proxy admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyAdmission {
    /// Route to enqueue into the node router.
    pub route: AuthorizedRoute,
}

/// Externally distinguishable request rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProxyError {
    /// Caller is not allowed to use the route.
    Unauthorized,
    /// No contract exists for the destination.
    UnknownPlugin,
    /// Contract revision is incompatible.
    IncompatibleContract,
    /// Operation is not declared by the contract.
    UnsupportedOperation,
    /// Payload type is not registered for the operation.
    UnregisteredPayloadType,
    /// Body exceeds a global, schema, or operation limit.
    BodyTooLarge,
    /// Deadline is zero, excessive, or not representable.
    InvalidDeadline,
    /// A global or operation concurrency bound was reached.
    Overloaded,
    /// Request identifier is already active.
    DuplicateRequest,
    /// Completion identifier is not active.
    UnknownRequest,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unauthorized => "request is unauthorized",
            Self::UnknownPlugin => "plugin contract is unavailable",
            Self::IncompatibleContract => "contract version is incompatible",
            Self::UnsupportedOperation => "operation is unsupported",
            Self::UnregisteredPayloadType => "payload type is not registered",
            Self::BodyTooLarge => "request body is too large",
            Self::InvalidDeadline => "request deadline is invalid",
            Self::Overloaded => "proxy is overloaded",
            Self::DuplicateRequest => "request identifier is already active",
            Self::UnknownRequest => "request identifier is not active",
        })
    }
}

impl Error for ProxyError {}

/// Stable external outcome and audit classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ExternalOutcome {
    /// Response completed successfully.
    Success,
    /// Authorization failed.
    Unauthorized,
    /// A concurrency or queue bound was reached.
    Overloaded,
    /// Destination generation was replaced.
    StaleGeneration,
    /// Deadline elapsed.
    Timeout,
    /// Destination disconnected.
    Disconnected,
    /// Caller cancelled the request.
    Cancelled,
    /// Operation is not in the contract.
    UnsupportedOperation,
    /// Another validation check rejected admission.
    InvalidRequest,
}

impl From<&RouteOutcome> for ExternalOutcome {
    fn from(value: &RouteOutcome) -> Self {
        match value {
            RouteOutcome::Response(_) => Self::Success,
            RouteOutcome::Timeout => Self::Timeout,
            RouteOutcome::Cancelled => Self::Cancelled,
            RouteOutcome::Disconnected => Self::Disconnected,
            RouteOutcome::StaleGeneration => Self::StaleGeneration,
        }
    }
}

/// Secret-free audit event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    /// Authenticated principal identifier.
    pub caller: CallerIdentity,
    /// Requested plugin.
    pub plugin: PluginId,
    /// Requested operation, when syntactically available.
    pub operation: String,
    /// Externally visible outcome.
    pub outcome: ExternalOutcome,
}

/// Admission decision with an audit record for every rejection.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProxyDecision {
    /// Request passed authorization, schema, size, deadline, and concurrency checks.
    Accepted(ProxyAdmission),
    /// Request was rejected before routing.
    Rejected {
        /// Typed external error.
        error: ProxyError,
        /// Secret-free audit event.
        audit: AuditRecord,
    },
}

/// Cancellation instruction returned to the routing layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancellationDirective {
    /// Request to cancel.
    pub request_id: RequestId,
    /// Destination plugin.
    pub plugin: PluginId,
    /// Exact generation originally admitted.
    pub generation: Generation,
    /// Whether the plugin contract declares cancellation support.
    pub notify_plugin: bool,
}

#[derive(Clone, Debug)]
struct ActiveRequest {
    caller: CallerIdentity,
    plugin: PluginId,
    generation: Generation,
    operation: String,
    supports_cancellation: bool,
}

/// Authorization-first contract gateway.
#[derive(Debug)]
pub struct ProxyGateway<A> {
    policy: ProxyPolicy,
    authorizer: A,
    contracts: BTreeMap<PluginId, PluginContract>,
    active: BTreeMap<RequestId, ActiveRequest>,
    operation_counts: BTreeMap<(PluginId, String), usize>,
}

impl<A: Authorizer> ProxyGateway<A> {
    /// Creates an empty gateway.
    ///
    /// # Errors
    ///
    /// Returns a policy validation error.
    pub fn new(policy: ProxyPolicy, authorizer: A) -> Result<Self, ProxyConfigurationError> {
        policy.validate()?;
        Ok(Self {
            policy,
            authorizer,
            contracts: BTreeMap::new(),
            active: BTreeMap::new(),
            operation_counts: BTreeMap::new(),
        })
    }

    /// Installs or atomically replaces one validated contract.
    pub fn install(&mut self, plugin: PluginId, contract: PluginContract) {
        self.contracts.insert(plugin, contract);
    }

    /// Authorizes first, then validates the contract and all resource limits.
    #[must_use]
    pub fn admit(&mut self, now: Instant, request: ProxyRequest) -> ProxyDecision {
        if !self
            .authorizer
            .authorize(&request.caller, &request.plugin, &request.operation)
        {
            return rejected(&request, ProxyError::Unauthorized);
        }
        if self.active.contains_key(&request.request_id) {
            return rejected(&request, ProxyError::DuplicateRequest);
        }
        if request.body.len() > self.policy.max_body_bytes.get() {
            return rejected(&request, ProxyError::BodyTooLarge);
        }
        if request.deadline.is_zero() || request.deadline > self.policy.max_deadline {
            return rejected(&request, ProxyError::InvalidDeadline);
        }
        if self.active.len() >= self.policy.max_concurrency.get() {
            return rejected(&request, ProxyError::Overloaded);
        }
        let Some(contract) = self.contracts.get(&request.plugin) else {
            return rejected(&request, ProxyError::UnknownPlugin);
        };
        if !contract.is_compatible(request.contract_version) {
            return rejected(&request, ProxyError::IncompatibleContract);
        }
        let Some(operation) = contract.operation(&request.operation) else {
            return rejected(&request, ProxyError::UnsupportedOperation);
        };
        if operation.request_type != request.payload_type
            || contract.schema(&request.payload_type).is_none()
        {
            return rejected(&request, ProxyError::UnregisteredPayloadType);
        }
        let schema = contract
            .schema(&request.payload_type)
            .expect("operation request schema was validated at construction");
        if request.body.len() > schema.max_bytes.get()
            || request.body.len() > operation.max_request_bytes.get()
        {
            return rejected(&request, ProxyError::BodyTooLarge);
        }
        if request.deadline > operation.max_deadline {
            return rejected(&request, ProxyError::InvalidDeadline);
        }
        let key = (request.plugin.clone(), request.operation.clone());
        if self.operation_counts.get(&key).copied().unwrap_or(0) >= operation.max_concurrency.get()
        {
            return rejected(&request, ProxyError::Overloaded);
        }
        let Some(deadline) = now.checked_add(request.deadline) else {
            return rejected(&request, ProxyError::InvalidDeadline);
        };

        let active = ActiveRequest {
            caller: request.caller,
            plugin: request.plugin.clone(),
            generation: request.generation,
            operation: request.operation.clone(),
            supports_cancellation: operation.supports_cancellation,
        };
        *self.operation_counts.entry(key).or_default() += 1;
        self.active.insert(request.request_id, active);
        ProxyDecision::Accepted(ProxyAdmission {
            route: AuthorizedRoute {
                request_id: request.request_id,
                plugin: request.plugin,
                generation: request.generation,
                operation: request.operation,
                payload_type: request.payload_type,
                body: request.body,
                deadline,
            },
        })
    }

    /// Records one terminal routing outcome and releases concurrency capacity.
    ///
    /// # Errors
    ///
    /// Rejects identifiers that are not active or already completed.
    pub fn complete(
        &mut self,
        request_id: RequestId,
        outcome: ExternalOutcome,
    ) -> Result<AuditRecord, ProxyError> {
        let active = self.remove_active(request_id)?;
        Ok(AuditRecord {
            caller: active.caller,
            plugin: active.plugin,
            operation: active.operation,
            outcome,
        })
    }

    /// Cancels an active proxy request and describes downstream propagation.
    ///
    /// # Errors
    ///
    /// Rejects identifiers that are not active or already completed.
    pub fn cancel(
        &mut self,
        request_id: RequestId,
    ) -> Result<(CancellationDirective, AuditRecord), ProxyError> {
        let active = self.remove_active(request_id)?;
        let directive = CancellationDirective {
            request_id,
            plugin: active.plugin.clone(),
            generation: active.generation,
            notify_plugin: active.supports_cancellation,
        };
        let audit = AuditRecord {
            caller: active.caller,
            plugin: active.plugin,
            operation: active.operation,
            outcome: ExternalOutcome::Cancelled,
        };
        Ok((directive, audit))
    }

    /// Number of admitted calls without a terminal outcome.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Returns the configured endpoint exposure.
    #[must_use]
    pub fn transport_security(&self) -> &TransportSecurity {
        &self.policy.transport
    }

    fn remove_active(&mut self, request_id: RequestId) -> Result<ActiveRequest, ProxyError> {
        let active = self
            .active
            .remove(&request_id)
            .ok_or(ProxyError::UnknownRequest)?;
        let key = (active.plugin.clone(), active.operation.clone());
        if let Some(count) = self.operation_counts.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.operation_counts.remove(&key);
            }
        }
        Ok(active)
    }
}

fn rejected(request: &ProxyRequest, error: ProxyError) -> ProxyDecision {
    let outcome = match error {
        ProxyError::Unauthorized => ExternalOutcome::Unauthorized,
        ProxyError::Overloaded => ExternalOutcome::Overloaded,
        ProxyError::UnsupportedOperation => ExternalOutcome::UnsupportedOperation,
        ProxyError::UnknownPlugin
        | ProxyError::IncompatibleContract
        | ProxyError::UnregisteredPayloadType
        | ProxyError::BodyTooLarge
        | ProxyError::InvalidDeadline
        | ProxyError::DuplicateRequest
        | ProxyError::UnknownRequest => ExternalOutcome::InvalidRequest,
    };
    ProxyDecision::Rejected {
        error,
        audit: AuditRecord {
            caller: request.caller.clone(),
            plugin: request.plugin.clone(),
            operation: request.operation.clone(),
            outcome,
        },
    }
}

fn valid_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b':')
        })
}
