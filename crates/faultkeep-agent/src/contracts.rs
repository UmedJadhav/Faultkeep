//! Validated plugin contracts and authorization-first proxy admission.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;
use std::time::Duration;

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

fn valid_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b':')
        })
}
