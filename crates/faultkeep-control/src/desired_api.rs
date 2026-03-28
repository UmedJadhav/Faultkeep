//! Strict desired-state wire contract and project-scoped authorization.

use crate::{
    function_model::{Function, FunctionId, FunctionRevision},
    model::{
        API_VERSION, DeploymentStatus, Project, ProjectId, ProjectStatus, ResourceId,
        ResourceVersion, Revision, Service, ServiceId,
    },
    store::{ControlRepository, StoreError, WatchBatch},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs,
    path::Path,
};

const MAX_AUTHORIZATION_BYTES: u64 = 1024 * 1024;
const MAX_PAGE_SIZE: usize = 1_000;

/// Operator role enforced by the controller rather than trusted from requests.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorRole {
    /// May administer every project and platform-scoped resource.
    PlatformAdmin,
    /// May administer desired state in explicitly granted projects.
    ProjectAdmin,
    /// May deploy desired state in explicitly granted projects.
    Deployer,
    /// May only read desired state in explicitly granted projects.
    Viewer,
}

/// One certificate-bound operator principal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPrincipal {
    /// Lowercase SHA-256 digest of the authenticated leaf certificate.
    pub certificate_sha256: String,
    /// Stable audit actor identity.
    pub actor: String,
    /// Server-assigned authorization role.
    pub role: OperatorRole,
    /// Projects granted to this principal; empty only for platform administrators.
    #[serde(default)]
    pub projects: BTreeSet<ProjectId>,
}

/// Complete operator authorization input loaded at controller startup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorAuthorizations {
    /// Authorization document schema version.
    pub schema_version: u16,
    /// Certificate-bound principals.
    pub principals: Vec<OperatorPrincipal>,
}

impl OperatorAuthorizations {
    /// Loads a bounded regular JSON file and validates unique identities.
    pub fn from_file(path: &Path) -> Result<Self, AuthorizationError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| AuthorizationError::InvalidFile)?;
        if !metadata.file_type().is_file()
            || metadata.len() == 0
            || metadata.len() > MAX_AUTHORIZATION_BYTES
        {
            return Err(AuthorizationError::InvalidFile);
        }
        let bytes = fs::read(path).map_err(|_| AuthorizationError::InvalidFile)?;
        let document: Self =
            serde_json::from_slice(&bytes).map_err(|_| AuthorizationError::InvalidDocument)?;
        document.validate()?;
        Ok(document)
    }

    /// Resolves the exact leaf-certificate digest to one principal.
    #[must_use]
    pub fn principal(&self, certificate_sha256: &str) -> Option<&OperatorPrincipal> {
        self.principals
            .iter()
            .find(|principal| principal.certificate_sha256 == certificate_sha256)
    }

    fn validate(&self) -> Result<(), AuthorizationError> {
        let mut certificates = BTreeSet::new();
        let mut actors = BTreeMap::new();
        if self.schema_version != 1 || self.principals.is_empty() || self.principals.len() > 10_000
        {
            return Err(AuthorizationError::InvalidDocument);
        }
        for principal in &self.principals {
            if !valid_sha256(&principal.certificate_sha256)
                || !valid_identity(&principal.actor)
                || !certificates.insert(&principal.certificate_sha256)
                || (principal.role != OperatorRole::PlatformAdmin && principal.projects.is_empty())
                || principal.projects.len() > 1_000
                || principal
                    .projects
                    .iter()
                    .any(|project| !valid_identity(&project.0))
            {
                return Err(AuthorizationError::InvalidDocument);
            }
            let grants = (principal.role, principal.projects.clone());
            if actors
                .insert(&principal.actor, grants.clone())
                .is_some_and(|existing| existing != grants)
            {
                return Err(AuthorizationError::InvalidDocument);
            }
        }
        Ok(())
    }
}

/// Versioned service desired-state request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DesiredStateRequestEnvelope {
    /// Desired-state protocol schema version.
    pub schema_version: u16,
    /// Caller-generated request correlation identity.
    pub request_id: String,
    /// Requested desired-state operation.
    #[serde(flatten)]
    pub operation: DesiredStateOperation,
}

/// Bounded API operations exposed to operators.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesiredStateOperation {
    /// Atomically creates a function and its first immutable revision.
    BootstrapFunction {
        /// Caller-generated identity used to replay the transaction safely.
        idempotency_key: String,
        /// Function document with empty server fields and revision reference.
        function: Box<Function>,
        /// Revision document with empty server fields and owning-function reference.
        revision: Box<FunctionRevision>,
    },
    /// Creates or compare-and-swap updates one function.
    ApplyFunction {
        /// Caller-generated identity used to replay the mutation safely.
        idempotency_key: String,
        /// Current version required for an update.
        expected_resource_version: ResourceVersion,
        /// Complete strict function document.
        function: Box<Function>,
    },
    /// Creates one immutable function revision exactly once.
    CreateFunctionRevision {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Caller-generated identity used to replay the mutation safely.
        idempotency_key: String,
        /// Complete strict revision document.
        revision: Box<FunctionRevision>,
    },
    /// Reads one function through its authorized project boundary.
    GetFunction {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Server-assigned function resource identity.
        function_id: ResourceId,
    },
    /// Lists a bounded stable page of functions in one project.
    ListFunctions {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Exclusive resource-identity cursor.
        page_after: Option<ResourceId>,
        /// Maximum returned resources.
        limit: usize,
    },
    /// Reads one immutable function revision.
    GetFunctionRevision {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Immutable revision resource identity.
        revision_id: ResourceId,
    },
    /// Lists immutable function revisions in one project.
    ListFunctionRevisions {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Optional owning-function filter.
        function_id: Option<FunctionId>,
        /// Exclusive resource-identity cursor.
        page_after: Option<ResourceId>,
        /// Maximum returned revisions.
        limit: usize,
    },
    /// Creates or compare-and-swap updates one project.
    ApplyProject {
        /// Caller-generated identity used to replay the exact mutation safely.
        idempotency_key: String,
        /// Current version for update, or absent for creation.
        expected_resource_version: Option<ResourceVersion>,
        /// Complete strict project document.
        project: Box<Project>,
    },
    /// Reads one project through its canonical identity.
    GetProject {
        /// Canonical project resource identity.
        project_id: ResourceId,
    },
    /// Lists a bounded page of projects visible to the authenticated principal.
    ListProjects {
        /// Exclusive resource-identity cursor.
        page_after: Option<ResourceId>,
        /// Maximum returned projects.
        limit: usize,
    },
    /// Atomically creates an initial service and its first immutable revision.
    BootstrapService {
        /// Caller-generated identity used to replay the complete transaction safely.
        idempotency_key: String,
        /// Service document with empty server fields and revision reference.
        service: Box<Service>,
        /// Revision document with empty server fields and owning-service reference.
        revision: Box<Revision>,
    },
    /// Creates one immutable revision exactly once.
    CreateRevision {
        /// Owning project asserted by the caller and verified through the service.
        project_id: ProjectId,
        /// Caller-generated identity used to replay the exact mutation safely.
        idempotency_key: String,
        /// Complete strict revision document.
        revision: Box<Revision>,
    },
    /// Reads one immutable revision through its authorized project boundary.
    GetRevision {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Immutable revision resource identity.
        revision_id: ResourceId,
    },
    /// Lists immutable revisions in one authorized project.
    ListRevisions {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Optional owning-service filter.
        service_id: Option<ServiceId>,
        /// Exclusive resource-identity cursor.
        page_after: Option<ResourceId>,
        /// Maximum returned revisions.
        limit: usize,
    },
    /// Creates or compare-and-swap updates one service.
    ApplyService {
        /// Caller-generated identity used to replay the exact mutation safely.
        idempotency_key: String,
        /// Current version for update, or absent for creation.
        expected_resource_version: Option<ResourceVersion>,
        /// Complete strict service document.
        service: Box<Service>,
    },
    /// Reads one service through its authorized project boundary.
    GetService {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Server-assigned service resource identity.
        service_id: ResourceId,
    },
    /// Lists a bounded stable page of services in one project.
    ListServices {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Exclusive resource-identity cursor.
        page_after: Option<ResourceId>,
        /// Maximum returned resources.
        limit: usize,
    },
    /// Reads a bounded project-filtered event page.
    WatchProject {
        /// Authorized project boundary.
        project_id: ProjectId,
        /// Last sequence already observed by the caller.
        after_sequence: u64,
        /// Maximum returned events.
        limit: usize,
    },
}

/// Uniform desired-state response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredStateResponseEnvelope {
    /// Desired-state protocol schema version.
    pub schema_version: u16,
    /// Correlation identity copied from the request.
    pub request_id: String,
    /// Operation result or stable error code.
    pub result: serde_json::Value,
}

/// Dispatches one authenticated desired-state operation.
pub fn dispatch_desired_state<R: ControlRepository>(
    request: DesiredStateRequestEnvelope,
    certificate_sha256: &str,
    authorizations: &OperatorAuthorizations,
    repository: &mut R,
) -> (u16, DesiredStateResponseEnvelope) {
    let request_id = request.request_id.clone();
    let Some(principal) = authorizations.principal(certificate_sha256) else {
        return response(403, request_id, "forbidden");
    };
    dispatch_desired_state_as(request, principal, repository)
}

/// Dispatches one request using a principal authenticated by another trusted
/// transport boundary.
pub fn dispatch_desired_state_as<R: ControlRepository>(
    request: DesiredStateRequestEnvelope,
    principal: &OperatorPrincipal,
    repository: &mut R,
) -> (u16, DesiredStateResponseEnvelope) {
    let request_id = request.request_id;
    if request.schema_version != 1 || !valid_identity(&request_id) {
        return response(400, request_id, "invalid_request");
    }
    let result = match request.operation {
        DesiredStateOperation::BootstrapFunction {
            idempotency_key,
            function,
            revision,
        } => {
            if !can_write(principal, &function.spec.project_id) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key)
                || !valid_function_bootstrap(&function)
                || !valid_function_revision_bootstrap(&revision)
            {
                return response(400, request_id, "invalid_request");
            }
            repository
                .create_function_with_revision(
                    *function,
                    *revision,
                    &idempotency_key,
                    &principal.actor,
                )
                .and_then(|(function, revision)| {
                    to_json(serde_json::json!({"function": function, "revision": revision}))
                })
        }
        DesiredStateOperation::ApplyFunction {
            idempotency_key,
            expected_resource_version,
            function,
        } => {
            if !can_write(principal, &function.spec.project_id) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key)
                || expected_resource_version.0 == 0
                || function.metadata.id.0.is_empty()
                || function.metadata.resource_version != expected_resource_version
                || !valid_function_common(&function)
            {
                return response(400, request_id, "invalid_request");
            }
            repository
                .update_function(
                    *function,
                    expected_resource_version,
                    &idempotency_key,
                    &principal.actor,
                )
                .and_then(to_json)
        }
        DesiredStateOperation::CreateFunctionRevision {
            project_id,
            idempotency_key,
            revision,
        } => {
            if !can_write(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key) || !valid_function_revision_create(&revision) {
                return response(400, request_id, "invalid_request");
            }
            match function_is_in_project(repository, &revision.function_id, &project_id) {
                Ok(true) => {}
                Ok(false) => return response(404, request_id, "not_found"),
                Err(error) => {
                    return response(store_status(&error), request_id, store_code(&error));
                }
            }
            repository
                .create_function_revision_idempotent(*revision, &idempotency_key, &principal.actor)
                .and_then(to_json)
        }
        DesiredStateOperation::GetFunction {
            project_id,
            function_id,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            repository.function(&function_id).and_then(|function| {
                let function = function.ok_or(StoreError::NotFound)?;
                if function.spec.project_id != project_id {
                    return Err(StoreError::NotFound);
                }
                to_json(function)
            })
        }
        DesiredStateOperation::ListFunctions {
            project_id,
            page_after,
            limit,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            repository
                .list_functions(&project_id, page_after.as_ref(), limit)
                .and_then(|functions| to_json(serde_json::json!({"functions": functions})))
        }
        DesiredStateOperation::GetFunctionRevision {
            project_id,
            revision_id,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            repository
                .function_revision(&revision_id)
                .and_then(|revision| {
                    let revision = revision.ok_or(StoreError::NotFound)?;
                    if !function_is_in_project(repository, &revision.function_id, &project_id)? {
                        return Err(StoreError::NotFound);
                    }
                    to_json(revision)
                })
        }
        DesiredStateOperation::ListFunctionRevisions {
            project_id,
            function_id,
            page_after,
            limit,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            repository
                .list_function_revisions(
                    &project_id,
                    function_id.as_ref(),
                    page_after.as_ref(),
                    limit,
                )
                .and_then(|revisions| to_json(serde_json::json!({"function_revisions": revisions})))
        }
        DesiredStateOperation::ApplyProject {
            idempotency_key,
            expected_resource_version,
            project,
        } => {
            match expected_resource_version {
                Some(_) if !can_write(principal, &ProjectId(project.metadata.id.0.clone())) => {
                    return response(403, request_id, "forbidden");
                }
                None if principal.role != OperatorRole::PlatformAdmin => {
                    return response(403, request_id, "forbidden");
                }
                _ => {}
            }
            if !valid_identity(&idempotency_key) || !valid_project_common(&project) {
                return response(400, request_id, "invalid_request");
            }
            match expected_resource_version {
                Some(expected)
                    if expected.0 > 0
                        && !project.metadata.id.0.is_empty()
                        && project.metadata.resource_version == expected =>
                {
                    repository.update_project(
                        *project,
                        expected,
                        &idempotency_key,
                        &principal.actor,
                    )
                }
                None if project.metadata.id.0.is_empty()
                    && project.metadata.resource_version.0 == 0
                    && matches!(project.metadata.generation, 0 | 1)
                    && project.status == ProjectStatus::default() =>
                {
                    repository.create_project(*project, &idempotency_key, &principal.actor)
                }
                _ => return response(400, request_id, "invalid_request"),
            }
            .and_then(to_json)
        }
        DesiredStateOperation::GetProject { project_id } => {
            let authorization_id = ProjectId(project_id.0.clone());
            if !can_read(principal, &authorization_id) {
                return response(403, request_id, "forbidden");
            }
            repository
                .project(&project_id)
                .and_then(|project| project.ok_or(StoreError::NotFound))
                .and_then(to_json)
        }
        DesiredStateOperation::ListProjects { page_after, limit } => {
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            let visible =
                (principal.role != OperatorRole::PlatformAdmin).then_some(&principal.projects);
            repository
                .list_projects(visible, page_after.as_ref(), limit)
                .and_then(|projects| to_json(serde_json::json!({"projects": projects})))
        }
        DesiredStateOperation::BootstrapService {
            idempotency_key,
            service,
            revision,
        } => {
            if !can_write(principal, &service.spec.project) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key)
                || !valid_service_create(&service)
                || !valid_revision_bootstrap(&revision)
                || !service.spec.revision.0.is_empty()
                || !revision.service_id.0.is_empty()
            {
                return response(400, request_id, "invalid_request");
            }
            repository
                .create_service_with_revision(
                    *service,
                    *revision,
                    &idempotency_key,
                    &principal.actor,
                )
                .and_then(|(service, revision)| {
                    to_json(serde_json::json!({"service": service, "revision": revision}))
                })
        }
        DesiredStateOperation::CreateRevision {
            project_id,
            idempotency_key,
            revision,
        } => {
            if !can_write(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key) || !valid_revision_create(&revision) {
                return response(400, request_id, "invalid_request");
            }
            match revision_service_is_in_project(repository, &revision, &project_id) {
                Ok(true) => {}
                Ok(false) => return response(404, request_id, "not_found"),
                Err(error) => {
                    return response(store_status(&error), request_id, store_code(&error));
                }
            }
            repository
                .create_revision_idempotent(*revision, &idempotency_key, &principal.actor)
                .and_then(to_json)
        }
        DesiredStateOperation::GetRevision {
            project_id,
            revision_id,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            repository.revision(&revision_id).and_then(|revision| {
                let revision = revision.ok_or(StoreError::NotFound)?;
                if !revision_service_is_in_project(repository, &revision, &project_id)? {
                    return Err(StoreError::NotFound);
                }
                to_json(revision)
            })
        }
        DesiredStateOperation::ListRevisions {
            project_id,
            service_id,
            page_after,
            limit,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            repository
                .list_revisions(&project_id, service_id.as_ref(), page_after.as_ref(), limit)
                .and_then(|revisions| to_json(serde_json::json!({"revisions": revisions})))
        }
        DesiredStateOperation::ApplyService {
            idempotency_key,
            expected_resource_version,
            service,
        } => {
            if !can_write(principal, &service.spec.project) {
                return response(403, request_id, "forbidden");
            }
            if !valid_identity(&idempotency_key) || !valid_service_common(&service) {
                return response(400, request_id, "invalid_request");
            }
            match expected_resource_version {
                Some(expected)
                    if expected.0 > 0
                        && !service.metadata.id.0.is_empty()
                        && service.metadata.resource_version == expected =>
                {
                    repository.update_service(
                        *service,
                        expected,
                        &idempotency_key,
                        &principal.actor,
                    )
                }
                Some(_) => return response(400, request_id, "invalid_request"),
                None => return response(400, request_id, "invalid_request"),
            }
            .and_then(to_json)
        }
        DesiredStateOperation::GetService {
            project_id,
            service_id,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            repository.service(&service_id).and_then(|service| {
                let service = service.ok_or(StoreError::NotFound)?;
                if service.spec.project != project_id {
                    return Err(StoreError::NotFound);
                }
                to_json(service)
            })
        }
        DesiredStateOperation::ListServices {
            project_id,
            page_after,
            limit,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            repository
                .list_services(&project_id, page_after.as_ref(), limit)
                .and_then(|services| to_json(serde_json::json!({"services": services})))
        }
        DesiredStateOperation::WatchProject {
            project_id,
            after_sequence,
            limit,
        } => {
            if !can_read(principal, &project_id) {
                return response(403, request_id, "forbidden");
            }
            if !(1..=MAX_PAGE_SIZE).contains(&limit) {
                return response(400, request_id, "invalid_request");
            }
            repository
                .watch_project(&project_id, after_sequence, limit)
                .and_then(watch_json)
        }
    };
    match result {
        Ok(value) => (
            200,
            DesiredStateResponseEnvelope {
                schema_version: 1,
                request_id,
                result: value,
            },
        ),
        Err(error) => response(store_status(&error), request_id, store_code(&error)),
    }
}

/// Decodes, dispatches, and serializes one bounded HTTP request body.
pub fn handle_desired_state_json<R: ControlRepository>(
    body: &[u8],
    certificate_sha256: &str,
    authorizations: &OperatorAuthorizations,
    repository: &mut R,
) -> (u16, String) {
    let decoded = serde_json::from_slice::<DesiredStateRequestEnvelope>(body);
    let (status, response) = match decoded {
        Ok(request) => {
            dispatch_desired_state(request, certificate_sha256, authorizations, repository)
        }
        Err(_) => response(400, String::new(), "invalid_request"),
    };
    let encoded = serde_json::to_string(&response)
        .unwrap_or_else(|_| "{\"schema_version\":1,\"request_id\":\"\",\"result\":{\"code\":\"serialization_failure\"}}".into());
    (status, encoded)
}

/// Decodes, dispatches, and serializes a request for an already authenticated
/// server-side principal.
pub fn handle_desired_state_json_as<R: ControlRepository>(
    body: &[u8],
    principal: &OperatorPrincipal,
    repository: &mut R,
) -> (u16, String) {
    let decoded = serde_json::from_slice::<DesiredStateRequestEnvelope>(body);
    let (status, response) = match decoded {
        Ok(request) => dispatch_desired_state_as(request, principal, repository),
        Err(_) => response(400, String::new(), "invalid_request"),
    };
    let encoded = serde_json::to_string(&response)
        .unwrap_or_else(|_| "{\"schema_version\":1,\"request_id\":\"\",\"result\":{\"code\":\"serialization_failure\"}}".into());
    (status, encoded)
}

fn can_read(principal: &OperatorPrincipal, project: &ProjectId) -> bool {
    principal.role == OperatorRole::PlatformAdmin || principal.projects.contains(project)
}

fn can_write(principal: &OperatorPrincipal, project: &ProjectId) -> bool {
    matches!(
        principal.role,
        OperatorRole::PlatformAdmin | OperatorRole::ProjectAdmin | OperatorRole::Deployer
    ) && can_read(principal, project)
}

fn watch_json(batch: WatchBatch) -> Result<serde_json::Value, StoreError> {
    Ok(match batch {
        WatchBatch::Events(events) => serde_json::json!({
            "mode": "events",
            "events": events.into_iter().map(|event| serde_json::json!({
                "sequence": event.sequence,
                "resource_id": event.resource_id,
                "resource_version": event.resource_version,
                "kind": event.kind,
            })).collect::<Vec<_>>()
        }),
        WatchBatch::SnapshotRequired {
            oldest_available,
            current,
        } => serde_json::json!({
            "mode": "snapshot_required",
            "oldest_available": oldest_available,
            "current": current,
        }),
    })
}

fn to_json(value: impl Serialize) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(value).map_err(|_| StoreError::CorruptSnapshot)
}

fn response(status: u16, request_id: String, code: &str) -> (u16, DesiredStateResponseEnvelope) {
    (
        status,
        DesiredStateResponseEnvelope {
            schema_version: 1,
            request_id,
            result: serde_json::json!({"code": code}),
        },
    )
}

fn store_status(error: &StoreError) -> u16 {
    match error {
        StoreError::InvalidInput | StoreError::ImmutableField => 400,
        StoreError::NotFound => 404,
        StoreError::AlreadyExists | StoreError::Conflict | StoreError::IdempotencyMismatch => 409,
        StoreError::QuotaExceeded => 429,
        _ => 503,
    }
}

fn store_code(error: &StoreError) -> &'static str {
    match error {
        StoreError::InvalidInput => "invalid_request",
        StoreError::ImmutableField => "immutable_field",
        StoreError::NotFound => "not_found",
        StoreError::AlreadyExists => "already_exists",
        StoreError::Conflict => "version_conflict",
        StoreError::IdempotencyMismatch => "idempotency_conflict",
        StoreError::QuotaExceeded => "quota_exceeded",
        _ => "unavailable",
    }
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_service_common(service: &Service) -> bool {
    service.api_version == API_VERSION
        && valid_identity(&service.metadata.name)
        && valid_identity(&service.spec.project.0)
}

fn valid_service_create(service: &Service) -> bool {
    valid_service_common(service)
        && service.metadata.id.0.is_empty()
        && service.metadata.resource_version.0 == 0
        && matches!(service.metadata.generation, 0 | 1)
        && service.status == DeploymentStatus::default()
}

fn valid_project_common(project: &Project) -> bool {
    project.api_version == API_VERSION
        && (project.metadata.id.0.is_empty() || valid_identity(&project.metadata.id.0))
        && valid_identity(&project.metadata.name)
}

fn valid_revision_create(revision: &Revision) -> bool {
    revision.metadata.id.0.is_empty()
        && valid_identity(&revision.metadata.name)
        && valid_identity(&revision.service_id.0)
        && revision.metadata.resource_version.0 == 0
        && matches!(revision.metadata.generation, 0 | 1)
}

fn valid_revision_bootstrap(revision: &Revision) -> bool {
    revision.metadata.id.0.is_empty()
        && valid_identity(&revision.metadata.name)
        && revision.metadata.resource_version.0 == 0
        && matches!(revision.metadata.generation, 0 | 1)
}

fn valid_function_common(function: &Function) -> bool {
    valid_identity(&function.metadata.name)
        && valid_identity(&function.spec.project_id.0)
        && valid_identity(&function.spec.revision_id.0)
        && function.spec.validate().is_ok()
}

fn valid_function_bootstrap(function: &Function) -> bool {
    valid_identity(&function.metadata.name)
        && valid_identity(&function.spec.project_id.0)
        && function.spec.revision_id.0.is_empty()
        && function.spec.validate().is_ok()
        && function.metadata.id.0.is_empty()
        && function.metadata.resource_version.0 == 0
        && matches!(function.metadata.generation, 0 | 1)
        && function.status == Default::default()
}

fn valid_function_revision_create(revision: &FunctionRevision) -> bool {
    revision.metadata.id.0.is_empty()
        && valid_identity(&revision.metadata.name)
        && valid_identity(&revision.function_id.0)
        && revision.metadata.resource_version.0 == 0
        && matches!(revision.metadata.generation, 0 | 1)
        && revision.validate().is_ok()
}

fn valid_function_revision_bootstrap(revision: &FunctionRevision) -> bool {
    revision.metadata.id.0.is_empty()
        && valid_identity(&revision.metadata.name)
        && revision.function_id.0.is_empty()
        && revision.metadata.resource_version.0 == 0
        && matches!(revision.metadata.generation, 0 | 1)
        && {
            let mut linked = revision.clone();
            linked.function_id = FunctionId("pending-function".into());
            linked.validate().is_ok()
        }
}

fn function_is_in_project<R: ControlRepository>(
    repository: &R,
    function_id: &FunctionId,
    project_id: &ProjectId,
) -> Result<bool, StoreError> {
    Ok(repository
        .function(&ResourceId(function_id.0.clone()))?
        .is_some_and(|function| function.spec.project_id == *project_id))
}

fn revision_service_is_in_project<R: ControlRepository>(
    repository: &R,
    revision: &Revision,
    project_id: &ProjectId,
) -> Result<bool, StoreError> {
    Ok(repository
        .service(&ResourceId(revision.service_id.0.clone()))?
        .is_some_and(|service| service.spec.project == *project_id))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Authorization configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationError {
    /// File metadata, size, or readability violated the bounded input contract.
    InvalidFile,
    /// JSON or authorization invariants were invalid.
    InvalidDocument,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidFile => "invalid operator authorization file",
            Self::InvalidDocument => "invalid operator authorization document",
        })
    }
}

impl Error for AuthorizationError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(certificate: char, role: OperatorRole) -> OperatorPrincipal {
        OperatorPrincipal {
            certificate_sha256: certificate.to_string().repeat(64),
            actor: "operator-1".into(),
            role,
            projects: BTreeSet::from([ProjectId("project-a".into())]),
        }
    }

    #[test]
    fn certificate_rotation_allows_matching_grants_only() {
        let matching = OperatorAuthorizations {
            schema_version: 1,
            principals: vec![
                principal('a', OperatorRole::Deployer),
                principal('b', OperatorRole::Deployer),
            ],
        };
        assert_eq!(matching.validate(), Ok(()));

        let mismatched = OperatorAuthorizations {
            schema_version: 1,
            principals: vec![
                principal('a', OperatorRole::Deployer),
                principal('b', OperatorRole::Viewer),
            ],
        };
        assert_eq!(
            mismatched.validate(),
            Err(AuthorizationError::InvalidDocument)
        );
    }
}
