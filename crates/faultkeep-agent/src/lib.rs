//! Configuration and operating-system integration for the node agent.

pub mod activation;
pub mod admission;
pub mod artifact_download;
pub mod artifact_store;
pub mod contracts;
pub mod controller_client;
pub mod daemon;
pub mod failure_matrix;
pub mod layout;
pub mod manifest;
pub mod plugin_supervisor;
pub mod process;
pub mod production;
pub mod production_lifecycle;
pub mod protocol;
pub mod resources;
pub mod routing;
pub mod sync_handshake;
pub mod telemetry;
pub mod worker_runtime;
