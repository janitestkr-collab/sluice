use sluice_proto::SpecError;
use thiserror::Error;

/// Errors returned by the Sluice control plane (`sluice-ctrl`).
#[derive(Debug, Error)]
pub enum CtrlError {
    #[error("invalid service spec: {0}")]
    InvalidSpec(#[from] SpecError),

    #[error("service name in path ({path_name}) does not match body ({body_name})")]
    ServiceNameMismatch {
        path_name: String,
        body_name: String,
    },

    #[error("service {0:?} not found")]
    ServiceNotFound(String),

    #[error("machine {0:?} not found")]
    MachineNotFound(String),

    #[error("point {0:?} not found")]
    PointNotFound(String),

    #[error("disk {0:?} not found")]
    DiskNotFound(String),

    #[error("no verified golden point available for service {0:?}")]
    NoGoldenPoint(String),

    #[error("point {point_id} is not ready for disk copy: {reason}")]
    PointNotReady { point_id: String, reason: String },

    #[error(
        "pool budget exceeded: {used_bytes}/{usable_bytes} bytes ({:.1}% > {:.1}% limit)",
        utilization * 100.0,
        limit * 100.0
    )]
    PoolBudgetBlocked {
        used_bytes: u64,
        usable_bytes: u64,
        utilization: f64,
        limit: f64,
    },

    #[error("restore drill failed for point {point_id}: {reason}")]
    RestoreDrillFailed { point_id: String, reason: String },

    #[error(
        "live memory shrink is forbidden for running machine {machine_id}: current={current_bytes} bytes, requested={requested_bytes} bytes"
    )]
    LiveMemoryShrinkForbidden {
        machine_id: String,
        current_bytes: u64,
        requested_bytes: u64,
    },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("service {service:?} has reached max_replicas ({max_replicas})")]
    MaxReplicasReached { service: String, max_replicas: u32 },

    #[error(
        "drain timed out for replica {replica_id}: remaining in_flight={remaining_in_flight}, active_ws={remaining_ws}"
    )]
    DrainTimedOut {
        replica_id: String,
        remaining_in_flight: usize,
        remaining_ws: usize,
    },

    #[error("replica {machine_id} did not become ready within {timeout_ms}ms")]
    ReadinessTimeout {
        machine_id: String,
        timeout_ms: u64,
    },

    #[error("virtax control RPC failed ({op}): {detail}")]
    BackendRpc { op: &'static str, detail: String },

    #[error("proxy error: {0}")]
    Proxy(#[from] sluice_proxy::ProxyError),

    #[error("telemetry unavailable: {0}")]
    TelemetryUnavailable(String),

    #[error("sqlite persistence error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
