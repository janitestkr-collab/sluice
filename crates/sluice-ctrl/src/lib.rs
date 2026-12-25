#![forbid(unsafe_code)]

//! Sluice Virtax control plane library (`sluice-ctrl`).
//!
//! Coordinates stock Virtax `v0.1.20` clusters over portless `:7400` gRPC, enforces pool
//! budgets, mandatory dry-boot restore drills, pre-copied `DiskBank` scratch disks,
//! `HoldGate` wake/burst scaling, `SO_PEERCRED`/HMAC readiness beacon promotion,
//! SLO auto-rollback drain fencing, SQLite WAL crash reconciliation, and the `:9480`
//! REST + SSE operator API.

pub mod api;
pub mod backend;
pub mod error;
pub mod events;
pub mod orchestrator;
pub mod points;
pub mod store;
pub mod telemetry;

pub use api::{DEFAULT_API_LISTEN_ADDR, HealthResponse, RunningApiServer, build_router, start_api_server};
pub use backend::{
    BackendMetrics, ClusterEvent, ClusterVersionInfo, CreateMachineSpec, FS_WRITE_CHUNK_BYTES,
    FsWriteReport, GrpcVirtaxBackend, InMemoryVirtaxBackend, LABEL_APP_PORT, LABEL_MANAGED,
    LABEL_ORIGIN_POINT, LABEL_REVISION, LABEL_ROLE, LABEL_SERVICE, MachineSource, PoolUsage,
    VirtaxControlBackend, extract_boot_disk_id, extract_overlay_ip, to_virtax_egress,
};
pub use error::CtrlError;
pub use events::EventBus;
pub use orchestrator::{
    BurstAutoscaler, BurstForkResult, BurstRequest, BurstResponse, CanaryRequest, CanaryResponse,
    CutoverRequest, CutoverResponse, DeployRequest, DeployResponse, DrainedReplicaSummary,
    HibernateResponse, HoldGateStatusView, Orchestrator, OrchestratorConfig, ReconcileReport,
    ReplicaStatusView, RollbackRequest, RollbackResponse, ServiceStatusSummary, VerifyPointRequest,
};
pub use points::{
    DEFAULT_POOL_BUDGET_LIMIT, DEFAULT_SETTLE_DELAY, DiskBank, DrillReadinessProbe,
    ForkCreationResult, MAX_RETAINED_POINTS_CAP, PointManager, PoolBudgetGuard,
    RestoreDrillReport, RetentionGcReport, RunningPhaseDrillProbe,
};
pub use store::{StateStore, StoredDiskBankEntry, StoredPoint, StoredReplica, StoredService};
pub use telemetry::{HostKernelTelemetryProvider, InMemoryTelemetryProvider, TelemetryProvider};
