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
pub mod metrics;
pub mod orchestrator;
pub mod points;
pub mod store;
pub mod telemetry;

pub use api::{
    API_HEADER_READ_TIMEOUT, API_MAX_HEADERS, ApiServerConfig, DEFAULT_API_LISTEN_ADDR,
    HealthResponse, MAX_API_BODY_BYTES, MAX_API_CONCURRENT_CONNECTIONS,
    MAX_CONCURRENT_SSE_STREAMS, MAX_CUTOVER_BATCH_BODY_BYTES,
    MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS, MAX_IN_FLIGHT_METRICS_REQUESTS, RunningApiServer,
    build_router, build_router_with_origins, is_loopback_origin, start_api_server,
    start_api_server_with_config, start_api_server_with_origins,
};
pub use backend::{
    BackendMetrics, ClusterEvent, ClusterVersionInfo, CreateMachineSpec, FS_WRITE_CHUNK_BYTES,
    FsWriteReport, GrpcVirtaxBackend, GuestServiceSpec, InMemoryVirtaxBackend, LABEL_APP_PORT,
    LABEL_MANAGED, LABEL_ORIGIN_POINT, LABEL_REVISION, LABEL_ROLE, LABEL_SERVICE, MachineSource,
    PoolUsage, VirtaxControlBackend, extract_boot_disk_id, extract_overlay_ip, is_machine_settled,
    stop_and_remove_machine_settled, stop_grace_ms_to_secs, to_virtax_egress,
    try_to_virtax_egress, wait_for_machine_phase,
};
pub use error::CtrlError;
pub use events::EventBus;
pub use metrics::{
    DEFAULT_OTLP_FLUSH_INTERVAL, DEFAULT_OTLP_HTTP_TIMEOUT, DEFAULT_OTLP_MAX_BATCH_SIZE,
    DEFAULT_OTLP_QUEUE_CAPACITY, MetricsRegistry, MetricsRenderInput, OtlpAttrValue, OtlpConfig,
    OtlpExporter, OtlpSpan, OtlpSpanStatus, ReplicaMetricsInput, ServiceMetricsInput,
    SloPoolMetricsInput, build_otlp_traces_payload, now_unix_nanos, redact_url_for_log,
};
pub use orchestrator::{
    BurstAutoscaler, BurstForkResult, BurstRequest, BurstResponse, CanaryRequest, CanaryResponse,
    CutoverBatchItem, CutoverBatchItemResult, CutoverBatchRequest, CutoverBatchResponse,
    CutoverRequest, CutoverResponse, DEFAULT_BATCH_CUTOVER_CONCURRENCY, DeployRequest,
    DeployResponse, DrainedReplicaSummary, HibernateResponse, HoldGateStatusView,
    MAX_BATCH_CUTOVER_CONCURRENCY, MAX_BATCH_CUTOVER_ITEMS, Orchestrator, OrchestratorConfig,
    ReconcileReport, ReplicaStatusView, RollbackRequest, RollbackResponse, ServiceStatusSummary,
    SloStatusView, VerifyPointRequest,
};
pub use points::{
    DEFAULT_POOL_BUDGET_LIMIT, DEFAULT_SETTLE_DELAY, DiskBank, DrillReadinessProbe,
    ForkCreationResult, L7HealthDrillProbe, LiveL7DrillProbe, MAX_PROBE_RESPONSE_BODY_BYTES,
    MAX_RETAINED_POINTS_CAP, PointManager, PoolBudgetGuard, ReplenishTaskHandle,
    RestoreDrillReport, RetentionGcReport, RunningPhaseDrillProbe, execute_l7_health_probe,
};
pub use store::{StateStore, StoredDiskBankEntry, StoredPoint, StoredReplica, StoredService};
pub use telemetry::{HostKernelTelemetryProvider, InMemoryTelemetryProvider, TelemetryProvider};
