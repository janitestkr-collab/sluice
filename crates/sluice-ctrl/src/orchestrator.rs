use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::machine::Phase;
use sluice_proto::{
    BeaconEvent, CowSnapshot, DrainPolicy, DropsSnapshot, ReceiptEvent, ReceiptEventKind,
    ReplicaPhase, ServiceSpec, TransportMode,
};
use sluice_proxy::{
    BackendEndpoint, CompositeConnector, DirectOverlayConfig, DirectOverlayConnector, DrainOutcome,
    HoldGate, ReplicaState, RevisionPool, RoutingSnapshot, RoutingTable, ServiceRoute, SluiceProxy,
    SloTracker, SloTripEvent, StickyAffinity, StickyMode,
};
use sluice_sys::beacon::{
    DEFAULT_MAX_CLOCK_SKEW_MS, HmacBeaconAuth, LoopbackBeaconServer, PeerUidPolicy,
};
use tokio::sync::{Notify, Semaphore, broadcast, mpsc};
use tokio::task::AbortHandle;

use crate::backend::{
    CreateMachineSpec, DEFAULT_MACHINE_CPUS, DEFAULT_MACHINE_MEMORY_BYTES, FsWriteReport,
    GuestServiceSpec, LABEL_APP_PORT, LABEL_MANAGED, LABEL_REVISION, LABEL_ROLE, LABEL_SERVICE,
    MachineSource, VirtaxControlBackend, extract_boot_disk_id, extract_overlay_ip,
    stop_and_remove_machine_settled, wait_for_machine_phase,
};
use crate::error::CtrlError;
use crate::events::{EventBus, now_unix_ms};
use crate::metrics::{
    DEFAULT_OTLP_FLUSH_INTERVAL, MetricsRegistry, MetricsRenderInput, OtlpAttrValue, OtlpConfig,
    OtlpExporter, OtlpSpan, OtlpSpanStatus, ReplicaMetricsInput, ServiceMetricsInput,
    SloPoolMetricsInput, now_unix_nanos,
};
use crate::points::{
    DEFAULT_POOL_BUDGET_LIMIT, DEFAULT_SETTLE_DELAY, DiskBank, DrillReadinessProbe, PointManager,
    PoolBudgetGuard, RestoreDrillReport, RetentionGcReport, RunningPhaseDrillProbe,
};
use crate::store::{StateStore, StoredReplica, StoredService};
use crate::telemetry::{HostKernelTelemetryProvider, TelemetryProvider};

/// Configuration for `Orchestrator`.
#[derive(Clone)]
pub struct OrchestratorConfig {
    pub settle_delay: Duration,
    pub pool_budget_limit: f64,
    pub overlay_config: DirectOverlayConfig,
    pub fallback_to_tunnel: bool,
    pub auto_promote_on_running: bool,
    pub readiness_timeout: Duration,
    pub drill_probe: Arc<dyn DrillReadinessProbe>,
    pub default_registry_credential: Option<String>,
    pub default_guest_service: Option<String>,
    pub hostd_url: Option<String>,
    pub maintenance_interval: Duration,
    pub otlp_endpoint: Option<String>,
    pub otlp_flush_interval: Duration,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            settle_delay: DEFAULT_SETTLE_DELAY,
            pool_budget_limit: DEFAULT_POOL_BUDGET_LIMIT,
            overlay_config: DirectOverlayConfig::default(),
            fallback_to_tunnel: true,
            auto_promote_on_running: false,
            readiness_timeout: Duration::from_secs(15),
            drill_probe: Arc::new(RunningPhaseDrillProbe),
            default_registry_credential: None,
            default_guest_service: None,
            hostd_url: None,
            maintenance_interval: Duration::from_secs(1),
            otlp_endpoint: None,
            otlp_flush_interval: DEFAULT_OTLP_FLUSH_INTERVAL,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeployRequest {
    pub revision: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub registry_credential: Option<String>,
    #[serde(default)]
    pub disk_id: Option<String>,
    #[serde(default)]
    pub point_id: Option<String>,
    #[serde(default)]
    pub replicas: Option<u32>,
    #[serde(default)]
    pub capture_point: bool,
    #[serde(default = "default_true")]
    pub cutover: bool,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub guest_service: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResponse {
    pub service: String,
    pub revision: String,
    pub machines: Vec<String>,
    pub cutover_performed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_point_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_drill: Option<RestoreDrillReport>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CutoverRequest {
    pub to_revision: String,
    #[serde(default)]
    pub replicas: Option<u32>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub registry_credential: Option<String>,
    #[serde(default)]
    pub disk_id: Option<String>,
    #[serde(default)]
    pub point_id: Option<String>,
    #[serde(default = "default_true")]
    pub stop_old: bool,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub guest_service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainedReplicaSummary {
    pub machine_id: String,
    pub drained: bool,
    pub elapsed_ms: u64,
    pub remaining_in_flight: usize,
    pub remaining_ws: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutoverResponse {
    pub service: String,
    pub new_revision: String,
    pub swap_elapsed_ms: u64,
    pub new_machines: Vec<String>,
    pub drained_replicas: Vec<DrainedReplicaSummary>,
}

pub const DEFAULT_BATCH_CUTOVER_CONCURRENCY: usize = 4;
pub const MAX_BATCH_CUTOVER_CONCURRENCY: usize = 32;
pub const MAX_BATCH_CUTOVER_ITEMS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutoverBatchItem {
    pub service: String,
    #[serde(flatten)]
    pub request: CutoverRequest,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CutoverBatchRequest {
    pub items: Vec<CutoverBatchItem>,
    #[serde(default)]
    pub max_concurrency: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutoverBatchItemResult {
    pub service: String,
    pub ok: bool,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover: Option<CutoverResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutoverBatchResponse {
    pub total_services: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub max_concurrency: usize,
    pub peak_concurrency: usize,
    pub total_dropped_streams: usize,
    pub elapsed_ms: u64,
    pub results: Vec<CutoverBatchItemResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SloStatusView {
    pub total_samples: u64,
    pub ok: u64,
    pub err_5xx: u64,
    pub grpc_err: u64,
    pub error_ratio: f64,
    pub p99_latency_ms: f64,
    pub tripped: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CanaryRequest {
    pub revision: String,
    pub weight: u32,
    #[serde(default)]
    pub sticky_header: Option<String>,
    #[serde(default)]
    pub sticky_mode: Option<String>,
    #[serde(default)]
    pub replicas: Option<u32>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub registry_credential: Option<String>,
    #[serde(default)]
    pub disk_id: Option<String>,
    #[serde(default)]
    pub point_id: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub guest_service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryResponse {
    pub service: String,
    pub primary_revision: String,
    pub primary_weight: u32,
    pub canary_revision: String,
    pub canary_weight: u32,
    pub canary_machines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackRequest {
    #[serde(default)]
    pub to_revision: Option<String>,
    #[serde(default)]
    pub canary_revision: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackResponse {
    pub service: String,
    pub active_revision: String,
    pub rolled_back_revision: String,
    pub drained_replicas: Vec<DrainedReplicaSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HibernateResponse {
    pub service: String,
    pub hibernated_machines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BurstRequest {
    #[serde(default)]
    pub count: Option<usize>,
    #[serde(default)]
    pub wait_ready_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstForkResult {
    pub machine_id: String,
    pub overlay_ip: Ipv4Addr,
    pub phase: ReplicaPhase,
    pub fork_ms: u64,
    pub disk_bank_hit: bool,
    pub used_inline_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstResponse {
    pub service: String,
    pub golden_point_id: String,
    pub forks: Vec<BurstForkResult>,
    pub disk_bank_remaining: usize,
    pub peak_concurrent_forks: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyPointRequest {
    #[serde(default)]
    pub point_id: Option<String>,
    #[serde(default)]
    pub capture_from_machine: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaStatusView {
    pub id: String,
    pub revision_id: String,
    pub role: String,
    pub overlay_ip: Ipv4Addr,
    pub app_port: u16,
    pub phase: ReplicaPhase,
    pub in_flight: usize,
    pub active_ws: usize,
    pub total_requests: u64,
    pub transport: TransportMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_point_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldGateStatusView {
    pub held_count: usize,
    pub max_held_requests: usize,
    pub wake_triggers: u64,
    pub coalesced_requests: u64,
    pub overflow_rejections: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusSummary {
    pub name: String,
    pub spec: ServiceSpec,
    pub active_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_revision: Option<String>,
    pub canary_weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_point_id: Option<String>,
    pub disk_bank_available: usize,
    pub hold_gate: HoldGateStatusView,
    #[serde(default)]
    pub slo: SloStatusView,
    pub replicas: Vec<ReplicaStatusView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub restored_services: usize,
    pub reattached_replicas: usize,
    pub removed_stale_replica_rows: usize,
    pub removed_orphan_machines: Vec<String>,
    pub removed_orphan_points: Vec<String>,
    pub removed_orphan_disks: Vec<String>,
}

#[derive(Debug)]
struct ServiceRuntime {
    spec: ServiceSpec,
    active_revision: String,
    canary_revision: Option<String>,
    canary_weight: u32,
    sticky: Option<StickyAffinity>,
    golden_point_id: Option<String>,
    golden_source_disk_id: Option<String>,
    base_image: String,
    registry_credential: Option<String>,
    base_command: Vec<String>,
    base_args: Vec<String>,
    guest_service: Option<String>,
    hold_gate: Arc<HoldGate>,
    slo_trackers: HashMap<String, Arc<SloTracker>>,
    last_activity_at: Instant,
    last_observed_requests: u64,
    replicas: HashMap<String, Arc<ReplicaState>>,
    replica_roles: HashMap<String, String>,
    replica_origin_points: HashMap<String, Option<String>>,
    replica_boot_disks: HashMap<String, Option<String>>,
}

impl ServiceRuntime {
    fn slo_for_revision(&mut self, revision_id: &str) -> Arc<SloTracker> {
        if let Some(existing) = self.slo_trackers.get(revision_id) {
            return Arc::clone(existing);
        }
        let created = SloTracker::new(self.spec.canary_slo);
        self.slo_trackers
            .insert(revision_id.to_owned(), Arc::clone(&created));
        created
    }

    fn to_stored_service(&self) -> StoredService {
        let (sticky_header, sticky_mode) = match &self.sticky {
            Some(st) => (
                Some(st.header_name.clone()),
                Some(match st.mode {
                    StickyMode::ExactRevision => "exact".to_owned(),
                    StickyMode::ConsistentHash => "hash".to_owned(),
                }),
            ),
            None => (None, None),
        };
        StoredService {
            spec: self.spec.clone(),
            active_revision: self.active_revision.clone(),
            canary_revision: self.canary_revision.clone(),
            canary_weight: self.canary_weight,
            sticky_header,
            sticky_mode,
            golden_point_id: self.golden_point_id.clone(),
            golden_source_disk_id: self.golden_source_disk_id.clone(),
            base_image: self.base_image.clone(),
            updated_at_ms: now_unix_ms(),
        }
    }
}

fn sticky_from_stored(header: Option<String>, mode: Option<String>) -> Option<StickyAffinity> {
    let header_name = header.filter(|h| !h.trim().is_empty())?;
    let parsed_mode = match mode.as_deref() {
        Some("hash") | Some("consistent_hash") => StickyMode::ConsistentHash,
        _ => StickyMode::ExactRevision,
    };
    Some(StickyAffinity {
        header_name,
        mode: parsed_mode,
    })
}

/// Concurrency-bounded Point-fork autoscaler respecting `max_concurrent_forks` and `max_replicas`.
pub struct BurstAutoscaler {
    semaphores: Mutex<HashMap<String, (usize, Arc<Semaphore>)>>,
    active_forks: AtomicUsize,
    peak_concurrent_forks: AtomicUsize,
}

impl std::fmt::Debug for BurstAutoscaler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BurstAutoscaler")
            .field("active_forks", &self.active_forks.load(Ordering::Acquire))
            .field(
                "peak_concurrent_forks",
                &self.peak_concurrent_forks.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl Default for BurstAutoscaler {
    fn default() -> Self {
        Self::new()
    }
}

impl BurstAutoscaler {
    pub fn new() -> Self {
        Self {
            semaphores: Mutex::new(HashMap::new()),
            active_forks: AtomicUsize::new(0),
            peak_concurrent_forks: AtomicUsize::new(0),
        }
    }

    pub fn semaphore_for(&self, service: &str, max_concurrent_forks: usize) -> Arc<Semaphore> {
        let limit = max_concurrent_forks.max(1);
        let mut map = self.semaphores.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((prev_limit, sem)) = map.get(service)
            && *prev_limit == limit
        {
            return Arc::clone(sem);
        }
        let sem = Arc::new(Semaphore::new(limit));
        map.insert(service.to_owned(), (limit, Arc::clone(&sem)));
        sem
    }

    pub fn enter_fork(&self) {
        let now = self.active_forks.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_concurrent_forks
            .fetch_max(now, Ordering::AcqRel);
    }

    pub fn exit_fork(&self) {
        self.active_forks.fetch_sub(1, Ordering::AcqRel);
    }

    pub fn peak_concurrent_forks(&self) -> usize {
        self.peak_concurrent_forks.load(Ordering::Acquire)
    }

    /// Computes how many additional replicas a service needs to satisfy `target_concurrency`.
    pub fn desired_additional_replicas(
        spec: &ServiceSpec,
        healthy_replicas: usize,
        total_active_streams: usize,
        total_replicas: usize,
    ) -> usize {
        let max_add = (spec.scale.max_replicas as usize).saturating_sub(total_replicas);
        if max_add == 0 {
            return 0;
        }
        if healthy_replicas == 0 {
            return 1.min(max_add);
        }
        let capacity = healthy_replicas.saturating_mul(spec.scale.target_concurrency.max(1) as usize);
        if total_active_streams <= capacity {
            return 0;
        }
        let target_replicas =
            total_active_streams.div_ceil(spec.scale.target_concurrency.max(1) as usize);
        target_replicas
            .saturating_sub(healthy_replicas)
            .min(max_add)
    }
}

struct ForkActivityGuard<'a> {
    autoscaler: &'a BurstAutoscaler,
}

impl Drop for ForkActivityGuard<'_> {
    fn drop(&mut self) {
        self.autoscaler.exit_fork();
    }
}

struct BatchConcurrencyGuard {
    active: Arc<AtomicUsize>,
}

impl BatchConcurrencyGuard {
    fn enter(active: Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let now = active.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(now, Ordering::AcqRel);
        Self { active }
    }
}

impl Drop for BatchConcurrencyGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

const PENDING_READY_BEACON_TTL: Duration = Duration::from_secs(60);
const PENDING_READY_BEACON_MAX_ENTRIES: usize = 2048;

/// Core Sluice control-plane orchestrator coordinating Virtax VMs, Points, DiskBank,
/// BurstAutoscaler, HoldGate wakes, verified beacons, SLO auto-rollback, and SQLite WAL state.
pub struct Orchestrator {
    backend: Arc<dyn VirtaxControlBackend>,
    store: Arc<StateStore>,
    events: EventBus,
    telemetry: Arc<dyn TelemetryProvider>,
    routing: Arc<RoutingTable>,
    proxy: SluiceProxy,
    disk_bank: Arc<DiskBank>,
    points: Arc<PointManager>,
    autoscaler: Arc<BurstAutoscaler>,
    metrics: Arc<MetricsRegistry>,
    otlp: Option<Arc<OtlpExporter>>,
    config: OrchestratorConfig,
    services: Mutex<HashMap<String, ServiceRuntime>>,
    pending_ready_beacons: Mutex<HashMap<String, Instant>>,
    service_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    batch_cutover_semaphore: Arc<Semaphore>,
    in_flight_wakes: Mutex<HashSet<String>>,
    wake_tx: mpsc::UnboundedSender<String>,
    wake_rx: Mutex<Option<mpsc::UnboundedReceiver<String>>>,
    readiness_notify: Notify,
    started_at: Instant,
    background_tasks: Mutex<Vec<AbortHandle>>,
}

impl std::fmt::Debug for Orchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Orchestrator").finish_non_exhaustive()
    }
}

impl Drop for Orchestrator {
    fn drop(&mut self) {
        let tasks = self
            .background_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for handle in tasks.iter() {
            handle.abort();
        }
    }
}

impl Orchestrator {
    pub fn new(
        backend: Arc<dyn VirtaxControlBackend>,
        store: Arc<StateStore>,
        telemetry: Arc<dyn TelemetryProvider>,
        config: OrchestratorConfig,
    ) -> Arc<Self> {
        let events = EventBus::new(Arc::clone(&store));
        let routing = RoutingTable::new(RoutingSnapshot::default());
        let direct = DirectOverlayConnector::new(config.overlay_config.clone());
        let connector = Arc::new(CompositeConnector::new(
            direct,
            backend.inside_tunnel_dialer(),
            config.fallback_to_tunnel,
        ));
        let proxy = SluiceProxy::new(
            Arc::clone(&routing),
            connector,
            config.overlay_config.clone(),
        );
        let disk_bank = Arc::new(DiskBank::new(Arc::clone(&store)));
        let budget_guard = PoolBudgetGuard::new(config.pool_budget_limit);
        let metrics = Arc::new(MetricsRegistry::new());
        let otlp = config
            .otlp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|ep| !ep.is_empty())
            .map(|ep| {
                let mut cfg = OtlpConfig::new(ep);
                cfg.flush_interval = config.otlp_flush_interval;
                OtlpExporter::start(cfg, Arc::clone(&metrics))
            });
        let points = Arc::new(
            PointManager::new(
                Arc::clone(&backend),
                Arc::clone(&store),
                events.clone(),
                Arc::clone(&disk_bank),
                budget_guard,
                Arc::clone(&config.drill_probe),
                config.settle_delay,
            )
            .with_observability(Arc::clone(&metrics), otlp.clone()),
        );
        let (wake_tx, wake_rx) = mpsc::unbounded_channel();

        let orch = Arc::new(Self {
            backend,
            store,
            events,
            telemetry,
            routing,
            proxy,
            disk_bank,
            points,
            autoscaler: Arc::new(BurstAutoscaler::new()),
            metrics,
            otlp,
            config,
            services: Mutex::new(HashMap::new()),
            pending_ready_beacons: Mutex::new(HashMap::new()),
            service_locks: Mutex::new(HashMap::new()),
            batch_cutover_semaphore: Arc::new(Semaphore::new(MAX_BATCH_CUTOVER_CONCURRENCY)),
            in_flight_wakes: Mutex::new(HashSet::new()),
            wake_tx,
            wake_rx: Mutex::new(Some(wake_rx)),
            readiness_notify: Notify::new(),
            started_at: Instant::now(),
            background_tasks: Mutex::new(Vec::new()),
        });
        orch.spawn_background_loops();
        orch
    }

    pub fn with_host_telemetry(
        backend: Arc<dyn VirtaxControlBackend>,
        store: Arc<StateStore>,
        config: OrchestratorConfig,
    ) -> Arc<Self> {
        Self::new(
            backend,
            store,
            Arc::new(HostKernelTelemetryProvider),
            config,
        )
    }

    fn spawn_background_loops(self: &Arc<Self>) {
        // 1) HoldGate single-flight wake / burst dispatch loop.
        if let Some(mut rx) = self
            .wake_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let orch = Arc::clone(self);
            let handle = tokio::spawn(async move {
                while let Some(service_name) = rx.recv().await {
                    let orch = Arc::clone(&orch);
                    tokio::spawn(async move {
                        orch.handle_hold_gate_wake(&service_name).await;
                    });
                }
            })
            .abort_handle();
            self.register_task(handle);
        }

        // 2) Proxy SLO auto-rollback subscriber enforcing mechanical drain fence before Machine.Stop.
        let mut slo_rx = self.proxy.subscribe_slo_events();
        let orch = Arc::clone(self);
        let slo_handle = tokio::spawn(async move {
            loop {
                match slo_rx.recv().await {
                    Ok(ev) => {
                        orch.handle_slo_trip_event(ev).await;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "SLO event receiver lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
        .abort_handle();
        self.register_task(slo_handle);

        // 3) Periodic background autoscaler (`evaluate_autoscale`) and idle-hibernation (`idle_hibernate_after_s`).
        let tick = self.config.maintenance_interval;
        if !tick.is_zero() {
            let orch = Arc::clone(self);
            let maint_handle = tokio::spawn(async move {
                let start = tokio::time::Instant::now() + tick;
                let mut interval = tokio::time::interval_at(start, tick);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let names = orch.service_names();
                    for svc in names {
                        if let Err(err) = orch.evaluate_autoscale(&svc).await
                            && !matches!(
                                err,
                                CtrlError::NoGoldenPoint(_)
                                    | CtrlError::MaxReplicasReached { .. }
                                    | CtrlError::ServiceNotFound(_)
                            )
                        {
                            tracing::debug!(service = %svc, %err, "background autoscale tick skipped");
                        }
                        if let Err(err) = orch.evaluate_idle_hibernation(&svc).await
                            && !matches!(err, CtrlError::ServiceNotFound(_))
                        {
                            tracing::debug!(service = %svc, %err, "background idle-hibernate tick skipped");
                        }
                    }
                }
            })
            .abort_handle();
            self.register_task(maint_handle);
        }
    }

    fn register_task(&self, handle: AbortHandle) {
        self.background_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle);
    }

    /// Starts watching `Cluster.Events` from the backend in the background.
    pub async fn start_cluster_event_watcher(self: &Arc<Self>) -> Result<(), CtrlError> {
        let mut rx = self.backend.subscribe_events(None).await?;
        let orch = Arc::clone(self);
        let handle = tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                tracing::debug!(?ev, "observed Virtax cluster event");
                if let crate::backend::ClusterEvent::MachinePhase { machine, to, .. } = ev
                    && to == Phase::Running
                {
                    orch.readiness_notify.notify_waiters();
                    if orch.config.auto_promote_on_running {
                        orch.promote_machine_if_warming(&machine);
                    }
                }
            }
        })
        .abort_handle();
        self.register_task(handle);
        Ok(())
    }

    /// Attaches a `sluice_sys::beacon` loopback HMAC beacon listener to this orchestrator.
    pub async fn start_loopback_beacon_listener(
        self: &Arc<Self>,
        addr: SocketAddr,
        auth: HmacBeaconAuth,
    ) -> Result<SocketAddr, CtrlError> {
        if !addr.ip().is_loopback() {
            return Err(CtrlError::InvalidArgument(format!(
                "loopback beacon listener must bind a loopback address (got {addr})"
            )));
        }
        let (server, mut rx) = LoopbackBeaconServer::bind(addr, auth, DEFAULT_MAX_CLOCK_SKEW_MS)
            .await
            .map_err(|e| CtrlError::Io(std::io::Error::other(e.to_string())))?;
        let local_addr = server.local_addr();
        let orch = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let _server = server;
            while let Some(ev) = rx.recv().await {
                if let Err(err) = orch.process_beacon(ev) {
                    tracing::warn!(%err, "failed to process loopback beacon");
                }
            }
        })
        .abort_handle();
        self.register_task(handle);
        Ok(local_addr)
    }

    /// Attaches a Linux `SO_PEERCRED` UDS beacon listener to this orchestrator.
    #[cfg(target_os = "linux")]
    pub async fn start_uds_beacon_listener(
        self: &Arc<Self>,
        path: PathBuf,
        policy: PeerUidPolicy,
    ) -> Result<PathBuf, CtrlError> {
        let (server, mut rx) = sluice_sys::beacon::uds::UdsBeaconServer::bind(path, policy)
            .await
            .map_err(|e| CtrlError::Io(std::io::Error::other(e.to_string())))?;
        let bound_path = server.path().to_path_buf();
        let orch = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let _server = server;
            while let Some(ev) = rx.recv().await {
                if let Err(err) = orch.process_beacon(ev) {
                    tracing::warn!(%err, "failed to process UDS beacon");
                }
            }
        })
        .abort_handle();
        self.register_task(handle);
        Ok(bound_path)
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn start_uds_beacon_listener(
        self: &Arc<Self>,
        _path: PathBuf,
        _policy: PeerUidPolicy,
    ) -> Result<PathBuf, CtrlError> {
        Err(CtrlError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "SO_PEERCRED UDS beacon listener requires Linux",
        )))
    }

    pub fn backend(&self) -> &Arc<dyn VirtaxControlBackend> {
        &self.backend
    }

    pub fn store(&self) -> &Arc<StateStore> {
        &self.store
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn routing(&self) -> &Arc<RoutingTable> {
        &self.routing
    }

    pub fn proxy(&self) -> &SluiceProxy {
        &self.proxy
    }

    pub fn point_manager(&self) -> &Arc<PointManager> {
        &self.points
    }

    pub fn disk_bank(&self) -> &Arc<DiskBank> {
        &self.disk_bank
    }

    pub fn autoscaler(&self) -> &Arc<BurstAutoscaler> {
        &self.autoscaler
    }

    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    pub fn otlp_exporter(&self) -> Option<&Arc<OtlpExporter>> {
        self.otlp.as_ref()
    }

    pub async fn flush_otlp(&self) {
        if let Some(ref otlp) = self.otlp {
            otlp.flush().await;
        }
    }

    pub fn collect_metrics_input(&self) -> MetricsRenderInput {
        let mut replicas = Vec::new();
        let mut services_input = Vec::new();
        let mut service_golden_points: Vec<(String, Option<String>)> = Vec::new();

        {
            let services = self.lock_services();
            let mut names: Vec<&String> = services.keys().collect();
            names.sort();
            for name in names {
                let Some(rt) = services.get(name) else {
                    continue;
                };
                let hg = rt.hold_gate.stats();
                service_golden_points.push((name.clone(), rt.golden_point_id.clone()));
                services_input.push(ServiceMetricsInput {
                    service: name.clone(),
                    hold_gate_queued: hg.held_count,
                    hold_gate_rejected_503: hg.overflow_rejections,
                    points_retained: 0,
                    disk_bank_available: 0,
                });

                let mut reps: Vec<&Arc<ReplicaState>> = rt.replicas.values().collect();
                reps.sort_by(|a, b| a.id.cmp(&b.id));
                for rep in reps {
                    replicas.push(ReplicaMetricsInput {
                        service: name.clone(),
                        replica: rep.id.clone(),
                        revision: rep.revision_id.clone(),
                        in_flight: rep.in_flight(),
                        active_ws: rep.active_ws(),
                    });
                }
            }
        }

        // Populate DiskBank counts and retained Point counts outside `self.services` using a single SQLite query.
        let mut points_by_service: HashMap<String, usize> = HashMap::new();
        if let Ok(all_points) = self.store.list_points(None) {
            for pt in all_points {
                *points_by_service.entry(pt.service_name).or_insert(0) += 1;
            }
        }
        for (svc_input, (svc_name, golden_pt)) in
            services_input.iter_mut().zip(service_golden_points.iter())
        {
            svc_input.points_retained = points_by_service.get(svc_name).copied().unwrap_or(0);
            svc_input.disk_bank_available = golden_pt
                .as_deref()
                .map_or(0, |pt| self.disk_bank.available_for(svc_name, pt));
        }

        let mut slo_pools = Vec::new();
        let snap = self.routing.load_full();
        for route in &snap.services {
            for pool in &route.pools {
                let s = pool.slo.snapshot();
                slo_pools.push(SloPoolMetricsInput {
                    service: route.spec.name.clone(),
                    revision: pool.revision_id.clone(),
                    error_ratio: s.error_ratio,
                    p99_latency_ms: (s.p99_latency_us as f64) / 1_000.0,
                });
            }
        }
        slo_pools.sort_by(|a, b| a.service.cmp(&b.service).then(a.revision.cmp(&b.revision)));

        // Query host telemetry directly without emitting receipt events on every scrape.
        let cow = self.telemetry.read_cow().ok();
        let drops = self.telemetry.read_drops().ok();

        MetricsRenderInput {
            replicas,
            services: services_input,
            slo_pools,
            cow,
            drops,
        }
    }

    pub fn render_prometheus_metrics(&self, openmetrics: bool) -> String {
        let input = self.collect_metrics_input();
        self.metrics.render_prometheus(&input, openmetrics)
    }

    pub fn uptime_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub async fn cluster_version_string(&self) -> String {
        match self.backend.cluster_version().await {
            Ok(v) if !v.build.is_empty() => v.build,
            _ => "0.1.20".to_owned(),
        }
    }

    pub fn read_cow_telemetry(&self) -> Result<CowSnapshot, CtrlError> {
        let snap = self.telemetry.read_cow()?;
        let _ = self.events.emit(
            "_cluster",
            ReceiptEventKind::CowTelemetry,
            None,
            None,
            json!({
                "abi_version": snap.abi_version,
                "in_memory_bytes": snap.in_memory_bytes,
                "regions_total": snap.regions_total,
            }),
        );
        Ok(snap)
    }

    pub fn read_drops_telemetry(&self) -> Result<DropsSnapshot, CtrlError> {
        let snap = self.telemetry.read_drops()?;
        let _ = self.events.emit(
            "_cluster",
            ReceiptEventKind::DropsTelemetry,
            None,
            None,
            json!({
                "egress": snap.egress_drops(),
                "node": snap.node_drops(),
                "spoofed": snap.spoofed_drops(),
                "evicted": snap.evicted_count(),
            }),
        );
        Ok(snap)
    }

    pub fn list_events(
        &self,
        after_seq: Option<u64>,
        service: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.events.list_events(after_seq, service, limit)
    }

    pub fn list_events_filtered(
        &self,
        after_seq: Option<u64>,
        service: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.events
            .list_events_filtered(after_seq, service, kind, limit)
    }

    pub fn list_recent_events(
        &self,
        service: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.events.list_recent_events(service, limit)
    }

    pub fn list_recent_events_filtered(
        &self,
        service: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.events
            .list_recent_events_filtered(service, kind, limit)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ReceiptEvent> {
        self.events.subscribe()
    }

    fn lock_services(&self) -> std::sync::MutexGuard<'_, HashMap<String, ServiceRuntime>> {
        self.services.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record_pending_ready_beacon(&self, machine_id: String) {
        let now = Instant::now();
        let mut pending = self
            .pending_ready_beacons
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, ts| now.saturating_duration_since(*ts) <= PENDING_READY_BEACON_TTL);
        if pending.len() >= PENDING_READY_BEACON_MAX_ENTRIES && !pending.contains_key(&machine_id)
            && let Some(oldest_key) = pending
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
        {
            pending.remove(&oldest_key);
        }
        pending.insert(machine_id, now);
    }

    fn take_pending_ready_beacon(&self, machine_id: &str) -> bool {
        let now = Instant::now();
        let mut pending = self
            .pending_ready_beacons
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, ts| now.saturating_duration_since(*ts) <= PENDING_READY_BEACON_TTL);
        pending.remove(machine_id).is_some()
    }

    fn service_lock(&self, service_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .service_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            map.entry(service_name.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn existing_service_lock(
        &self,
        service_name: &str,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, CtrlError> {
        let exists = {
            let services = self.lock_services();
            services.contains_key(service_name)
        };
        if !exists {
            return Err(CtrlError::ServiceNotFound(service_name.to_owned()));
        }
        Ok(self.service_lock(service_name))
    }

    pub fn service_lock_count(&self) -> usize {
        self.service_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn build_hold_gate(&self, spec: &ServiceSpec) -> Arc<HoldGate> {
        let wake_tx = self.wake_tx.clone();
        let svc_name = spec.name.clone();
        HoldGate::new(
            spec.scale.max_held_requests,
            Duration::from_millis(spec.scale.hold_timeout_ms),
            Some(Arc::new(move || {
                let _ = wake_tx.send(svc_name.clone());
            })),
        )
    }

    fn build_service_route(runtime: &mut ServiceRuntime) -> ServiceRoute {
        let mut by_rev: BTreeMap<String, Vec<Arc<ReplicaState>>> = BTreeMap::new();
        for rep in runtime.replicas.values() {
            if !matches!(
                rep.phase(),
                ReplicaPhase::Draining | ReplicaPhase::Quiesced | ReplicaPhase::Faulted
            ) {
                by_rev
                    .entry(rep.revision_id.clone())
                    .or_default()
                    .push(Arc::clone(rep));
            }
        }

        let mut pools = Vec::new();
        let canary_weight = runtime
            .canary_revision
            .as_ref()
            .map_or(0, |_| runtime.canary_weight.min(100));
        let primary_weight = 100u32.saturating_sub(canary_weight);

        let active_rev = runtime.active_revision.clone();
        let canary_rev_opt = runtime.canary_revision.clone();
        runtime.slo_trackers.retain(|rev, _| {
            rev == &active_rev || canary_rev_opt.as_deref() == Some(rev.as_str())
        });

        let primary_replicas = by_rev.remove(&active_rev).unwrap_or_default();
        let primary_slo = runtime.slo_for_revision(&active_rev);
        pools.push(RevisionPool {
            revision_id: active_rev,
            weight: primary_weight,
            is_canary: false,
            replicas: primary_replicas,
            slo: primary_slo,
        });

        if let Some(canary_rev) = canary_rev_opt
            && canary_weight > 0
        {
            let canary_replicas = by_rev.remove(&canary_rev).unwrap_or_default();
            let canary_slo = runtime.slo_for_revision(&canary_rev);
            pools.push(RevisionPool {
                revision_id: canary_rev,
                weight: canary_weight,
                is_canary: true,
                replicas: canary_replicas,
                slo: canary_slo,
            });
        }

        ServiceRoute {
            spec: runtime.spec.clone(),
            pools,
            sticky: runtime.sticky.clone(),
            hold_gate: Arc::clone(&runtime.hold_gate),
        }
    }

    fn rebuild_routing_snapshot(&self) {
        let mut services = self.lock_services();
        let mut routes = Vec::with_capacity(services.len());
        for runtime in services.values_mut() {
            routes.push(Self::build_service_route(runtime));
        }

        self.routing.store(RoutingSnapshot {
            generation: 0,
            services: routes,
        });
    }

    fn rebuild_service_routing_snapshot(&self, service_name: &str) {
        let route = {
            let mut services = self.lock_services();
            services
                .get_mut(service_name)
                .map(Self::build_service_route)
        };
        let Some(route) = route else {
            return;
        };
        self.routing.update(|cur| {
            let mut next = cur.clone();
            if let Some(existing) = next
                .services
                .iter_mut()
                .find(|s| s.spec.name == service_name)
            {
                *existing = route;
            } else {
                next.services.push(route);
            }
            next
        });
    }

    fn service_slo_status(&self, service_name: &str) -> SloStatusView {
        let snap = self.routing.load_full();
        let Some(route) = snap.services.iter().find(|s| s.spec.name == service_name) else {
            return SloStatusView::default();
        };
        let mut total_samples = 0u64;
        let mut ok = 0u64;
        let mut err_5xx = 0u64;
        let mut grpc_err = 0u64;
        let mut max_p99_us = 0u64;
        let mut tripped = false;

        for pool in &route.pools {
            let s = pool.slo.snapshot();
            total_samples = total_samples.saturating_add(s.total_samples);
            ok = ok.saturating_add(s.ok);
            err_5xx = err_5xx.saturating_add(s.err_5xx);
            grpc_err = grpc_err.saturating_add(s.grpc_err);
            max_p99_us = max_p99_us.max(s.p99_latency_us);
            tripped |= pool.slo.is_tripped();
        }
        let bad = err_5xx.saturating_add(grpc_err);
        let error_ratio = if total_samples == 0 {
            0.0
        } else {
            bad as f64 / total_samples as f64
        };
        SloStatusView {
            total_samples,
            ok,
            err_5xx,
            grpc_err,
            error_ratio,
            p99_latency_ms: (max_p99_us as f64) / 1_000.0,
            tripped,
        }
    }

    /// Reconciles persisted SQLite WAL state with live Virtax labeled resources after startup or crash.
    pub async fn reconcile_after_restart(&self) -> Result<ReconcileReport, CtrlError> {
        let mut report = ReconcileReport::default();

        // 1. Load services & DiskBank entries from SQLite WAL.
        let stored_services = self.store.list_services()?;
        let stored_replicas = self.store.list_replicas(None)?;
        let _ = self.disk_bank.load_from_store()?;

        let managed_filter = BTreeMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]);
        let backend_machines = self.backend.list_machines(managed_filter.clone()).await?;
        let backend_points = self.backend.list_points(managed_filter.clone()).await?;

        let mut backend_machine_map: HashMap<String, Placed> = backend_machines
            .into_iter()
            .map(|m| (m.id.clone(), m))
            .collect();

        let service_names: HashSet<String> = stored_services
            .iter()
            .map(|s| s.spec.name.clone())
            .collect();

        // Build in-memory runtime entries for persisted services.
        {
            let mut map = self.lock_services();
            map.clear();
            for svc in &stored_services {
                self.metrics.ensure_service(&svc.spec.name);
                let hold_gate = self.build_hold_gate(&svc.spec);
                map.insert(
                    svc.spec.name.clone(),
                    ServiceRuntime {
                        spec: svc.spec.clone(),
                        active_revision: svc.active_revision.clone(),
                        canary_revision: svc.canary_revision.clone(),
                        canary_weight: svc.canary_weight,
                        sticky: sticky_from_stored(
                            svc.sticky_header.clone(),
                            svc.sticky_mode.clone(),
                        ),
                        golden_point_id: svc.golden_point_id.clone(),
                        golden_source_disk_id: svc.golden_source_disk_id.clone(),
                        base_image: svc.base_image.clone(),
                        registry_credential: self.config.default_registry_credential.clone(),
                        base_command: Vec::new(),
                        base_args: Vec::new(),
                        guest_service: self.config.default_guest_service.clone(),
                        hold_gate,
                        slo_trackers: HashMap::new(),
                        last_activity_at: Instant::now(),
                        last_observed_requests: 0,
                        replicas: HashMap::new(),
                        replica_roles: HashMap::new(),
                        replica_origin_points: HashMap::new(),
                        replica_boot_disks: HashMap::new(),
                    },
                );
            }
            report.restored_services = map.len();
        }

        // 2. Reconcile persisted replicas against live Virtax machines.
        let mut orphan_machines_to_clean = Vec::new();

        for rep in stored_replicas {
            let Some(placed) = backend_machine_map.remove(&rep.machine_id) else {
                // Machine disappeared from Virtax while sluiced was down.
                self.store.delete_replica(&rep.machine_id)?;
                report.removed_stale_replica_rows += 1;
                continue;
            };

            let svc_exists = service_names.contains(&rep.service_name);
            let is_orphan_phase = matches!(
                rep.phase,
                ReplicaPhase::Draining | ReplicaPhase::Quiesced | ReplicaPhase::Faulted
            );
            if !svc_exists || rep.role == "drill" || is_orphan_phase {
                orphan_machines_to_clean.push(rep.machine_id.clone());
                self.store.delete_replica(&rep.machine_id)?;
                continue;
            }

            let vm_phase = Phase::try_from(placed.phase).unwrap_or(Phase::Stopped);
            let reconciled_phase = match vm_phase {
                Phase::Running => {
                    if rep.phase == ReplicaPhase::Warming && !self.config.auto_promote_on_running {
                        ReplicaPhase::Warming
                    } else {
                        ReplicaPhase::Healthy
                    }
                }
                Phase::Hibernated => ReplicaPhase::Hibernated,
                Phase::Stopped | Phase::Paused => {
                    orphan_machines_to_clean.push(rep.machine_id.clone());
                    self.store.delete_replica(&rep.machine_id)?;
                    continue;
                }
            };

            let overlay_ip = extract_overlay_ip(&placed).unwrap_or(rep.overlay_ip);
            let boot_disk = extract_boot_disk_id(&placed).or(rep.boot_disk_id.clone());

            {
                let mut services = self.lock_services();
                if let Some(runtime) = services.get_mut(&rep.service_name) {
                    let replica_state = ReplicaState::new(
                        rep.machine_id.clone(),
                        rep.revision_id.clone(),
                        BackendEndpoint {
                            addr: SocketAddr::new(IpAddr::V4(overlay_ip), rep.app_port),
                            machine_id: rep.machine_id.clone(),
                            transport: rep.transport,
                            protocol: runtime.spec.protocol,
                        },
                        reconciled_phase,
                    );
                    runtime
                        .replicas
                        .insert(rep.machine_id.clone(), replica_state);
                    runtime
                        .replica_roles
                        .insert(rep.machine_id.clone(), rep.role.clone());
                    runtime
                        .replica_origin_points
                        .insert(rep.machine_id.clone(), rep.origin_point_id.clone());
                    runtime
                        .replica_boot_disks
                        .insert(rep.machine_id.clone(), boot_disk.clone());
                }
            }
            self.store
                .update_replica_phase(&rep.machine_id, reconciled_phase)?;
            report.reattached_replicas += 1;
        }

        // 3. Inspect any Virtax-labeled managed VMs NOT tracked in SQLite (for example crash mid-drill or mid-fork).
        for (machine_id, placed) in backend_machine_map.drain() {
            let role = placed
                .labels
                .get(LABEL_ROLE)
                .map(String::as_str)
                .unwrap_or("");
            let svc_label = placed.labels.get(LABEL_SERVICE);

            let should_remove = role == "drill"
                || svc_label.is_none_or(|s| !service_names.contains(s))
                || matches!(
                    Phase::try_from(placed.phase).unwrap_or(Phase::Stopped),
                    Phase::Stopped | Phase::Paused
                );

            if should_remove {
                orphan_machines_to_clean.push(machine_id);
            } else if let Some(svc_name) = svc_label {
                // Live managed replica belonging to an existing service whose SQLite insert crashed before commit:
                // re-adopt it so zero running production VMs become unaccounted.
                let rev = placed
                    .labels
                    .get(LABEL_REVISION)
                    .cloned()
                    .unwrap_or_else(|| "v1".to_owned());
                let Some(overlay_ip) = extract_overlay_ip(&placed) else {
                    tracing::warn!(
                        %machine_id,
                        service = %svc_name,
                        "skipping adoption of managed machine missing IPv4 overlay address"
                    );
                    continue;
                };
                let phase = match Phase::try_from(placed.phase).unwrap_or(Phase::Running) {
                    Phase::Hibernated => ReplicaPhase::Hibernated,
                    _ => ReplicaPhase::Healthy,
                };
                let boot_disk = extract_boot_disk_id(&placed);
                let origin_point = placed.from.clone();

                let app_port = {
                    let mut services = self.lock_services();
                    if let Some(runtime) = services.get_mut(svc_name) {
                        let port = runtime.spec.app_port;
                        let replica_state = ReplicaState::new(
                            machine_id.clone(),
                            rev.clone(),
                            BackendEndpoint {
                                addr: SocketAddr::new(IpAddr::V4(overlay_ip), port),
                                machine_id: machine_id.clone(),
                                transport: runtime.spec.transport,
                                protocol: runtime.spec.protocol,
                            },
                            phase,
                        );
                        runtime.replicas.insert(machine_id.clone(), replica_state);
                        runtime
                            .replica_roles
                            .insert(machine_id.clone(), role.to_owned());
                        runtime
                            .replica_origin_points
                            .insert(machine_id.clone(), origin_point.clone());
                        runtime
                            .replica_boot_disks
                            .insert(machine_id.clone(), boot_disk.clone());
                        Some((port, runtime.spec.transport))
                    } else {
                        None
                    }
                };
                if let Some((port, transport)) = app_port {
                    self.store.upsert_replica(&StoredReplica {
                        machine_id: machine_id.clone(),
                        service_name: svc_name.clone(),
                        revision_id: rev,
                        role: role.to_owned(),
                        overlay_ip,
                        app_port: port,
                        phase,
                        origin_point_id: origin_point,
                        boot_disk_id: boot_disk,
                        transport,
                        created_at_ms: now_unix_ms(),
                    })?;
                    report.reattached_replicas += 1;
                }
            }
        }

        // 4. Clean up all identified orphan/drill/leftover machines (awaiting settled Stopped before Remove) and their disks.
        for orphan_id in orphan_machines_to_clean {
            match stop_and_remove_machine_settled(
                self.backend.as_ref(),
                &orphan_id,
                true,
                None,
                Duration::from_secs(20),
            )
            .await
            {
                Ok(removed_disks) => {
                    report.removed_orphan_disks.extend(removed_disks);
                    report.removed_orphan_machines.push(orphan_id);
                }
                Err(err) => {
                    tracing::warn!(%orphan_id, %err, "failed to stop/remove orphan machine during reconciliation");
                }
            }
        }

        // 5. Reconcile Points & orphan disks across all persisted services and unknown services.
        let mut protected_points = HashSet::new();
        for svc in &stored_services {
            if let Some(ref gid) = svc.golden_point_id {
                protected_points.insert(gid.clone());
            }
            let _ = self
                .disk_bank
                .purge_stale_for_service(
                    &svc.spec.name,
                    svc.golden_point_id.as_deref(),
                    self.backend.as_ref(),
                )
                .await;
            let protected_disks = self.disk_bank.all_tracked_disks();
            let gc = self
                .points
                .budget_guard()
                .enforce_retention_and_gc(
                    &svc.spec.name,
                    svc.spec.max_retained_points,
                    &protected_points,
                    &protected_disks,
                    self.backend.as_ref(),
                    self.store.as_ref(),
                )
                .await?;
            report.removed_orphan_points.extend(gc.removed_points);
            report.removed_orphan_disks.extend(gc.removed_orphan_disks);
        }

        // Clean up any Points belonging to removed services or unfinished golden-candidate captures.
        for pt in backend_points {
            let svc_label = pt.labels.get(LABEL_SERVICE);
            let belongs_to_unknown = svc_label.is_none_or(|s| !service_names.contains(s));
            let stored_entry = self
                .store
                .list_points(svc_label.map(String::as_str))?
                .into_iter()
                .find(|sp| sp.point_id == pt.id);
            let failed_candidate = stored_entry.as_ref().is_some_and(|sp| !sp.drill_passed);

            if belongs_to_unknown || failed_candidate {
                if pt.pinned.is_some() {
                    let _ = self.backend.unpin_point(&pt.id).await;
                }
                if self.backend.remove_point(&pt.id).await.is_ok() {
                    let _ = self.store.delete_point(&pt.id);
                    report.removed_orphan_points.push(pt.id);
                }
            }
        }

        // Final sweep of unused Sluice-managed disks not referenced by any retained point, live VM, or DiskBank.
        let mut valid_disks = self.disk_bank.all_tracked_disks();
        for pt in self.backend.list_points(managed_filter.clone()).await? {
            for pd in pt.disks {
                valid_disks.insert(pd.disk);
            }
        }
        for m in self.backend.list_machines(managed_filter.clone()).await? {
            if let Some(d) = extract_boot_disk_id(&m) {
                valid_disks.insert(d);
            }
        }
        for disk in self.backend.list_disks(Some(true), managed_filter).await? {
            let has_service_label = disk
                .labels
                .get(LABEL_SERVICE)
                .is_some_and(|s| !s.trim().is_empty());
            if has_service_label
                && !valid_disks.contains(&disk.id)
                && self.backend.remove_disk(&disk.id).await.is_ok()
            {
                let _ = self.store.delete_disk_bank_entry(&disk.id);
                report.removed_orphan_disks.push(disk.id);
            }
        }

        self.rebuild_routing_snapshot();

        let _ = self.events.emit(
            "_cluster",
            ReceiptEventKind::ReconciledAfterRestart,
            None,
            None,
            serde_json::to_value(&report).unwrap_or_else(|_| json!({})),
        );

        Ok(report)
    }

    /// Registers or updates a declarative `ServiceSpec`.
    pub fn upsert_service(&self, spec: ServiceSpec) -> Result<ServiceStatusSummary, CtrlError> {
        spec.validate()?;

        let stored = {
            let mut services = self.lock_services();
            let entry = services.entry(spec.name.clone()).or_insert_with(|| {
                let hold_gate = self.build_hold_gate(&spec);
                ServiceRuntime {
                    spec: spec.clone(),
                    active_revision: "v1".to_owned(),
                    canary_revision: None,
                    canary_weight: 0,
                    sticky: None,
                    golden_point_id: None,
                    golden_source_disk_id: None,
                    base_image: String::new(),
                    registry_credential: self.config.default_registry_credential.clone(),
                    base_command: Vec::new(),
                    base_args: Vec::new(),
                    guest_service: self.config.default_guest_service.clone(),
                    hold_gate,
                    slo_trackers: HashMap::new(),
                    last_activity_at: Instant::now(),
                    last_observed_requests: 0,
                    replicas: HashMap::new(),
                    replica_roles: HashMap::new(),
                    replica_origin_points: HashMap::new(),
                    replica_boot_disks: HashMap::new(),
                }
            });
            if entry.spec.canary_slo != spec.canary_slo {
                entry.slo_trackers.clear();
            }
            entry.spec = spec.clone();
            entry.to_stored_service()
        };

        self.store.upsert_service(&stored)?;
        self.metrics.ensure_service(&spec.name);
        self.rebuild_service_routing_snapshot(&spec.name);
        self.service_status(&spec.name)
    }

    pub fn list_services(&self) -> Vec<ServiceStatusSummary> {
        let names: Vec<String> = {
            let services = self.lock_services();
            let mut keys: Vec<String> = services.keys().cloned().collect();
            keys.sort();
            keys
        };
        names
            .into_iter()
            .filter_map(|name| self.service_status(&name).ok())
            .collect()
    }

    pub fn service_names(&self) -> Vec<String> {
        let services = self.lock_services();
        let mut keys: Vec<String> = services.keys().cloned().collect();
        keys.sort();
        keys
    }

    pub fn service_status(&self, service_name: &str) -> Result<ServiceStatusSummary, CtrlError> {
        let services = self.lock_services();
        let runtime = services
            .get(service_name)
            .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;

        let mut replicas: Vec<ReplicaStatusView> = runtime
            .replicas
            .values()
            .map(|r| {
                let overlay_ip = match r.endpoint.addr.ip() {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
                };
                ReplicaStatusView {
                    id: r.id.clone(),
                    revision_id: r.revision_id.clone(),
                    role: runtime
                        .replica_roles
                        .get(&r.id)
                        .cloned()
                        .unwrap_or_else(|| "primary".to_owned()),
                    overlay_ip,
                    app_port: r.endpoint.addr.port(),
                    phase: r.phase(),
                    in_flight: r.in_flight(),
                    active_ws: r.active_ws(),
                    total_requests: r.total_requests(),
                    transport: r.endpoint.transport,
                    origin_point_id: runtime
                        .replica_origin_points
                        .get(&r.id)
                        .cloned()
                        .flatten(),
                }
            })
            .collect();
        replicas.sort_by(|a, b| a.id.cmp(&b.id));

        let hg = runtime.hold_gate.stats();
        let disk_bank_available = runtime
            .golden_point_id
            .as_deref()
            .map_or(0, |pt| self.disk_bank.available_for(service_name, pt));
        let summary_name = runtime.spec.name.clone();
        let summary_spec = runtime.spec.clone();
        let active_revision = runtime.active_revision.clone();
        let canary_revision = runtime.canary_revision.clone();
        let canary_weight = runtime.canary_weight;
        let golden_point_id = runtime.golden_point_id.clone();
        drop(services);

        let slo = self.service_slo_status(service_name);

        Ok(ServiceStatusSummary {
            name: summary_name,
            spec: summary_spec,
            active_revision,
            canary_revision,
            canary_weight,
            golden_point_id,
            disk_bank_available,
            hold_gate: HoldGateStatusView {
                held_count: hg.held_count,
                max_held_requests: hg.max_held_requests,
                wake_triggers: hg.wake_triggers,
                coalesced_requests: hg.coalesced_requests,
                overflow_rejections: hg.overflow_rejections,
            },
            slo,
            replicas,
        })
    }

    /// Returns the `Arc<ReplicaState>` for a machine if managed by this orchestrator.
    pub fn get_replica_state(&self, service_name: &str, machine_id: &str) -> Option<Arc<ReplicaState>> {
        self.lock_services()
            .get(service_name)
            .and_then(|r| r.replicas.get(machine_id).cloned())
    }

    /// Registers an already-running or warming replica directly (useful for explicit topology wiring and tests).
    pub fn attach_replica(
        &self,
        service_name: &str,
        revision_id: &str,
        role: &str,
        replica: Arc<ReplicaState>,
        origin_point_id: Option<String>,
        boot_disk_id: Option<String>,
    ) -> Result<(), CtrlError> {
        let overlay_ip = match replica.endpoint.addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
        let app_port = replica.endpoint.addr.port();
        let phase = replica.phase();
        let transport = replica.endpoint.transport;
        let machine_id = replica.id.clone();

        {
            let mut services = self.lock_services();
            let runtime = services
                .get_mut(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            runtime.replicas.insert(machine_id.clone(), replica);
            runtime
                .replica_roles
                .insert(machine_id.clone(), role.to_owned());
            runtime
                .replica_origin_points
                .insert(machine_id.clone(), origin_point_id.clone());
            runtime
                .replica_boot_disks
                .insert(machine_id.clone(), boot_disk_id.clone());
        }

        self.store.upsert_replica(&StoredReplica {
            machine_id,
            service_name: service_name.to_owned(),
            revision_id: revision_id.to_owned(),
            role: role.to_owned(),
            overlay_ip,
            app_port,
            phase,
            origin_point_id,
            boot_disk_id,
            transport,
            created_at_ms: now_unix_ms(),
        })?;
        self.rebuild_service_routing_snapshot(service_name);
        Ok(())
    }

    /// Processes a cryptographically verified `BeaconEvent` (received from `sluice-hostd` over
    /// `SO_PEERCRED` UDS or HMAC loopback), promoting `Warming -> Healthy` and releasing `HoldGate`.
    pub fn process_beacon(&self, event: BeaconEvent) -> Result<bool, CtrlError> {
        let mut promoted = false;
        let mut cached_pending = false;
        let mut matched_service: Option<String> = None;
        let mut matched_revision: Option<String> = None;
        let mut matched_role: Option<String> = None;
        let mut hold_gate_to_notify: Option<Arc<HoldGate>> = None;

        {
            let services = self.lock_services();
            for (svc_name, runtime) in services.iter() {
                if let Some(replica) = runtime.replicas.get(&event.machine_id) {
                    matched_service = Some(svc_name.clone());
                    matched_revision = Some(replica.revision_id.clone());
                    matched_role = runtime.replica_roles.get(&event.machine_id).cloned();

                    if event.app_ready && replica.phase() == ReplicaPhase::Warming {
                        replica.set_phase(ReplicaPhase::Healthy);
                        promoted = true;
                        hold_gate_to_notify = Some(Arc::clone(&runtime.hold_gate));
                    }
                    break;
                }
            }
            if matched_service.is_none() && event.app_ready {
                self.record_pending_ready_beacon(event.machine_id.clone());
                cached_pending = true;
            }
        }

        let service_for_event = matched_service
            .clone()
            .or_else(|| event.labels.get(LABEL_SERVICE).cloned())
            .unwrap_or_else(|| "_unknown".to_owned());

        let _ = self.events.emit(
            &service_for_event,
            ReceiptEventKind::BeaconVerified,
            Some(event.machine_id.clone()),
            matched_revision.clone(),
            json!({
                "overlay_ip": event.overlay_ip.to_string(),
                "app_port": event.app_port,
                "app_ready": event.app_ready,
                "restored_seq": event.restored_seq,
                "restored_why": event.restored_why,
                "promoted": promoted,
                "cached_pending": cached_pending,
            }),
        );

        if promoted {
            self.store
                .update_replica_phase(&event.machine_id, ReplicaPhase::Healthy)?;
            if matched_role.as_deref() == Some("burst") {
                let _ = self.events.emit(
                    &service_for_event,
                    ReceiptEventKind::BurstForkReady,
                    Some(event.machine_id.clone()),
                    matched_revision,
                    json!({
                        "overlay_ip": event.overlay_ip.to_string(),
                        "restored_seq": event.restored_seq,
                        "promoted_via": "beacon",
                    }),
                );
            }
            if let Some(hg) = hold_gate_to_notify {
                hg.notify_ready();
            }
            self.readiness_notify.notify_waiters();
        }

        Ok(promoted)
    }

    fn promote_machine_if_warming(&self, machine_id: &str) {
        let mut promoted_svc: Option<(String, String, Arc<HoldGate>)> = None;
        {
            let services = self.lock_services();
            for (svc_name, runtime) in services.iter() {
                if let Some(replica) = runtime.replicas.get(machine_id)
                    && replica.phase() == ReplicaPhase::Warming
                {
                    replica.set_phase(ReplicaPhase::Healthy);
                    promoted_svc = Some((
                        svc_name.clone(),
                        replica.revision_id.clone(),
                        Arc::clone(&runtime.hold_gate),
                    ));
                    break;
                }
            }
        }
        if let Some((_svc, _rev, hg)) = promoted_svc {
            let _ = self
                .store
                .update_replica_phase(machine_id, ReplicaPhase::Healthy);
            hg.notify_ready();
            self.readiness_notify.notify_waiters();
        }
    }

    async fn wait_for_replica_healthy(
        &self,
        replica: &Arc<ReplicaState>,
        timeout: Duration,
    ) -> Result<(), CtrlError> {
        if replica.phase() == ReplicaPhase::Healthy {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.readiness_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if replica.phase() == ReplicaPhase::Healthy {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CtrlError::ReadinessTimeout {
                    machine_id: replica.id.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// Mechanically fences `in_flight == 0 && active_ws == 0` before calling `Machine.Stop`,
    /// awaiting settled `Phase::Stopped` before `Machine.Remove` and disk/SQLite cleanup.
    pub async fn fence_and_stop_replica(
        &self,
        replica: &Arc<ReplicaState>,
        drain_policy: DrainPolicy,
        remove_after_stop: bool,
    ) -> Result<DrainedReplicaSummary, CtrlError> {
        let outcome = self.proxy.drain_replica(replica, drain_policy).await;
        let summary = drain_outcome_to_summary(&replica.id, outcome);

        // Mechanical drain fence: only stop the VM AFTER drain completes (or times out).
        let force = !summary.drained;
        let stop_timeout = Duration::from_millis(drain_policy.drain_timeout_ms)
            .clamp(Duration::from_secs(10), Duration::from_secs(30));

        if remove_after_stop {
            if let Err(err) = stop_and_remove_machine_settled(
                self.backend.as_ref(),
                &replica.id,
                force,
                Some(drain_policy.drain_timeout_ms),
                stop_timeout,
            )
            .await
            {
                tracing::warn!(machine_id = %replica.id, %err, "failed to remove stopped replica");
            }
            let _ = self.store.delete_replica(&replica.id);
        } else {
            let _ = self
                .backend
                .stop_machine(&replica.id, force, Some(drain_policy.drain_timeout_ms))
                .await;
            let _ = wait_for_machine_phase(
                self.backend.as_ref(),
                &replica.id,
                Phase::Stopped,
                stop_timeout,
            )
            .await;
            let _ = self
                .store
                .update_replica_phase(&replica.id, ReplicaPhase::Quiesced);
        }

        Ok(summary)
    }

    async fn provision_revision_replicas(
        &self,
        req: ProvisionRequest<'_>,
    ) -> Result<Vec<Arc<ReplicaState>>, CtrlError> {
        let ProvisionRequest {
            service_name,
            revision,
            role,
            count,
            image,
            registry_credential,
            disk_id,
            point_id,
            cpus,
            memory_bytes,
            command,
            args,
            guest_service,
        } = req;
        let (
            spec,
            fallback_image,
            fallback_cred,
            fallback_cmd,
            fallback_args,
            fallback_guest_svc,
        ) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            (
                rt.spec.clone(),
                rt.base_image.clone(),
                rt.registry_credential
                    .clone()
                    .or_else(|| self.config.default_registry_credential.clone()),
                rt.base_command.clone(),
                rt.base_args.clone(),
                rt.guest_service
                    .clone()
                    .or_else(|| self.config.default_guest_service.clone()),
            )
        };

        let resolved_cred = registry_credential
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(fallback_cred);
        let resolved_cmd = if command.is_empty() {
            fallback_cmd
        } else {
            command.to_vec()
        };
        let resolved_args = if args.is_empty() {
            fallback_args
        } else {
            args.to_vec()
        };
        let resolved_guest_svc = guest_service
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(fallback_guest_svc);
        let guest_services: Vec<GuestServiceSpec> = resolved_guest_svc
            .as_ref()
            .map(|svc_name| {
                let hostd_base = self
                    .config
                    .hostd_url
                    .as_deref()
                    .unwrap_or("http://10.64.255.205:7490")
                    .trim_end_matches('/');
                vec![GuestServiceSpec {
                    service: svc_name.clone(),
                    config_json: Some(
                        json!({
                            "app_port": spec.app_port,
                            "hostd_url": format!("{hostd_base}/v1/ready"),
                        })
                        .to_string(),
                    ),
                }]
            })
            .unwrap_or_default();

        let max_allowed = spec
            .scale
            .max_replicas
            .min(sluice_proto::MAX_SCALE_REPLICAS);
        if count == 0 || count > max_allowed {
            return Err(CtrlError::InvalidArgument(format!(
                "replicas ({count}) must be between 1 and max_replicas ({max_allowed})"
            )));
        }
        let mut created = Vec::with_capacity(count as usize);

        for idx in 0..count {
            let vm_name = format!("{service_name}-{revision}-{role}-{idx}");
            let (placed, boot_disk, origin_point) = if let Some(pt_id) = point_id {
                let point = self.backend.get_point(pt_id).await?;
                let fork = self
                    .disk_bank
                    .create_from_point_with_fallback(
                        &spec,
                        &point,
                        revision,
                        role,
                        vm_name,
                        self.backend.as_ref(),
                    )
                    .await?;
                (fork.placed, Some(fork.disk_id), Some(pt_id.to_owned()))
            } else {
                let resolved_disk_id = if let Some(existing_disk) = disk_id {
                    let copy_labels = BTreeMap::from([
                        (LABEL_MANAGED.to_owned(), "true".to_owned()),
                        (LABEL_SERVICE.to_owned(), spec.name.clone()),
                        (LABEL_REVISION.to_owned(), revision.to_owned()),
                        (LABEL_ROLE.to_owned(), role.to_owned()),
                    ]);
                    let copied = self
                        .backend
                        .copy_disk(
                            existing_disk,
                            Some(format!("{vm_name}-disk")),
                            copy_labels,
                        )
                        .await?;
                    self.backend.wait_disk_ready(&copied.id).await?.id
                } else {
                    let img = image
                        .filter(|s| !s.is_empty())
                        .or_else(|| (!fallback_image.is_empty()).then_some(fallback_image.as_str()))
                        .unwrap_or("sluice-demo-app:latest");
                    let disk_labels = BTreeMap::from([
                        (LABEL_MANAGED.to_owned(), "true".to_owned()),
                        (LABEL_SERVICE.to_owned(), spec.name.clone()),
                        (LABEL_REVISION.to_owned(), revision.to_owned()),
                        (LABEL_ROLE.to_owned(), role.to_owned()),
                    ]);
                    let disk = self
                        .backend
                        .create_disk_from_image(
                            img,
                            resolved_cred.clone(),
                            Some(format!("{vm_name}-disk")),
                            disk_labels,
                        )
                        .await?;
                    self.backend.wait_disk_ready(&disk.id).await?.id
                };

                let labels = BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), spec.name.clone()),
                    (LABEL_REVISION.to_owned(), revision.to_owned()),
                    (LABEL_ROLE.to_owned(), role.to_owned()),
                    (LABEL_APP_PORT.to_owned(), spec.app_port.to_string()),
                ]);
                let placed = self
                    .backend
                    .create_machine(CreateMachineSpec {
                        name: vm_name,
                        source: MachineSource::OciDisk {
                            disk_id: resolved_disk_id.clone(),
                            cpus: cpus.unwrap_or(DEFAULT_MACHINE_CPUS),
                            memory_bytes: memory_bytes.unwrap_or(DEFAULT_MACHINE_MEMORY_BYTES),
                            command: resolved_cmd.clone(),
                            args: resolved_args.clone(),
                            guest_services: guest_services.clone(),
                        },
                        network_id: spec.network_id.clone(),
                        egress: spec.egress_mode.clone(),
                        labels,
                        tags: vec!["sluice".to_owned(), role.to_owned()],
                        on_worker: None,
                    })
                    .await?;
                (placed, Some(resolved_disk_id), None)
            };

            // Virtax Machine.Create auto-starts with wanted=Running; await settled Running instead of calling Machine.Start.
            let running = wait_for_machine_phase(
                self.backend.as_ref(),
                &placed.id,
                Phase::Running,
                Duration::from_secs(45),
            )
            .await?;
            let overlay_ip = extract_overlay_ip(&running)
                .or_else(|| extract_overlay_ip(&placed))
                .ok_or_else(|| CtrlError::BackendRpc {
                    op: "extract_overlay_ip",
                    detail: format!(
                        "machine {} has no assigned IPv4 overlay address",
                        placed.id
                    ),
                })?;
            let initial_phase = if self.config.auto_promote_on_running {
                ReplicaPhase::Healthy
            } else {
                ReplicaPhase::Warming
            };

            let replica = ReplicaState::new(
                placed.id.clone(),
                revision.to_owned(),
                BackendEndpoint {
                    addr: SocketAddr::new(IpAddr::V4(overlay_ip), spec.app_port),
                    machine_id: placed.id.clone(),
                    transport: spec.transport,
                    protocol: spec.protocol,
                },
                initial_phase,
            );

            self.store.upsert_replica(&StoredReplica {
                machine_id: placed.id.clone(),
                service_name: service_name.to_owned(),
                revision_id: revision.to_owned(),
                role: role.to_owned(),
                overlay_ip,
                app_port: spec.app_port,
                phase: initial_phase,
                origin_point_id: origin_point.clone(),
                boot_disk_id: boot_disk.clone(),
                transport: spec.transport,
                created_at_ms: now_unix_ms(),
            })?;

            let mut promoted_from_pending = false;
            let mut hold_gate_to_notify: Option<Arc<HoldGate>> = None;
            {
                let mut services = self.lock_services();
                if let Some(rt) = services.get_mut(service_name) {
                    if let Some(img) = image
                        && !img.is_empty()
                    {
                        rt.base_image = img.to_owned();
                    }
                    if resolved_cred.is_some() {
                        rt.registry_credential = resolved_cred.clone();
                    }
                    if !command.is_empty() {
                        rt.base_command = command.to_vec();
                    }
                    if !args.is_empty() {
                        rt.base_args = args.to_vec();
                    }
                    if guest_service.is_some() {
                        rt.guest_service = resolved_guest_svc.clone();
                    }
                    if replica.phase() == ReplicaPhase::Warming
                        && self.take_pending_ready_beacon(&placed.id)
                    {
                        replica.set_phase(ReplicaPhase::Healthy);
                        promoted_from_pending = true;
                        hold_gate_to_notify = Some(Arc::clone(&rt.hold_gate));
                    }
                    rt.last_activity_at = Instant::now();
                    rt.replicas.insert(placed.id.clone(), Arc::clone(&replica));
                    rt.replica_roles.insert(placed.id.clone(), role.to_owned());
                    rt.replica_origin_points
                        .insert(placed.id.clone(), origin_point);
                    rt.replica_boot_disks.insert(placed.id.clone(), boot_disk);
                }
            }

            if promoted_from_pending {
                self.store
                    .update_replica_phase(&placed.id, ReplicaPhase::Healthy)?;
                if let Some(hg) = hold_gate_to_notify {
                    hg.notify_ready();
                }
                self.readiness_notify.notify_waiters();
            }

            created.push(replica);
        }

        Ok(created)
    }

    /// Deploys a revision, optionally capturing & dry-boot-drilling a golden Point and cutting over.
    pub async fn deploy_revision(
        &self,
        service_name: &str,
        req: DeployRequest,
    ) -> Result<DeployResponse, CtrlError> {
        if req.revision.trim().is_empty() {
            return Err(CtrlError::InvalidArgument(
                "revision must not be empty".to_owned(),
            ));
        }
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let spec = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            rt.spec.clone()
        };

        let replica_count = match req.replicas {
            Some(n) if n == 0 || n > spec.scale.max_replicas => {
                return Err(CtrlError::InvalidArgument(format!(
                    "replicas ({n}) must be between 1 and max_replicas ({})",
                    spec.scale.max_replicas
                )));
            }
            Some(n) => n,
            None => spec.scale.min_replicas.max(1).min(spec.scale.max_replicas),
        };
        let created = self
            .provision_revision_replicas(ProvisionRequest {
                service_name,
                revision: &req.revision,
                role: "primary",
                count: replica_count,
                image: req.image.as_deref(),
                registry_credential: req.registry_credential.as_deref(),
                disk_id: req.disk_id.as_deref(),
                point_id: req.point_id.as_deref(),
                cpus: req.cpus,
                memory_bytes: req.memory_bytes,
                command: &req.command,
                args: &req.args,
                guest_service: req.guest_service.as_deref(),
            })
            .await?;

        let machine_ids: Vec<String> = created.iter().map(|r| r.id.clone()).collect();

        let mut golden_point_id = None;
        let mut restore_drill = None;

        if req.capture_point
            && let Some(first) = created.first()
        {
            let (pt, drill, _gc) = self
                .points
                .capture_and_promote_golden(&spec, &first.id, &req.revision)
                .await?;
            let frozen_disk = pt.disks.first().map(|d| d.disk.clone());
            {
                let mut services = self.lock_services();
                if let Some(rt) = services.get_mut(service_name) {
                    rt.golden_point_id = Some(pt.id.clone());
                    rt.golden_source_disk_id = frozen_disk;
                }
            }
            golden_point_id = Some(pt.id);
            restore_drill = Some(drill);
        }

        if req.cutover {
            self.execute_cutover_to_replicas(service_name, &req.revision, created, true)
                .await?;
        } else {
            self.rebuild_service_routing_snapshot(service_name);
        }

        Ok(DeployResponse {
            service: service_name.to_owned(),
            revision: req.revision,
            machines: machine_ids,
            cutover_performed: req.cutover,
            golden_point_id,
            restore_drill,
        })
    }

    /// Performs an atomic hitless cutover to `req.to_revision`, draining replaced replicas before stopping.
    pub async fn cutover(
        &self,
        service_name: &str,
        req: CutoverRequest,
    ) -> Result<CutoverResponse, CtrlError> {
        if req.to_revision.trim().is_empty() {
            return Err(CtrlError::InvalidArgument(
                "to_revision must not be empty".to_owned(),
            ));
        }
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let (spec, existing_active, existing_quiesced) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let active: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| {
                    r.revision_id == req.to_revision
                        && matches!(r.phase(), ReplicaPhase::Healthy | ReplicaPhase::Warming)
                })
                .cloned()
                .collect();
            let quiesced: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| {
                    r.revision_id == req.to_revision && r.phase() == ReplicaPhase::Quiesced
                })
                .cloned()
                .collect();
            (rt.spec.clone(), active, quiesced)
        };

        if let Some(requested) = req.replicas
            && (requested == 0 || requested > spec.scale.max_replicas)
        {
            return Err(CtrlError::InvalidArgument(format!(
                "replicas ({requested}) must be between 1 and max_replicas ({})",
                spec.scale.max_replicas
            )));
        }

        let target_replicas = if !existing_active.is_empty() && req.replicas.is_none() {
            existing_active
        } else if !existing_quiesced.is_empty() && req.replicas.is_none() {
            // Reactivate kept (--keep-old) Quiesced replicas whose Virtax VMs are still Running.
            let mut reactivated = Vec::with_capacity(existing_quiesced.len());
            for rep in existing_quiesced {
                let alive = self
                    .backend
                    .get_machine(&rep.id)
                    .await
                    .is_ok_and(|placed| placed.phase() == Phase::Running);
                if alive {
                    rep.set_phase(ReplicaPhase::Healthy);
                    self.store
                        .update_replica_phase(&rep.id, ReplicaPhase::Healthy)?;
                    reactivated.push(rep);
                }
            }
            if !reactivated.is_empty() {
                reactivated
            } else {
                let count = req
                    .replicas
                    .unwrap_or_else(|| spec.scale.min_replicas.max(1).min(spec.scale.max_replicas));
                self.provision_revision_replicas(ProvisionRequest {
                    service_name,
                    revision: &req.to_revision,
                    role: "primary",
                    count,
                    image: req.image.as_deref(),
                    registry_credential: req.registry_credential.as_deref(),
                    disk_id: req.disk_id.as_deref(),
                    point_id: req.point_id.as_deref(),
                    cpus: None,
                    memory_bytes: None,
                    command: &req.command,
                    args: &req.args,
                    guest_service: req.guest_service.as_deref(),
                })
                .await?
            }
        } else {
            let count = req
                .replicas
                .unwrap_or_else(|| spec.scale.min_replicas.max(1).min(spec.scale.max_replicas));
            self.provision_revision_replicas(ProvisionRequest {
                service_name,
                revision: &req.to_revision,
                role: "primary",
                count,
                image: req.image.as_deref(),
                registry_credential: req.registry_credential.as_deref(),
                disk_id: req.disk_id.as_deref(),
                point_id: req.point_id.as_deref(),
                cpus: None,
                memory_bytes: None,
                command: &req.command,
                args: &req.args,
                guest_service: req.guest_service.as_deref(),
            })
            .await?
        };

        self.execute_cutover_to_replicas(
            service_name,
            &req.to_revision,
            target_replicas,
            req.stop_old,
        )
        .await
    }

    /// Executes bounded concurrent rolling cutovers across multiple services with per-service
    /// isolation and an aggregate receipt.
    pub async fn cutover_batch(
        self: &Arc<Self>,
        req: CutoverBatchRequest,
    ) -> Result<CutoverBatchResponse, CtrlError> {
        if req.items.is_empty() {
            return Err(CtrlError::InvalidArgument(
                "cutover-batch items must not be empty".to_owned(),
            ));
        }
        if req.items.len() > MAX_BATCH_CUTOVER_ITEMS {
            return Err(CtrlError::InvalidArgument(format!(
                "cutover-batch items ({}) exceeds maximum ({MAX_BATCH_CUTOVER_ITEMS})",
                req.items.len()
            )));
        }
        let max_concurrency = match req.max_concurrency {
            Some(0) => {
                return Err(CtrlError::InvalidArgument(
                    "cutover-batch max_concurrency must be >= 1".to_owned(),
                ));
            }
            Some(n) => n.min(MAX_BATCH_CUTOVER_CONCURRENCY),
            None => DEFAULT_BATCH_CUTOVER_CONCURRENCY,
        };

        let mut seen = HashSet::with_capacity(req.items.len());
        for item in &req.items {
            if item.service.trim().is_empty() {
                return Err(CtrlError::InvalidArgument(
                    "cutover-batch item service must not be empty".to_owned(),
                ));
            }
            if !seen.insert(item.service.clone()) {
                return Err(CtrlError::InvalidArgument(format!(
                    "duplicate service {:?} in cutover-batch request",
                    item.service
                )));
            }
        }

        let batch_started = Instant::now();
        let batch_start_ns = now_unix_nanos();
        let batch_sem = Arc::new(Semaphore::new(max_concurrency));
        let global_sem = Arc::clone(&self.batch_cutover_semaphore);
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let total_services = req.items.len();

        let mut handles = Vec::with_capacity(total_services);
        for item in req.items {
            let service_name = item.service.clone();
            let per_batch_permit = Arc::clone(&batch_sem).acquire_owned().await.ok();
            let global_permit = Arc::clone(&global_sem).acquire_owned().await.ok();
            let orch = Arc::clone(self);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let handle = tokio::spawn(async move {
                let _per_batch_permit = per_batch_permit;
                let _global_permit = global_permit;
                let _active_guard = BatchConcurrencyGuard::enter(active, &peak);
                let item_started = Instant::now();
                let outcome = orch.cutover(&item.service, item.request).await;
                let elapsed_ms = item_started.elapsed().as_millis() as u64;
                match outcome {
                    Ok(resp) => CutoverBatchItemResult {
                        service: item.service,
                        ok: true,
                        elapsed_ms,
                        cutover: Some(resp),
                        error: None,
                    },
                    Err(err) => CutoverBatchItemResult {
                        service: item.service,
                        ok: false,
                        elapsed_ms,
                        cutover: None,
                        error: Some(err.to_string()),
                    },
                }
            });
            handles.push((service_name, handle));
        }

        let mut results = Vec::with_capacity(total_services);
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut total_dropped_streams = 0usize;

        for (service_name, handle) in handles {
            match handle.await {
                Ok(item_res) => {
                    if item_res.ok {
                        succeeded += 1;
                        if let Some(ref c) = item_res.cutover {
                            for dr in &c.drained_replicas {
                                total_dropped_streams = total_dropped_streams
                                    .saturating_add(dr.remaining_in_flight)
                                    .saturating_add(dr.remaining_ws);
                            }
                        }
                    } else {
                        failed += 1;
                    }
                    results.push(item_res);
                }
                Err(join_err) => {
                    failed += 1;
                    results.push(CutoverBatchItemResult {
                        service: service_name,
                        ok: false,
                        elapsed_ms: 0,
                        cutover: None,
                        error: Some(format!("cutover-batch worker panicked: {join_err}")),
                    });
                }
            }
        }

        let elapsed_ms = batch_started.elapsed().as_millis() as u64;
        let peak_concurrency = peak.load(Ordering::Acquire);

        if let Some(ref otlp) = self.otlp {
            let status = if failed == 0 && total_dropped_streams == 0 {
                OtlpSpanStatus::Ok
            } else {
                OtlpSpanStatus::Error(format!(
                    "batch cutover completed with failed={failed}, dropped_streams={total_dropped_streams}"
                ))
            };
            otlp.emit_span(OtlpSpan::finished(
                "cutover_batch",
                batch_start_ns,
                now_unix_nanos(),
                vec![
                    (
                        "sluice.total_services".to_owned(),
                        OtlpAttrValue::Int(total_services as i64),
                    ),
                    (
                        "sluice.succeeded".to_owned(),
                        OtlpAttrValue::Int(succeeded as i64),
                    ),
                    (
                        "sluice.failed".to_owned(),
                        OtlpAttrValue::Int(failed as i64),
                    ),
                    (
                        "sluice.peak_concurrency".to_owned(),
                        OtlpAttrValue::Int(peak_concurrency as i64),
                    ),
                    (
                        "sluice.dropped_streams".to_owned(),
                        OtlpAttrValue::Int(total_dropped_streams as i64),
                    ),
                    (
                        "sluice.elapsed_ms".to_owned(),
                        OtlpAttrValue::Int(elapsed_ms as i64),
                    ),
                ],
                status,
            ));
        }

        Ok(CutoverBatchResponse {
            total_services,
            succeeded,
            failed,
            max_concurrency,
            peak_concurrency,
            total_dropped_streams,
            elapsed_ms,
            results,
        })
    }

    async fn execute_cutover_to_replicas(
        &self,
        service_name: &str,
        new_revision: &str,
        new_replicas: Vec<Arc<ReplicaState>>,
        stop_old: bool,
    ) -> Result<CutoverResponse, CtrlError> {
        let cutover_started = Instant::now();
        let cutover_start_ns = now_unix_nanos();
        let (drain_policy, old_replicas_to_stop, old_boot_disks) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let retained_ids: HashSet<&str> = new_replicas.iter().map(|r| r.id.as_str()).collect();
            let old_reps: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| !retained_ids.contains(r.id.as_str()))
                .cloned()
                .collect();
            let old_disks: HashMap<String, Option<String>> = old_reps
                .iter()
                .map(|r| {
                    (
                        r.id.clone(),
                        rt.replica_boot_disks.get(&r.id).cloned().flatten(),
                    )
                })
                .collect();
            (rt.spec.drain, old_reps, old_disks)
        };

        // Prevent production blackout under beacon mode: when replacing live Healthy replicas,
        // wait until every target replica reaches Healthy BEFORE swapping the RoutingSnapshot.
        let has_existing_healthy = old_replicas_to_stop
            .iter()
            .any(|r| r.phase() == ReplicaPhase::Healthy);
        if has_existing_healthy {
            for rep in &new_replicas {
                self.wait_for_replica_healthy(rep, self.config.readiness_timeout)
                    .await?;
            }
        }

        let new_machine_ids: Vec<String> = new_replicas.iter().map(|r| r.id.clone()).collect();
        let _ = self.events.emit(
            service_name,
            ReceiptEventKind::CutoverStarted,
            new_machine_ids.first().cloned(),
            Some(new_revision.to_owned()),
            json!({
                "target_revision": new_revision,
                "new_machines": new_machine_ids,
            }),
        );

        // Atomic ArcSwap cutover + graceful drain fence across all replaced replicas.
        let report = self
            .proxy
            .cutover_service(
                service_name,
                new_revision.to_owned(),
                new_replicas.clone(),
                drain_policy,
            )
            .await?;

        let drained_summaries: Vec<DrainedReplicaSummary> = report
            .drained_replicas
            .iter()
            .map(|(id, outcome)| drain_outcome_to_summary(id, *outcome))
            .collect();
        let dropped_streams: u64 = drained_summaries
            .iter()
            .map(|d| (d.remaining_in_flight + d.remaining_ws) as u64)
            .sum();

        // Sync active SLO tracker installed by proxy.cutover_service into ServiceRuntime so
        // subsequent single-service route rebuilds preserve live SLO samples.
        let installed_slo = self
            .routing
            .load_full()
            .services
            .iter()
            .find(|s| s.spec.name == service_name)
            .and_then(|s| s.pools.iter().find(|p| p.revision_id == new_revision))
            .map(|p| Arc::clone(&p.slo));

        // CTR-3 WAL durability: durably commit active_revision = new_revision to SQLite WAL
        // BEFORE stopping or removing any replaced old replicas so SIGKILL mid-teardown
        // always reconciles onto live new_revision VMs.
        let stored_svc = {
            let mut services = self.lock_services();
            let rt = services
                .get_mut(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            rt.active_revision = new_revision.to_owned();
            rt.canary_revision = None;
            rt.canary_weight = 0;
            rt.last_activity_at = Instant::now();
            if let Some(slo) = installed_slo {
                rt.slo_trackers.insert(new_revision.to_owned(), slo);
            }
            for rep in &new_replicas {
                rt.replicas.insert(rep.id.clone(), Arc::clone(rep));
            }
            rt.to_stored_service()
        };
        self.store.upsert_service(&stored_svc)?;

        // Mechanically fenced: old replicas have ALREADY completed drain (in_flight == 0 && active_ws == 0).
        let stop_timeout = Duration::from_millis(drain_policy.drain_timeout_ms)
            .clamp(Duration::from_secs(10), Duration::from_secs(30));
        if stop_old {
            for old in &old_replicas_to_stop {
                let force = !old.is_drained();
                if let Err(err) = stop_and_remove_machine_settled(
                    self.backend.as_ref(),
                    &old.id,
                    force,
                    Some(drain_policy.drain_timeout_ms),
                    stop_timeout,
                )
                .await
                {
                    tracing::warn!(machine_id = %old.id, %err, "failed to stop/remove replaced cutover replica");
                }
                if let Some(Some(boot_disk)) = old_boot_disks.get(&old.id) {
                    let _ = self.backend.remove_disk(boot_disk).await;
                }
                let _ = self.store.delete_replica(&old.id);
            }
            let mut services = self.lock_services();
            if let Some(rt) = services.get_mut(service_name) {
                for old in &old_replicas_to_stop {
                    rt.replicas.remove(&old.id);
                    rt.replica_roles.remove(&old.id);
                    rt.replica_origin_points.remove(&old.id);
                    rt.replica_boot_disks.remove(&old.id);
                }
            }
        } else {
            for old in &old_replicas_to_stop {
                let _ = self
                    .store
                    .update_replica_phase(&old.id, ReplicaPhase::Quiesced);
            }
        }

        let swap_elapsed_ms = report.swap_elapsed.as_millis() as u64;
        let cutover_elapsed = cutover_started.elapsed();
        self.metrics.record_cutover(cutover_elapsed, dropped_streams);
        if let Some(ref otlp) = self.otlp {
            let status = if dropped_streams == 0 {
                OtlpSpanStatus::Ok
            } else {
                OtlpSpanStatus::Error(format!(
                    "cutover drain timed out with {dropped_streams} remaining active streams"
                ))
            };
            otlp.emit_span(OtlpSpan::finished(
                "cutover",
                cutover_start_ns,
                now_unix_nanos(),
                vec![
                    (
                        "sluice.service".to_owned(),
                        OtlpAttrValue::String(service_name.to_owned()),
                    ),
                    (
                        "sluice.revision".to_owned(),
                        OtlpAttrValue::String(new_revision.to_owned()),
                    ),
                    (
                        "sluice.swap_elapsed_ms".to_owned(),
                        OtlpAttrValue::Int(swap_elapsed_ms as i64),
                    ),
                    (
                        "sluice.total_elapsed_ms".to_owned(),
                        OtlpAttrValue::Int(cutover_elapsed.as_millis() as i64),
                    ),
                    (
                        "sluice.drained_replicas".to_owned(),
                        OtlpAttrValue::Int(drained_summaries.len() as i64),
                    ),
                    (
                        "sluice.dropped_streams".to_owned(),
                        OtlpAttrValue::Int(dropped_streams as i64),
                    ),
                    ("sluice.stop_old".to_owned(), OtlpAttrValue::Bool(stop_old)),
                ],
                status,
            ));
        }
        let _ = self.events.emit(
            service_name,
            ReceiptEventKind::CutoverDrained,
            new_machine_ids.first().cloned(),
            Some(new_revision.to_owned()),
            json!({
                "new_revision": new_revision,
                "swap_elapsed_ms": swap_elapsed_ms,
                "drained_replicas": drained_summaries,
            }),
        );

        Ok(CutoverResponse {
            service: service_name.to_owned(),
            new_revision: new_revision.to_owned(),
            swap_elapsed_ms,
            new_machines: new_machine_ids,
            drained_replicas: drained_summaries,
        })
    }

    /// Configures a weighted canary split with optional sticky header affinity and SLO circuit breaker.
    pub async fn set_canary(
        &self,
        service_name: &str,
        req: CanaryRequest,
    ) -> Result<CanaryResponse, CtrlError> {
        if req.revision.trim().is_empty() {
            return Err(CtrlError::InvalidArgument(
                "canary revision must not be empty".to_owned(),
            ));
        }
        if req.weight > 100 {
            return Err(CtrlError::InvalidArgument(format!(
                "canary weight must be in 0..=100 (got {})",
                req.weight
            )));
        }
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let (spec, existing_canary): (ServiceSpec, Vec<Arc<ReplicaState>>) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let existing = rt
                .replicas
                .values()
                .filter(|r| {
                    r.revision_id == req.revision
                        && matches!(r.phase(), ReplicaPhase::Healthy | ReplicaPhase::Warming)
                })
                .cloned()
                .collect();
            (rt.spec.clone(), existing)
        };

        if let Some(requested) = req.replicas
            && (requested == 0 || requested > spec.scale.max_replicas)
        {
            return Err(CtrlError::InvalidArgument(format!(
                "replicas ({requested}) must be between 1 and max_replicas ({})",
                spec.scale.max_replicas
            )));
        }

        let canary_replicas = if !existing_canary.is_empty() && req.replicas.is_none() {
            existing_canary
        } else {
            self.provision_revision_replicas(ProvisionRequest {
                service_name,
                revision: &req.revision,
                role: "canary",
                count: req.replicas.unwrap_or(1),
                image: req.image.as_deref(),
                registry_credential: req.registry_credential.as_deref(),
                disk_id: req.disk_id.as_deref(),
                point_id: req.point_id.as_deref(),
                cpus: None,
                memory_bytes: None,
                command: &req.command,
                args: &req.args,
                guest_service: req.guest_service.as_deref(),
            })
            .await?
        };

        let sticky = req.sticky_header.map(|header_name| {
            let mode = match req.sticky_mode.as_deref() {
                Some("hash") | Some("consistent_hash") => StickyMode::ConsistentHash,
                _ => StickyMode::ExactRevision,
            };
            StickyAffinity { header_name, mode }
        });

        let (primary_revision, stored_svc) = {
            let mut services = self.lock_services();
            let rt = services
                .get_mut(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            rt.canary_revision = if req.weight > 0 {
                Some(req.revision.clone())
            } else {
                None
            };
            rt.canary_weight = req.weight;
            rt.sticky = sticky;
            rt.last_activity_at = Instant::now();
            let primary = rt.active_revision.clone();
            (primary, rt.to_stored_service())
        };

        self.store.upsert_service(&stored_svc)?;
        self.rebuild_service_routing_snapshot(service_name);

        Ok(CanaryResponse {
            service: service_name.to_owned(),
            primary_revision,
            primary_weight: 100u32.saturating_sub(req.weight),
            canary_revision: req.revision,
            canary_weight: req.weight,
            canary_machines: canary_replicas.into_iter().map(|r| r.id.clone()).collect(),
        })
    }

    /// Rolls back an active canary (or reverts to `to_revision`) with full drain fence before stop.
    pub async fn rollback(
        &self,
        service_name: &str,
        req: RollbackRequest,
    ) -> Result<RollbackResponse, CtrlError> {
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let (drain_policy, active_rev, canary_rev, canary_replicas) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let target_canary = req
                .canary_revision
                .clone()
                .or_else(|| rt.canary_revision.clone())
                .unwrap_or_else(|| rt.active_revision.clone());
            let reps: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| r.revision_id == target_canary)
                .cloned()
                .collect();
            (rt.spec.drain, rt.active_revision.clone(), target_canary, reps)
        };

        let fallback_revision = if let Some(rb) = self
            .routing
            .rollback_canary(service_name, &canary_rev)
        {
            for r in &rb.drained_replicas {
                self.proxy.retire_replica(&r.id);
            }
            rb.fallback_revision
        } else {
            req.to_revision.unwrap_or(active_rev)
        };

        let mut drained = Vec::new();
        for rep in &canary_replicas {
            if rep.revision_id != fallback_revision {
                let summary = self
                    .fence_and_stop_replica(rep, drain_policy, true)
                    .await?;
                drained.push(summary);
            }
        }

        let stored_svc = {
            let mut services = self.lock_services();
            let rt = services
                .get_mut(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            rt.active_revision = fallback_revision.clone();
            rt.canary_revision = None;
            rt.canary_weight = 0;
            for rep in &canary_replicas {
                if rep.revision_id != fallback_revision {
                    rt.replicas.remove(&rep.id);
                    rt.replica_roles.remove(&rep.id);
                    rt.replica_origin_points.remove(&rep.id);
                    rt.replica_boot_disks.remove(&rep.id);
                }
            }
            rt.to_stored_service()
        };
        self.store.upsert_service(&stored_svc)?;
        self.rebuild_service_routing_snapshot(service_name);

        let _ = self.events.emit(
            service_name,
            ReceiptEventKind::AutoRollbackComplete,
            None,
            Some(fallback_revision.clone()),
            json!({
                "rolled_back_revision": canary_rev,
                "fallback_revision": fallback_revision,
                "drained_replicas": drained,
                "trigger": "operator",
            }),
        );

        Ok(RollbackResponse {
            service: service_name.to_owned(),
            active_revision: fallback_revision,
            rolled_back_revision: canary_rev,
            drained_replicas: drained,
        })
    }

    async fn handle_slo_trip_event(&self, event: SloTripEvent) {
        let rollback_start_ns = now_unix_nanos();
        let Ok(svc_lock) = self.existing_service_lock(&event.service) else {
            return;
        };
        let _svc_guard = svc_lock.lock().await;

        let (drain_policy, canary_replicas) = {
            let services = self.lock_services();
            let Some(rt) = services.get(&event.service) else {
                return;
            };
            if rt.canary_revision.as_deref() != Some(event.canary_revision.as_str()) {
                return;
            }
            let reps: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| r.revision_id == event.canary_revision)
                .cloned()
                .collect();
            (rt.spec.drain, reps)
        };

        self.metrics.record_slo_rollback(&event.service);

        let _ = self.events.emit(
            &event.service,
            ReceiptEventKind::CanarySloTripped,
            None,
            Some(event.canary_revision.clone()),
            json!({
                "canary_revision": event.canary_revision,
                "fallback_revision": event.fallback_revision,
                "reason": format!("{:?}", event.reason),
                "error_ratio": event.snapshot.error_ratio,
                "total_samples": event.snapshot.total_samples,
                "p99_latency_us": event.snapshot.p99_latency_us,
            }),
        );

        let mut drained = Vec::new();
        for replica in &canary_replicas {
            // Mechanically fence in_flight == 0 && active_ws == 0 BEFORE calling Machine.Stop & Remove.
            if let Ok(summary) = self
                .fence_and_stop_replica(replica, drain_policy, true)
                .await
            {
                drained.push(summary);
            }
        }

        let stored_svc = {
            let mut services = self.lock_services();
            if let Some(rt) = services.get_mut(&event.service) {
                rt.canary_revision = None;
                rt.canary_weight = 0;
                for rep in &canary_replicas {
                    rt.replicas.remove(&rep.id);
                    rt.replica_roles.remove(&rep.id);
                    rt.replica_origin_points.remove(&rep.id);
                    rt.replica_boot_disks.remove(&rep.id);
                }
                Some(rt.to_stored_service())
            } else {
                None
            }
        };
        if let Some(svc) = stored_svc {
            let _ = self.store.upsert_service(&svc);
        }
        self.rebuild_service_routing_snapshot(&event.service);

        if let Some(ref otlp) = self.otlp {
            otlp.emit_span(OtlpSpan::finished(
                "slo_rollback",
                rollback_start_ns,
                now_unix_nanos(),
                vec![
                    (
                        "sluice.service".to_owned(),
                        OtlpAttrValue::String(event.service.clone()),
                    ),
                    (
                        "sluice.canary_revision".to_owned(),
                        OtlpAttrValue::String(event.canary_revision.clone()),
                    ),
                    (
                        "sluice.fallback_revision".to_owned(),
                        OtlpAttrValue::String(event.fallback_revision.clone()),
                    ),
                    (
                        "sluice.reason".to_owned(),
                        OtlpAttrValue::String(format!("{:?}", event.reason)),
                    ),
                    (
                        "sluice.error_ratio".to_owned(),
                        OtlpAttrValue::Double(event.snapshot.error_ratio),
                    ),
                    (
                        "sluice.total_samples".to_owned(),
                        OtlpAttrValue::Int(event.snapshot.total_samples as i64),
                    ),
                    (
                        "sluice.p99_latency_us".to_owned(),
                        OtlpAttrValue::Int(event.snapshot.p99_latency_us as i64),
                    ),
                    (
                        "sluice.drained_replicas".to_owned(),
                        OtlpAttrValue::Int(drained.len() as i64),
                    ),
                    (
                        "sluice.trigger".to_owned(),
                        OtlpAttrValue::String("slo_circuit_breaker".to_owned()),
                    ),
                ],
                OtlpSpanStatus::Ok,
            ));
        }

        let _ = self.events.emit(
            &event.service,
            ReceiptEventKind::AutoRollbackComplete,
            None,
            Some(event.fallback_revision.clone()),
            json!({
                "canary_revision": event.canary_revision,
                "fallback_revision": event.fallback_revision,
                "drained_replicas": drained,
                "trigger": "slo_circuit_breaker",
            }),
        );
    }

    /// Gracefully drains all active replicas (`in_flight == 0 && active_ws == 0`), awaits settled
    /// `Phase::Running`, and hibernates them so subsequent requests coalesce in `HoldGate`.
    pub async fn hibernate_service(
        &self,
        service_name: &str,
    ) -> Result<HibernateResponse, CtrlError> {
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let (drain_policy, active_replicas) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let reps: Vec<Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| r.phase() == ReplicaPhase::Healthy)
                .cloned()
                .collect();
            (rt.spec.drain, reps)
        };

        // Stop admitting new requests first so incoming traffic enters HoldGate.
        for rep in &active_replicas {
            rep.begin_drain();
            self.proxy.retire_replica(&rep.id);
        }

        let restore_unhibernated = || {
            for r in &active_replicas {
                if matches!(r.phase(), ReplicaPhase::Draining | ReplicaPhase::Quiesced) {
                    r.set_phase(ReplicaPhase::Healthy);
                }
            }
            self.rebuild_service_routing_snapshot(service_name);
            let hg = {
                let services = self.lock_services();
                services.get(service_name).map(|rt| Arc::clone(&rt.hold_gate))
            };
            if let Some(hg) = hg {
                hg.notify_ready();
            }
        };

        // Mechanical drain fence: never call Machine.Hibernate until in_flight == 0 && active_ws == 0
        // and the Virtax machine is settled in Phase::Running.
        let mut hibernated = Vec::with_capacity(active_replicas.len());
        for rep in &active_replicas {
            match rep.drain(drain_policy).await {
                DrainOutcome::Drained { .. } => {
                    if let Err(err) = wait_for_machine_phase(
                        self.backend.as_ref(),
                        &rep.id,
                        Phase::Running,
                        Duration::from_secs(15),
                    )
                    .await
                    {
                        restore_unhibernated();
                        return Err(err);
                    }
                    if let Err(err) = self.backend.hibernate_machine(&rep.id).await {
                        restore_unhibernated();
                        return Err(err);
                    }
                    wait_for_machine_phase(
                        self.backend.as_ref(),
                        &rep.id,
                        Phase::Hibernated,
                        Duration::from_secs(30),
                    )
                    .await?;
                    rep.set_phase(ReplicaPhase::Hibernated);
                    self.store
                        .update_replica_phase(&rep.id, ReplicaPhase::Hibernated)?;
                    hibernated.push(rep.id.clone());
                }
                DrainOutcome::TimedOut {
                    remaining_in_flight,
                    remaining_ws,
                } => {
                    restore_unhibernated();
                    return Err(CtrlError::DrainTimedOut {
                        replica_id: rep.id.clone(),
                        remaining_in_flight,
                        remaining_ws,
                    });
                }
            }
        }

        self.rebuild_service_routing_snapshot(service_name);
        Ok(HibernateResponse {
            service: service_name.to_owned(),
            hibernated_machines: hibernated,
        })
    }

    async fn handle_hold_gate_wake(&self, service_name: &str) {
        {
            let mut in_flight = self
                .in_flight_wakes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !in_flight.insert(service_name.to_owned()) {
                return;
            }
        }

        let wake_result = self.perform_single_flight_wake(service_name).await;
        if let Err(err) = wake_result {
            tracing::warn!(service = %service_name, %err, "HoldGate wake/burst failed");
            let hg = {
                let services = self.lock_services();
                services.get(service_name).map(|rt| Arc::clone(&rt.hold_gate))
            };
            if let Some(hg) = hg {
                hg.notify_wake_failed();
            }
        }

        self.in_flight_wakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(service_name);
    }

    async fn perform_single_flight_wake(&self, service_name: &str) -> Result<(), CtrlError> {
        let (
            hold_gate,
            has_healthy,
            warming_replica,
            hibernated_replica,
            active_rev,
            golden_point_id,
        ) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let healthy = rt
                .replicas
                .values()
                .any(|r| r.phase() == ReplicaPhase::Healthy);
            let warming = rt
                .replicas
                .values()
                .find(|r| r.phase() == ReplicaPhase::Warming)
                .cloned();
            let hib = rt
                .replicas
                .values()
                .find(|r| r.phase() == ReplicaPhase::Hibernated)
                .cloned();
            (
                Arc::clone(&rt.hold_gate),
                healthy,
                warming,
                hib,
                rt.active_revision.clone(),
                rt.golden_point_id.clone(),
            )
        };

        if has_healthy {
            hold_gate.notify_ready();
            return Ok(());
        }

        let stats = hold_gate.stats();
        let _ = self.events.emit(
            service_name,
            ReceiptEventKind::HoldGateCoalesced,
            warming_replica
                .as_ref()
                .or(hibernated_replica.as_ref())
                .map(|r| r.id.clone()),
            Some(active_rev),
            json!({
                "held_count": stats.held_count,
                "wake_triggers": stats.wake_triggers,
                "coalesced_requests": stats.coalesced_requests,
            }),
        );

        // If a replica is already booting/warming and awaiting its verified readiness beacon,
        // keep HoldGate waiting rather than failing held callers or launching a duplicate wake.
        if warming_replica.is_some() {
            return Ok(());
        }

        if let Some(rep) = hibernated_replica {
            let svc_lock = self.existing_service_lock(service_name)?;
            let _svc_guard = svc_lock.lock().await;
            match rep.phase() {
                ReplicaPhase::Healthy => {
                    hold_gate.notify_ready();
                    return Ok(());
                }
                ReplicaPhase::Hibernated => {}
                _ => return Ok(()),
            }

            // Transition Hibernated -> Warming BEFORE Machine.Wake so an AfterWake
            // beacon arriving before Virtax reports Phase::Running promotes immediately.
            rep.set_phase(ReplicaPhase::Warming);
            let _ = self
                .store
                .update_replica_phase(&rep.id, ReplicaPhase::Warming);

            if let Err(err) = self.backend.wake_machine(&rep.id).await {
                if rep.phase() == ReplicaPhase::Warming {
                    rep.set_phase(ReplicaPhase::Hibernated);
                    let _ = self
                        .store
                        .update_replica_phase(&rep.id, ReplicaPhase::Hibernated);
                }
                return Err(err);
            }

            if let Err(err) = wait_for_machine_phase(
                self.backend.as_ref(),
                &rep.id,
                Phase::Running,
                Duration::from_secs(30),
            )
            .await
            {
                if rep.phase() == ReplicaPhase::Warming {
                    rep.set_phase(ReplicaPhase::Hibernated);
                    let _ = self
                        .store
                        .update_replica_phase(&rep.id, ReplicaPhase::Hibernated);
                }
                return Err(err);
            }

            // Never overwrite Healthy back to Warming if an AfterWake beacon already
            // promoted this replica before Phase::Running settled.
            let promoted_healthy =
                rep.phase() == ReplicaPhase::Healthy || self.config.auto_promote_on_running;
            if promoted_healthy {
                if rep.phase() != ReplicaPhase::Healthy {
                    rep.set_phase(ReplicaPhase::Healthy);
                }
                self.store
                    .update_replica_phase(&rep.id, ReplicaPhase::Healthy)?;
            }
            {
                let mut services = self.lock_services();
                if let Some(rt) = services.get_mut(service_name) {
                    rt.last_activity_at = Instant::now();
                }
            }
            self.rebuild_service_routing_snapshot(service_name);
            if promoted_healthy || rep.phase() == ReplicaPhase::Healthy {
                hold_gate.notify_ready();
                self.readiness_notify.notify_waiters();
            }
            return Ok(());
        }

        if golden_point_id.is_some() {
            let _ = self
                .burst_scale_out(
                    service_name,
                    BurstRequest {
                        count: Some(1),
                        wait_ready_ms: None,
                    },
                )
                .await?;
            return Ok(());
        }

        Err(CtrlError::NoGoldenPoint(service_name.to_owned()))
    }

    /// Forks `count` warm-Point burst replicas using `DiskBank` (with inline `Disk.Copy` fallback),
    /// bounded by `max_replicas` and `max_concurrent_forks`.
    pub async fn burst_scale_out(
        &self,
        service_name: &str,
        req: BurstRequest,
    ) -> Result<BurstResponse, CtrlError> {
        let svc_lock = self.existing_service_lock(service_name)?;
        let _svc_guard = svc_lock.lock().await;

        let (spec, active_revision, golden_point_id, current_count, hold_gate) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let Some(pt_id) = rt.golden_point_id.clone() else {
                return Err(CtrlError::NoGoldenPoint(service_name.to_owned()));
            };
            let live_count = rt
                .replicas
                .values()
                .filter(|r| {
                    !matches!(
                        r.phase(),
                        ReplicaPhase::Draining | ReplicaPhase::Quiesced | ReplicaPhase::Faulted
                    )
                })
                .count();
            (
                rt.spec.clone(),
                rt.active_revision.clone(),
                pt_id,
                live_count,
                Arc::clone(&rt.hold_gate),
            )
        };

        let max_replicas = spec
            .scale
            .max_replicas
            .min(sluice_proto::MAX_SCALE_REPLICAS);
        let headroom = (max_replicas as usize).saturating_sub(current_count);
        if headroom == 0 {
            return Err(CtrlError::MaxReplicasReached {
                service: service_name.to_owned(),
                max_replicas,
            });
        }
        let requested = req.count.unwrap_or(1).max(1).min(headroom);
        let point = self.backend.get_point(&golden_point_id).await?;
        let sem = self
            .autoscaler
            .semaphore_for(service_name, spec.scale.max_concurrent_forks);

        let burst_start_ns = now_unix_nanos();
        let mut handles = Vec::with_capacity(requested);
        for idx in 0..requested {
            let sem = Arc::clone(&sem);
            let spec = spec.clone();
            let point = point.clone();
            let active_revision = active_revision.clone();
            let backend = Arc::clone(&self.backend);
            let disk_bank = Arc::clone(&self.disk_bank);
            let events = self.events.clone();
            let autoscaler = Arc::clone(&self.autoscaler);

            handles.push(tokio::spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| CtrlError::InvalidArgument("fork semaphore closed".to_owned()))?;
                autoscaler.enter_fork();
                let _activity = ForkActivityGuard {
                    autoscaler: autoscaler.as_ref(),
                };

                let started = Instant::now();
                let _ = events.emit(
                    &spec.name,
                    ReceiptEventKind::BurstForkTriggered,
                    None,
                    Some(active_revision.clone()),
                    json!({
                        "point_id": point.id,
                        "slot": idx,
                    }),
                );

                let vm_name = format!("{}-burst-{}-{idx}", spec.name, now_unix_ms() % 100_000);
                let fork = disk_bank
                    .create_from_point_with_background_replenish(
                        &spec,
                        &point,
                        &active_revision,
                        "burst",
                        vm_name,
                        Arc::clone(&backend),
                    )
                    .await?;
                // Virtax Machine.Create(FromPoint) auto-starts with wanted=Running; await settled Running.
                let running = wait_for_machine_phase(
                    backend.as_ref(),
                    &fork.placed.id,
                    Phase::Running,
                    Duration::from_secs(30),
                )
                .await?;
                let fork_ms = started.elapsed().as_millis() as u64;
                Ok::<_, CtrlError>((fork, running, fork_ms))
            }));
        }

        let mut results = Vec::with_capacity(requested);
        let mut created_replicas = Vec::with_capacity(requested);
        let mut any_promoted_healthy = false;
        let mut first_err: Option<CtrlError> = None;

        for handle in handles {
            match handle.await {
                Ok(Ok((fork, running, fork_ms))) => {
                    let overlay_ip = match extract_overlay_ip(&running)
                        .or_else(|| extract_overlay_ip(&fork.placed))
                    {
                        Some(ip) => ip,
                        None => {
                            if first_err.is_none() {
                                first_err = Some(CtrlError::BackendRpc {
                                    op: "extract_overlay_ip",
                                    detail: format!(
                                        "burst machine {} has no assigned IPv4 overlay address",
                                        fork.placed.id
                                    ),
                                });
                            }
                            continue;
                        }
                    };
                    let initial_phase = if self.config.auto_promote_on_running {
                        ReplicaPhase::Healthy
                    } else {
                        ReplicaPhase::Warming
                    };

                    let replica = ReplicaState::new(
                        fork.placed.id.clone(),
                        active_revision.clone(),
                        BackendEndpoint {
                            addr: SocketAddr::new(IpAddr::V4(overlay_ip), spec.app_port),
                            machine_id: fork.placed.id.clone(),
                            transport: spec.transport,
                            protocol: spec.protocol,
                        },
                        initial_phase,
                    );

                    self.store.upsert_replica(&StoredReplica {
                        machine_id: fork.placed.id.clone(),
                        service_name: service_name.to_owned(),
                        revision_id: active_revision.clone(),
                        role: "burst".to_owned(),
                        overlay_ip,
                        app_port: spec.app_port,
                        phase: initial_phase,
                        origin_point_id: Some(golden_point_id.clone()),
                        boot_disk_id: Some(fork.disk_id.clone()),
                        transport: spec.transport,
                        created_at_ms: now_unix_ms(),
                    })?;

                    let mut promoted_from_pending = false;
                    {
                        let mut services = self.lock_services();
                        if let Some(rt) = services.get_mut(service_name) {
                            if replica.phase() == ReplicaPhase::Warming
                                && self.take_pending_ready_beacon(&fork.placed.id)
                            {
                                replica.set_phase(ReplicaPhase::Healthy);
                                promoted_from_pending = true;
                            }
                            rt.replicas
                                .insert(fork.placed.id.clone(), Arc::clone(&replica));
                            rt.replica_roles
                                .insert(fork.placed.id.clone(), "burst".to_owned());
                            rt.replica_origin_points
                                .insert(fork.placed.id.clone(), Some(golden_point_id.clone()));
                            rt.replica_boot_disks
                                .insert(fork.placed.id.clone(), Some(fork.disk_id.clone()));
                        }
                    }

                    if promoted_from_pending {
                        self.store
                            .update_replica_phase(&fork.placed.id, ReplicaPhase::Healthy)?;
                    }

                    let observed_phase = replica.phase();
                    if observed_phase == ReplicaPhase::Healthy {
                        any_promoted_healthy = true;
                        let promoted_via = if promoted_from_pending {
                            "beacon"
                        } else {
                            "auto_promote"
                        };
                        let _ = self.events.emit(
                            service_name,
                            ReceiptEventKind::BurstForkReady,
                            Some(fork.placed.id.clone()),
                            Some(active_revision.clone()),
                            json!({
                                "point_id": golden_point_id,
                                "fork_ms": fork_ms,
                                "disk_bank_hit": fork.disk_bank_hit,
                                "used_inline_fallback": fork.used_inline_fallback,
                                "promoted_via": promoted_via,
                            }),
                        );
                    }

                    created_replicas.push(replica);
                    results.push(BurstForkResult {
                        machine_id: fork.placed.id,
                        overlay_ip,
                        phase: observed_phase,
                        fork_ms,
                        disk_bank_hit: fork.disk_bank_hit,
                        used_inline_fallback: fork.used_inline_fallback,
                    });
                }
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) => {
                    if first_err.is_none() {
                        first_err = Some(CtrlError::InvalidArgument(format!(
                            "burst task panicked: {join_err}"
                        )));
                    }
                }
            }
        }

        if results.is_empty()
            && let Some(err) = first_err
        {
            return Err(err);
        }

        self.metrics
            .record_burst_forks(service_name, results.len() as u64);
        if let Some(ref otlp) = self.otlp {
            let burst_end_ns = now_unix_nanos();
            for fork_res in &results {
                otlp.emit_span(OtlpSpan::finished(
                    "burst_fork",
                    burst_start_ns,
                    burst_end_ns,
                    vec![
                        (
                            "sluice.service".to_owned(),
                            OtlpAttrValue::String(service_name.to_owned()),
                        ),
                        (
                            "sluice.point_id".to_owned(),
                            OtlpAttrValue::String(golden_point_id.clone()),
                        ),
                        (
                            "sluice.machine_id".to_owned(),
                            OtlpAttrValue::String(fork_res.machine_id.clone()),
                        ),
                        (
                            "sluice.revision".to_owned(),
                            OtlpAttrValue::String(active_revision.clone()),
                        ),
                        (
                            "sluice.fork_ms".to_owned(),
                            OtlpAttrValue::Int(fork_res.fork_ms as i64),
                        ),
                        (
                            "sluice.disk_bank_hit".to_owned(),
                            OtlpAttrValue::Bool(fork_res.disk_bank_hit),
                        ),
                        (
                            "sluice.used_inline_fallback".to_owned(),
                            OtlpAttrValue::Bool(fork_res.used_inline_fallback),
                        ),
                    ],
                    OtlpSpanStatus::Ok,
                ));
            }
        }

        self.rebuild_service_routing_snapshot(service_name);
        if self.config.auto_promote_on_running || any_promoted_healthy {
            hold_gate.notify_ready();
            self.readiness_notify.notify_waiters();
        }
        if !self.config.auto_promote_on_running
            && let Some(wait_ms) = req.wait_ready_ms
            && wait_ms > 0
        {
            let timeout = Duration::from_millis(wait_ms);
            for (idx, rep) in created_replicas.iter().enumerate() {
                if self.wait_for_replica_healthy(rep, timeout).await.is_ok()
                    && let Some(r) = results.get_mut(idx)
                {
                    r.phase = ReplicaPhase::Healthy;
                }
            }
        }

        // Schedule non-blocking single-flight background DiskBank top-up so live burst
        // API calls return immediately without stalling on replacement disk copies.
        if spec.scale.disk_bank_size > 0 {
            let _ = self.disk_bank.spawn_replenish_for_point(
                service_name,
                point.clone(),
                spec.scale.disk_bank_size,
                Arc::clone(&self.backend),
            );
        }

        let disk_bank_remaining = self
            .disk_bank
            .available_for(service_name, &golden_point_id);

        Ok(BurstResponse {
            service: service_name.to_owned(),
            golden_point_id,
            forks: results,
            disk_bank_remaining,
            peak_concurrent_forks: self.autoscaler.peak_concurrent_forks(),
        })
    }

    /// Evaluates current in-flight concurrency and triggers burst forks if above `target_concurrency`.
    pub async fn evaluate_autoscale(&self, service_name: &str) -> Result<Option<BurstResponse>, CtrlError> {
        let needed = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            if rt.golden_point_id.is_none() {
                return Ok(None);
            }
            let healthy: Vec<&Arc<ReplicaState>> = rt
                .replicas
                .values()
                .filter(|r| r.phase() == ReplicaPhase::Healthy)
                .collect();
            if healthy.is_empty() {
                return Ok(None);
            }
            let total_active: usize = healthy.iter().map(|r| r.total_active()).sum();
            let total_live = rt
                .replicas
                .values()
                .filter(|r| {
                    !matches!(
                        r.phase(),
                        ReplicaPhase::Draining | ReplicaPhase::Quiesced | ReplicaPhase::Faulted
                    )
                })
                .count();
            BurstAutoscaler::desired_additional_replicas(
                &rt.spec,
                healthy.len(),
                total_active,
                total_live,
            )
        };

        if needed == 0 {
            return Ok(None);
        }
        self.burst_scale_out(
            service_name,
            BurstRequest {
                count: Some(needed),
                wait_ready_ms: None,
            },
        )
        .await
        .map(Some)
    }

    /// Evaluates `ServiceSpec.scale.idle_hibernate_after_s` and hibernates idle healthy services.
    pub async fn evaluate_idle_hibernation(
        &self,
        service_name: &str,
    ) -> Result<Option<HibernateResponse>, CtrlError> {
        let should_hibernate = {
            let mut services = self.lock_services();
            let rt = services
                .get_mut(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            let idle_after_s = rt.spec.scale.idle_hibernate_after_s;
            if idle_after_s == 0 {
                return Ok(None);
            }
            let mut has_healthy = false;
            let mut total_active = 0usize;
            let mut total_requests = 0u64;
            for rep in rt.replicas.values() {
                if rep.phase() == ReplicaPhase::Healthy {
                    has_healthy = true;
                }
                total_active = total_active.saturating_add(rep.total_active());
                total_requests = total_requests.saturating_add(rep.total_requests());
            }
            if !has_healthy {
                return Ok(None);
            }
            if total_active > 0 || total_requests != rt.last_observed_requests {
                rt.last_observed_requests = total_requests;
                rt.last_activity_at = Instant::now();
                false
            } else {
                rt.last_activity_at.elapsed() >= Duration::from_secs(idle_after_s)
            }
        };

        if !should_hibernate {
            return Ok(None);
        }
        self.hibernate_service(service_name).await.map(Some)
    }

    /// Runs a dry-boot restore drill on an existing Point or captures+drills a new golden candidate.
    pub async fn verify_point(
        &self,
        service_name: &str,
        req: VerifyPointRequest,
    ) -> Result<RestoreDrillReport, CtrlError> {
        let (spec, active_rev, golden_pt) = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            (
                rt.spec.clone(),
                rt.active_revision.clone(),
                rt.golden_point_id.clone(),
            )
        };

        let revision = req.revision.unwrap_or(active_rev);

        if let Some(source_machine) = req.capture_from_machine {
            match self
                .points
                .capture_and_promote_golden(&spec, &source_machine, &revision)
                .await
            {
                Ok((pt, drill, _gc)) => {
                    let frozen_disk = pt.disks.first().map(|d| d.disk.clone());
                    let mut services = self.lock_services();
                    if let Some(rt) = services.get_mut(service_name) {
                        rt.golden_point_id = Some(pt.id);
                        rt.golden_source_disk_id = frozen_disk;
                    }
                    return Ok(drill);
                }
                Err(CtrlError::RestoreDrillFailed { point_id, reason }) => {
                    return Ok(RestoreDrillReport {
                        service: service_name.to_owned(),
                        point_id,
                        passed: false,
                        drill_machine_id: None,
                        elapsed_ms: 0,
                        error: Some(reason),
                    });
                }
                Err(other) => return Err(other),
            }
        }

        let target_point_id = req
            .point_id
            .or(golden_pt)
            .ok_or_else(|| CtrlError::NoGoldenPoint(service_name.to_owned()))?;
        let point = self.backend.get_point(&target_point_id).await?;
        let report = self
            .points
            .run_restore_drill(&spec, &point, &revision)
            .await;
        Ok(report)
    }

    /// Captures, drills, pins, promotes, and runs retention GC for a service's golden Point.
    pub async fn capture_golden_point(
        &self,
        service_name: &str,
        source_machine_id: &str,
        revision_id: &str,
    ) -> Result<(String, RestoreDrillReport, RetentionGcReport), CtrlError> {
        let spec = {
            let services = self.lock_services();
            let rt = services
                .get(service_name)
                .ok_or_else(|| CtrlError::ServiceNotFound(service_name.to_owned()))?;
            rt.spec.clone()
        };

        let (pt, drill, gc) = self
            .points
            .capture_and_promote_golden(&spec, source_machine_id, revision_id)
            .await?;

        let frozen_disk = pt.disks.first().map(|d| d.disk.clone());
        {
            let mut services = self.lock_services();
            if let Some(rt) = services.get_mut(service_name) {
                rt.golden_point_id = Some(pt.id.clone());
                rt.golden_source_disk_id = frozen_disk;
            }
        }

        Ok((pt.id, drill, gc))
    }

    /// Resizes a machine through `PointManager`'s live-shrink guard.
    pub async fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> Result<Placed, CtrlError> {
        self.points
            .resize_machine_guarded(machine_id, cpus, memory_bytes)
            .await
    }

    /// Writes a file into a guest VM strictly chunked at `256 KiB`.
    pub async fn write_guest_file(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> Result<FsWriteReport, CtrlError> {
        self.points
            .write_guest_file(machine_id, path, data, mode)
            .await
    }
}

struct ProvisionRequest<'a> {
    service_name: &'a str,
    revision: &'a str,
    role: &'a str,
    count: u32,
    image: Option<&'a str>,
    registry_credential: Option<&'a str>,
    disk_id: Option<&'a str>,
    point_id: Option<&'a str>,
    cpus: Option<u32>,
    memory_bytes: Option<u64>,
    command: &'a [String],
    args: &'a [String],
    guest_service: Option<&'a str>,
}

fn drain_outcome_to_summary(machine_id: &str, outcome: DrainOutcome) -> DrainedReplicaSummary {
    match outcome {
        DrainOutcome::Drained { elapsed } => DrainedReplicaSummary {
            machine_id: machine_id.to_owned(),
            drained: true,
            elapsed_ms: elapsed.as_millis() as u64,
            remaining_in_flight: 0,
            remaining_ws: 0,
        },
        DrainOutcome::TimedOut {
            remaining_in_flight,
            remaining_ws,
        } => DrainedReplicaSummary {
            machine_id: machine_id.to_owned(),
            drained: false,
            elapsed_ms: 0,
            remaining_in_flight,
            remaining_ws,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryVirtaxBackend;
    use crate::telemetry::InMemoryTelemetryProvider;
    use sluice_proto::{
        EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ScalePolicy, SloPolicy, UpstreamProtocol,
    };
    use sluice_proxy::{SloSnapshot, SloTripReason};

    fn unit_spec(name: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.to_owned(),
            match_rule: MatchRule::Host {
                host: format!("{name}.internal"),
            },
            protocol: UpstreamProtocol::Http1,
            app_port: 8080,
            network_id: "net_unit".to_owned(),
            egress_mode: EgressPolicy::None,
            health_probe: ProbeSpec {
                probe: ProbeKind::Http {
                    path: "/health".to_owned(),
                },
                interval_ms: 100,
                timeout_ms: 500,
            },
            drain: DrainPolicy::default(),
            scale: ScalePolicy::default(),
            canary_slo: SloPolicy::default(),
            max_retained_points: 3,
            transport: TransportMode::DirectOverlay,
        }
    }

    #[test]
    fn batch_concurrency_guard_releases_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = AtomicUsize::new(0);
        {
            let _g1 = BatchConcurrencyGuard::enter(Arc::clone(&active), &peak);
            let _g2 = BatchConcurrencyGuard::enter(Arc::clone(&active), &peak);
            assert_eq!(active.load(Ordering::Acquire), 2);
            assert_eq!(peak.load(Ordering::Acquire), 2);
        }
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert_eq!(peak.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn stale_slo_trip_event_does_not_inflate_rollback_counter_or_leak_service_locks() {
        let backend = Arc::new(InMemoryVirtaxBackend::new());
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let telemetry = Arc::new(InMemoryTelemetryProvider::default());
        let orch = Orchestrator::new(backend, store, telemetry, OrchestratorConfig::default());
        orch.upsert_service(unit_spec("checkout")).unwrap();

        let make_trip = |svc: &str, rev: &str| SloTripEvent {
            service: svc.to_owned(),
            canary_revision: rev.to_owned(),
            fallback_revision: "v1".to_owned(),
            reason: SloTripReason::ErrorRatioExceeded {
                observed_ratio: 0.5,
                max_ratio: 0.1,
                err_5xx: 5,
                grpc_err: 0,
                total_samples: 10,
            },
            snapshot: SloSnapshot {
                total_samples: 10,
                ok: 5,
                err_5xx: 5,
                grpc_err: 0,
                error_ratio: 0.5,
                avg_latency_us: 5_000,
                p99_latency_us: 10_000,
                max_latency_us: 15_000,
            },
            timestamp_ms: 1_798_200_000_000,
        };

        // 1. Unknown service must not create a service_locks entry or record rollback.
        orch.handle_slo_trip_event(make_trip("ghost-svc", "v2"))
            .await;
        assert_eq!(orch.service_lock_count(), 0);

        // 2. Existing service with no matching active canary_revision must not increment counter or emit event.
        orch.handle_slo_trip_event(make_trip("checkout", "v2-stale"))
            .await;
        let rendered = orch.render_prometheus_metrics(false);
        assert!(
            rendered.contains("sluice_slo_rollbacks_total{service=\"checkout\"} 0\n"),
            "stale SLO trip must not inflate rollback counter:\n{rendered}"
        );
        let events = orch
            .list_events_filtered(None, Some("checkout"), Some("canary_slo_tripped"), 10)
            .unwrap();
        assert!(
            events.is_empty(),
            "stale SLO trip must not emit CanarySloTripped event"
        );
    }
}
