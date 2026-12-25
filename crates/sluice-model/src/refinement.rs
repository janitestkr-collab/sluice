use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Uri};
use serde::{Deserialize, Serialize};
use sluice_ctrl::backend::BoxFuture;
use sluice_ctrl::{
    ClusterEvent, ClusterVersionInfo, CreateMachineSpec, CtrlError, CutoverRequest, DeployRequest,
    DiskBank, EventBus, FsWriteReport, InMemoryTelemetryProvider, InMemoryVirtaxBackend,
    LABEL_MANAGED, LABEL_SERVICE, MachineSource, Orchestrator, OrchestratorConfig, PointManager,
    PoolBudgetGuard, PoolUsage, RunningPhaseDrillProbe, StateStore, StoredPoint, StoredService,
    VirtaxControlBackend, is_machine_settled, stop_and_remove_machine_settled, to_virtax_egress,
    wait_for_machine_phase,
};
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::machine::{Disk, Phase, Point, egress};
use sluice_proto::{
    DrainPolicy, EgressPolicy, EgressRule, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase,
    ScalePolicy, ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use sluice_proxy::{
    BackendEndpoint, DrainOutcome, HoldError, HoldGate, InsideTunnelDialer, ReplicaState,
    RevisionPool, RouteResolution, RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker,
    StreamGuard, WsGuard,
};

use crate::bfs::{BfsVerifier, TraceTarget};
use crate::model::{
    Action, CompactState, ModelConfig, PointState, RoutingTarget, SAMPLE_COW_DIRTY_PAGES,
    StaleReader, VirtaxEgressEncoding, VirtaxPhase, VirtaxRpc, validate_virtax_rpc,
};

/// Result of replaying one BFS-discovered adversarial trace against real production Sluice crates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayedTraceSummary {
    pub name: String,
    pub steps: usize,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary of real production coupling checks (`CTR-1`, `CTR-2`, `CTR-3`, Virtax Raft oracle
/// parity, and zero-dead-arm BFS trace replay against `sluice-proxy` and `sluice-ctrl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionRefinementReport {
    pub ctr1_egress_none_is_everything_false: bool,
    pub ctr2_cow_snapshot_scales_by_4096: bool,
    pub ctr3_production_wal_cutover_and_hibernate_timeout: bool,
    pub virtax_raft_oracle_parity: bool,
    pub exercised_replay_actions: Vec<String>,
    pub replayed_traces: Vec<ReplayedTraceSummary>,
    pub all_passed: bool,
}

/// Executes a future on a clean current-thread Tokio runtime without nesting panics even if
/// invoked from inside an existing async test runtime.
fn run_async<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build refinement current-thread runtime");
            rt.block_on(fut)
        })
        .join()
        .expect("refinement runtime thread panicked")
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build refinement current-thread runtime");
        rt.block_on(fut)
    }
}

/// Verifies `CTR-1` directly against production `sluice_ctrl::to_virtax_egress()`.
pub fn verify_production_egress_contract() -> Result<(), String> {
    let none = to_virtax_egress(&EgressPolicy::None);
    if none.egress != Some(egress::Egress::Everything(false)) {
        return Err(format!(
            "CTR-1 violation: to_virtax_egress(None) returned {:?}, expected Everything(false)",
            none.egress
        ));
    }

    let all = to_virtax_egress(&EgressPolicy::All);
    if all.egress != Some(egress::Egress::Everything(true)) {
        return Err(format!(
            "to_virtax_egress(All) returned {:?}, expected Everything(true)",
            all.egress
        ));
    }

    let wildcard = to_virtax_egress(&EgressPolicy::Rules {
        rules: vec![EgressRule {
            cidr: "10.0.0.0/8".to_owned(),
            protocol: "tcp".to_owned(),
            port_start: 0,
            port_end: 0,
            allow: true,
        }],
    });
    match wildcard.egress {
        Some(egress::Egress::Rules(r)) if r.rules.len() == 1 && r.rules[0].ports.is_empty() => {
            Ok(())
        }
        other => Err(format!(
            "wildcard 0..=0 rule must encode empty ports vec, got {other:?}"
        )),
    }
}

/// Verifies `CTR-2` directly against production `sluice_sys::abi::build_cow_snapshot()`.
pub fn verify_production_cow_abi_contract() -> Result<(), String> {
    use sluice_sys::abi::{
        ABI_VERSION, Held, IOCTL_HELD, IOCTL_REGIONS, Listed, PAGE_SIZE, build_cow_snapshot,
        name_from_str,
    };

    if ABI_VERSION != 2 || PAGE_SIZE != 4096 {
        return Err(format!(
            "unexpected ABI constants: abi={ABI_VERSION} page_size={PAGE_SIZE}"
        ));
    }
    if IOCTL_HELD != 0xC028_780C || IOCTL_REGIONS != 0xC028_7810 {
        return Err(format!(
            "unexpected ioctl encodings: held={IOCTL_HELD:#x} regions={IOCTL_REGIONS:#x}"
        ));
    }

    let away_pages = 256u64;
    let held = Held {
        in_memory: 96 * 1024 * 1024,
        put_away: away_pages * PAGE_SIZE,
        room: 512 * 1024 * 1024,
        layers: 4,
        regions: 1,
    };
    let listed = [Listed {
        region: name_from_str("reg_refine"),
        own: name_from_str("lyr_refine"),
        memory: name_from_str("virtax-mch_refine"),
        size: 256 * 1024 * 1024,
        held: SAMPLE_COW_DIRTY_PAGES,
        away: away_pages,
        taken: 1,
        mapped: 1,
    }];
    let snap = build_cow_snapshot(ABI_VERSION, &held, &listed, 123_456);
    let entry = snap
        .regions
        .first()
        .ok_or_else(|| "build_cow_snapshot emitted zero regions".to_owned())?;
    let expected_held = SAMPLE_COW_DIRTY_PAGES * 4096;
    let expected_away = away_pages * 4096;
    if entry.held_bytes != expected_held || entry.away_bytes != expected_away {
        return Err(format!(
            "CTR-2 violation: held_bytes={} (expected {}), away_bytes={} (expected {})",
            entry.held_bytes, expected_held, entry.away_bytes, expected_away
        ));
    }
    Ok(())
}

/// Wrapper around `InMemoryVirtaxBackend` that inspects the live on-disk SQLite WAL file at
/// the exact instant `Machine.Stop` is issued during production `Orchestrator::cutover`.
struct WalOrderSpyBackend {
    inner: Arc<InMemoryVirtaxBackend>,
    db_path: PathBuf,
    service_name: String,
    stop_observations: Mutex<Vec<(String, Option<String>)>>,
}

impl WalOrderSpyBackend {
    fn new(inner: Arc<InMemoryVirtaxBackend>, db_path: PathBuf, service_name: &str) -> Self {
        Self {
            inner,
            db_path,
            service_name: service_name.to_owned(),
            stop_observations: Mutex::new(Vec::new()),
        }
    }

    fn stop_observations(&self) -> Vec<(String, Option<String>)> {
        self.stop_observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl VirtaxControlBackend for WalOrderSpyBackend {
    fn cluster_version(&self) -> BoxFuture<'_, Result<ClusterVersionInfo, CtrlError>> {
        self.inner.cluster_version()
    }

    fn cluster_pool(&self) -> BoxFuture<'_, Result<PoolUsage, CtrlError>> {
        self.inner.cluster_pool()
    }

    fn subscribe_events(
        &self,
        after: Option<u64>,
    ) -> BoxFuture<'_, Result<tokio::sync::mpsc::Receiver<ClusterEvent>, CtrlError>> {
        self.inner.subscribe_events(after)
    }

    fn create_disk_from_image(
        &self,
        image: &str,
        credential: Option<String>,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        self.inner
            .create_disk_from_image(image, credential, name, labels)
    }

    fn copy_disk(
        &self,
        source_disk_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        self.inner.copy_disk(source_disk_id, name, labels)
    }

    fn wait_disk_ready(&self, disk_id: &str) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        self.inner.wait_disk_ready(disk_id)
    }

    fn list_disks(
        &self,
        unused: Option<bool>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Disk>, CtrlError>> {
        self.inner.list_disks(unused, labels)
    }

    fn remove_disk(&self, disk_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.remove_disk(disk_id)
    }

    fn create_machine(&self, spec: CreateMachineSpec) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        self.inner.create_machine(spec)
    }

    fn get_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        self.inner.get_machine(machine_id)
    }

    fn list_machines(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Placed>, CtrlError>> {
        self.inner.list_machines(labels)
    }

    fn start_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.start_machine(machine_id)
    }

    fn stop_machine(
        &self,
        machine_id: &str,
        force: bool,
        grace_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<(), CtrlError>> {
        let wal_rev = StateStore::open(&self.db_path)
            .ok()
            .and_then(|s| s.get_service(&self.service_name).ok().flatten())
            .map(|svc| svc.active_revision);
        self.stop_observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((machine_id.to_owned(), wal_rev));
        self.inner.stop_machine(machine_id, force, grace_ms)
    }

    fn hibernate_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.hibernate_machine(machine_id)
    }

    fn wake_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.wake_machine(machine_id)
    }

    fn remove_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Vec<String>, CtrlError>> {
        self.inner.remove_machine(machine_id)
    }

    fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        self.inner
            .resize_machine(machine_id, cpus, memory_bytes)
    }

    fn capture_point(
        &self,
        machine_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.capture_point(machine_id, name, labels)
    }

    fn wait_point_ready(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.wait_point_ready(point_id)
    }

    fn pin_point(
        &self,
        point_id: &str,
        workers: Vec<String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.pin_point(point_id, workers)
    }

    fn unpin_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.unpin_point(point_id)
    }

    fn get_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.get_point(point_id)
    }

    fn list_points(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Point>, CtrlError>> {
        self.inner.list_points(labels)
    }

    fn remove_point(&self, point_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.remove_point(point_id)
    }

    fn write_file_chunked(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> BoxFuture<'_, Result<FsWriteReport, CtrlError>> {
        self.inner.write_file_chunked(machine_id, path, data, mode)
    }

    fn inside_tunnel_dialer(&self) -> Option<Arc<dyn InsideTunnelDialer>> {
        self.inner.inside_tunnel_dialer()
    }
}

/// Verifies `CTR-3` and hibernate drain-timeout recovery directly against the LIVE production
/// `sluice_ctrl::Orchestrator` + on-disk SQLite WAL (`StateStore`) + `InMemoryVirtaxBackend`:
///
/// 1. Proves `Orchestrator::execute_cutover_to_replicas` commits `active_revision = "v2"` to
///    on-disk SQLite WAL **before** issuing `Machine.Stop(v1)`.
/// 2. Proves a fresh `Orchestrator::reconcile_after_restart()` over the same SQLite WAL +
///    Virtax backend recovers `"v2"` with a live `Healthy` routable replica.
/// 3. Proves `Orchestrator::hibernate_service` restores `ReplicaPhase::Healthy` and rebuilds
///    the routing snapshot when `DrainOutcome::TimedOut` occurs.
pub fn verify_production_wal_cutover_durability() -> Result<(), String> {
    run_async(async {
        let tmp = tempfile::tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
        let db_path = tmp.path().join("refine-ctr3-wal.sqlite");
        let store =
            Arc::new(StateStore::open(&db_path).map_err(|e| format!("StateStore::open: {e}"))?);
        let mode = store
            .journal_mode()
            .map_err(|e| format!("journal_mode: {e}"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(format!("expected SQLite WAL mode, got {mode}"));
        }

        let inner_backend = Arc::new(InMemoryVirtaxBackend::new());
        let spy = Arc::new(WalOrderSpyBackend::new(
            Arc::clone(&inner_backend),
            db_path.clone(),
            "refine-ctr3",
        ));
        let cfg = OrchestratorConfig {
            settle_delay: Duration::ZERO,
            auto_promote_on_running: true,
            ..OrchestratorConfig::default()
        };
        let orch = Orchestrator::new(
            spy.clone(),
            Arc::clone(&store),
            Arc::new(InMemoryTelemetryProvider::default()),
            cfg.clone(),
        );

        let mut spec = make_refinement_spec(ModelConfig::canonical());
        spec.name = "refine-ctr3".to_owned();
        spec.drain.drain_timeout_ms = 25;
        orch.upsert_service(spec)
            .map_err(|e| format!("upsert_service: {e}"))?;

        let dep = orch
            .deploy_revision(
                "refine-ctr3",
                DeployRequest {
                    revision: "v1".to_owned(),
                    image: Some("demo:v1".to_owned()),
                    cutover: true,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("deploy v1 failed: {e}"))?;
        let v1_vm = dep
            .machines
            .first()
            .cloned()
            .ok_or_else(|| "deploy v1 returned zero machines".to_owned())?;

        let cut = orch
            .cutover(
                "refine-ctr3",
                CutoverRequest {
                    to_revision: "v2".to_owned(),
                    image: Some("demo:v2".to_owned()),
                    stop_old: true,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("cutover v1->v2 failed: {e}"))?;
        let v2_vm = cut
            .new_machines
            .first()
            .cloned()
            .ok_or_else(|| "cutover v2 returned zero machines".to_owned())?;

        let observations = spy.stop_observations();
        let Some((stopped_id, wal_rev)) = observations.first() else {
            return Err("CTR-3: cutover did not invoke Machine.Stop on old replica".to_owned());
        };
        if stopped_id != &v1_vm {
            return Err(format!(
                "CTR-3: expected Machine.Stop on {v1_vm}, observed {stopped_id}"
            ));
        }
        if wal_rev.as_deref() != Some("v2") {
            return Err(format!(
                "CTR-3 violation: SQLite WAL active_revision at Machine.Stop({v1_vm}) was {:?}, expected Some(\"v2\")",
                wal_rev
            ));
        }

        // Simulate SIGKILL + cold restart over the same on-disk WAL + Virtax cluster.
        drop(orch);
        drop(store);
        let reopened = Arc::new(
            StateStore::open(&db_path).map_err(|e| format!("reopen WAL store failed: {e}"))?,
        );
        let recovered = Orchestrator::new(
            inner_backend.clone(),
            reopened,
            Arc::new(InMemoryTelemetryProvider::default()),
            cfg,
        );
        recovered
            .reconcile_after_restart()
            .await
            .map_err(|e| format!("reconcile_after_restart failed: {e}"))?;
        let status = recovered
            .service_status("refine-ctr3")
            .map_err(|e| format!("service_status failed: {e}"))?;
        if status.active_revision != "v2" {
            return Err(format!(
                "CTR-3 restart restored active_revision={}, expected v2",
                status.active_revision
            ));
        }
        if !recovered.routing().has_healthy_replica("refine-ctr3") {
            return Err("CTR-3 restart left service with zero Healthy replicas".to_owned());
        }

        // Prove hibernate_service restores ReplicaPhase::Healthy + routing on DrainOutcome::TimedOut.
        let v2_rep = recovered
            .get_replica_state("refine-ctr3", &v2_vm)
            .ok_or_else(|| format!("v2 replica {v2_vm} missing after reconcile"))?;
        let active_guard = v2_rep
            .try_acquire_stream()
            .ok_or_else(|| "failed to acquire stream on live v2 replica".to_owned())?;
        match recovered.hibernate_service("refine-ctr3").await {
            Err(CtrlError::DrainTimedOut {
                remaining_in_flight: 1,
                remaining_ws: 0,
                ..
            }) => {}
            other => {
                return Err(format!(
                    "expected Err(DrainTimedOut {{ remaining_in_flight: 1, remaining_ws: 0 }}), got {other:?}"
                ));
            }
        }
        if v2_rep.phase() != ReplicaPhase::Healthy {
            return Err(format!(
                "hibernate_service left replica stranded in {:?} after DrainOutcome::TimedOut",
                v2_rep.phase()
            ));
        }
        if !recovered.routing().has_healthy_replica("refine-ctr3") {
            return Err(
                "hibernate_service failed to rebuild Healthy routing snapshot after DrainOutcome::TimedOut"
                    .to_owned(),
            );
        }
        let follow_up = v2_rep
            .try_acquire_stream()
            .ok_or_else(|| "replica rejected new admission after DrainOutcome::TimedOut recovery".to_owned())?;
        drop(follow_up);
        drop(active_guard);
        Ok(())
    })
}

/// Cross-verifies the model's independent Virtax `v0.1.20` Raft phase oracle against
/// production `sluice_ctrl::InMemoryVirtaxBackend`.
pub fn verify_virtax_raft_oracle_parity() -> Result<(), String> {
    run_async(async {
        let backend = InMemoryVirtaxBackend::new();
        backend.set_async_phase_delay(Duration::from_millis(25));

        let disk = backend
            .create_disk_from_image(
                "demo:v1",
                None,
                Some("oracle-disk".to_owned()),
                BTreeMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]),
            )
            .await
            .map_err(|e| format!("create_disk_from_image failed: {e}"))?;

        // 1. Create -> (Stopped, Running) matches oracle Create.
        let oracle_create =
            validate_virtax_rpc(VirtaxPhase::Absent, VirtaxPhase::Absent, VirtaxRpc::Create)
                .map_err(|e| format!("oracle create rejected Absent: {e:?}"))?;
        let created = backend
            .create_machine(CreateMachineSpec {
                name: "oracle-vm".to_owned(),
                source: MachineSource::OciDisk {
                    disk_id: disk.id.clone(),
                    cpus: 1,
                    memory_bytes: 256 * 1024 * 1024,
                    command: Vec::new(),
                    args: Vec::new(),
                    guest_services: Vec::new(),
                },
                network_id: "net_oracle".to_owned(),
                egress: EgressPolicy::None,
                labels: BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), "oracle".to_owned()),
                ]),
                tags: Vec::new(),
                on_worker: None,
            })
            .await
            .map_err(|e| format!("create_machine failed: {e}"))?;

        if created.phase() != Phase::Stopped || created.wanted() != Phase::Running {
            return Err(format!(
                "create_machine returned phase={:?} wanted={:?}, expected Stopped/Running",
                created.phase(),
                created.wanted()
            ));
        }
        if oracle_create != (VirtaxPhase::Stopped, VirtaxPhase::Running) {
            return Err("oracle create mismatch".to_owned());
        }

        // 2. Start on unsettled (Stopped, Running) MUST be rejected by BOTH oracle and backend.
        if validate_virtax_rpc(VirtaxPhase::Stopped, VirtaxPhase::Running, VirtaxRpc::Start).is_ok()
            || backend.start_machine(&created.id).await.is_ok()
        {
            return Err("Start on unsettled (Stopped, Running) must fail".to_owned());
        }

        // 3. Hibernate on unsettled (Stopped, Running) MUST be rejected by BOTH oracle and backend.
        if validate_virtax_rpc(
            VirtaxPhase::Stopped,
            VirtaxPhase::Running,
            VirtaxRpc::Hibernate,
        )
        .is_ok()
            || backend.hibernate_machine(&created.id).await.is_ok()
        {
            return Err("Hibernate on unsettled (Stopped, Running) must fail".to_owned());
        }

        // Wait deterministically for settlement to Running/Running via production wait_for_machine_phase.
        let running = wait_for_machine_phase(
            &backend,
            &created.id,
            Phase::Running,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("wait_for_machine_phase(Running) failed: {e}"))?;
        if !is_machine_settled(&running, Phase::Running) {
            return Err(format!(
                "machine did not settle Running: phase={:?} wanted={:?}",
                running.phase(),
                running.wanted()
            ));
        }

        // 4. Wake on settled Running MUST fail on BOTH oracle and backend.
        if validate_virtax_rpc(VirtaxPhase::Running, VirtaxPhase::Running, VirtaxRpc::Wake).is_ok()
            || backend.wake_machine(&created.id).await.is_ok()
        {
            return Err("Wake on Running machine must fail".to_owned());
        }

        // 5. Remove on settled Running MUST fail on BOTH oracle and backend.
        if validate_virtax_rpc(
            VirtaxPhase::Running,
            VirtaxPhase::Running,
            VirtaxRpc::Remove,
        )
        .is_ok()
            || backend.remove_machine(&created.id).await.is_ok()
        {
            return Err("Remove on Running machine must fail".to_owned());
        }

        // 6. Sluice's GC hygiene contract (`Unpin -> Remove`), enforced by `PoolBudgetGuard`
        //    and `InMemoryVirtaxBackend` (upstream Virtax Raft `remove_point` removes pinned
        //    points directly, so Sluice enforces unpinning prior to deletion).
        let pt = backend
            .capture_point(&created.id, Some("oracle-pt".to_owned()), BTreeMap::new())
            .await
            .map_err(|e| format!("capture_point failed: {e}"))?;
        let _ = backend
            .pin_point(&pt.id, Vec::new())
            .await
            .map_err(|e| format!("pin_point failed: {e}"))?;
        if backend.remove_point(&pt.id).await.is_ok() {
            return Err("remove_point on pinned Point must fail before Unpin".to_owned());
        }
        let _ = backend
            .unpin_point(&pt.id)
            .await
            .map_err(|e| format!("unpin_point failed: {e}"))?;
        backend
            .remove_point(&pt.id)
            .await
            .map_err(|e| format!("remove_point after unpin failed: {e}"))?;

        // 7. Hibernate on settled Running -> reject unsettled Wake -> await settled Hibernated ->
        //    Wake -> reject unsettled Hibernate -> await settled Running.
        if validate_virtax_rpc(
            VirtaxPhase::Running,
            VirtaxPhase::Running,
            VirtaxRpc::Hibernate,
        )
        .is_err()
        {
            return Err("oracle rejected valid Hibernate".to_owned());
        }
        backend
            .hibernate_machine(&created.id)
            .await
            .map_err(|e| format!("hibernate_machine failed: {e}"))?;

        // 7a. Wake BEFORE Phase::Hibernated settles MUST fail on BOTH oracle and backend.
        if validate_virtax_rpc(
            VirtaxPhase::Running,
            VirtaxPhase::Hibernated,
            VirtaxRpc::Wake,
        )
        .is_ok()
            || backend.wake_machine(&created.id).await.is_ok()
        {
            return Err("Wake on unsettled (Running, Hibernated) must fail".to_owned());
        }

        let hibernated = wait_for_machine_phase(
            &backend,
            &created.id,
            Phase::Hibernated,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("wait_for_machine_phase(Hibernated) failed: {e}"))?;
        if !is_machine_settled(&hibernated, Phase::Hibernated) {
            return Err(format!(
                "machine did not settle Hibernated: phase={:?} wanted={:?}",
                hibernated.phase(),
                hibernated.wanted()
            ));
        }

        if validate_virtax_rpc(
            VirtaxPhase::Hibernated,
            VirtaxPhase::Hibernated,
            VirtaxRpc::Wake,
        )
        .is_err()
        {
            return Err("oracle rejected valid Wake".to_owned());
        }
        backend
            .wake_machine(&created.id)
            .await
            .map_err(|e| format!("wake_machine failed: {e}"))?;

        // 7b. Hibernate BEFORE Phase::Running settles after Wake MUST fail on BOTH oracle and backend.
        if validate_virtax_rpc(
            VirtaxPhase::Hibernated,
            VirtaxPhase::Running,
            VirtaxRpc::Hibernate,
        )
        .is_ok()
            || backend.hibernate_machine(&created.id).await.is_ok()
        {
            return Err("Hibernate on unsettled (Hibernated, Running) must fail".to_owned());
        }

        let woke = wait_for_machine_phase(
            &backend,
            &created.id,
            Phase::Running,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("wait_for_machine_phase(Running after Wake) failed: {e}"))?;
        if !is_machine_settled(&woke, Phase::Running) {
            return Err(format!(
                "machine did not settle Running after Wake: phase={:?} wanted={:?}",
                woke.phase(),
                woke.wanted()
            ));
        }

        // 8. Stop -> Remove BEFORE settle fails; Remove AFTER settle succeeds.
        backend
            .stop_machine(&created.id, false, Some(2_000))
            .await
            .map_err(|e| format!("stop_machine failed: {e}"))?;
        if validate_virtax_rpc(
            VirtaxPhase::Running,
            VirtaxPhase::Stopped,
            VirtaxRpc::Remove,
        )
        .is_ok()
            || backend.remove_machine(&created.id).await.is_ok()
        {
            return Err("Remove before Stopped settles must fail".to_owned());
        }
        let _ = wait_for_machine_phase(
            &backend,
            &created.id,
            Phase::Stopped,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("wait_for_machine_phase(Stopped) failed: {e}"))?;
        if validate_virtax_rpc(
            VirtaxPhase::Stopped,
            VirtaxPhase::Stopped,
            VirtaxRpc::Remove,
        )
        .is_err()
        {
            return Err("oracle rejected settled Remove".to_owned());
        }
        backend
            .remove_machine(&created.id)
            .await
            .map_err(|e| format!("settled remove_machine failed: {e}"))?;

        Ok(())
    })
}

fn make_refinement_spec(cfg: ModelConfig) -> ServiceSpec {
    ServiceSpec {
        name: "refine-svc".to_owned(),
        match_rule: MatchRule::Host {
            host: "refine.sluice.local".to_owned(),
        },
        protocol: UpstreamProtocol::AutoHttp,
        app_port: 8080,
        network_id: "net_refine".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/healthz".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 250,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 20,
            h2_goaway_grace_ms: 5,
        },
        scale: ScalePolicy {
            max_held_requests: usize::from(cfg.max_held_requests),
            hold_timeout_ms: 2_000,
            ..ScalePolicy::default()
        },
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

fn make_replica(r: usize, phase: ReplicaPhase) -> Arc<ReplicaState> {
    let id = format!("mch_v{}", r + 1);
    let rev = format!("v{}", r + 1);
    ReplicaState::new(
        id.clone(),
        rev,
        BackendEndpoint {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100 + (r as u16)),
            machine_id: id,
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::AutoHttp,
        },
        phase,
    )
}

fn build_pools_for_target(
    target: RoutingTarget,
    replicas: &[Arc<ReplicaState>; 2],
) -> Vec<RevisionPool> {
    let slo = SloPolicy::default();
    match target {
        RoutingTarget::V1Only => vec![RevisionPool {
            revision_id: "v1".to_owned(),
            weight: 100,
            is_canary: false,
            replicas: vec![Arc::clone(&replicas[0])],
            slo: SloTracker::new(slo),
        }],
        RoutingTarget::V2Only => vec![RevisionPool {
            revision_id: "v2".to_owned(),
            weight: 100,
            is_canary: false,
            replicas: vec![Arc::clone(&replicas[1])],
            slo: SloTracker::new(slo),
        }],
        RoutingTarget::CanarySplit => vec![
            RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 50,
                is_canary: false,
                replicas: vec![Arc::clone(&replicas[0])],
                slo: SloTracker::new(slo),
            },
            RevisionPool {
                revision_id: "v2".to_owned(),
                weight: 50,
                is_canary: true,
                replicas: vec![Arc::clone(&replicas[1])],
                slo: SloTracker::new(slo),
            },
        ],
        RoutingTarget::NoneHeld => Vec::new(),
    }
}

fn stored_service_for_wal_target(
    spec: &ServiceSpec,
    target: RoutingTarget,
    golden_point: Option<&Point>,
) -> StoredService {
    let (active_revision, canary_revision, canary_weight) = match target {
        RoutingTarget::V1Only => ("v1".to_owned(), None, 0),
        RoutingTarget::V2Only => ("v2".to_owned(), None, 0),
        RoutingTarget::CanarySplit => ("v1".to_owned(), Some("v2".to_owned()), 50),
        RoutingTarget::NoneHeld => ("none".to_owned(), None, 0),
    };
    StoredService {
        spec: spec.clone(),
        active_revision,
        canary_revision,
        canary_weight,
        sticky_header: None,
        sticky_mode: None,
        golden_point_id: golden_point.map(|p| p.id.clone()),
        golden_source_disk_id: golden_point.and_then(|p| p.disks.first().map(|d| d.disk.clone())),
        base_image: "demo:v1".to_owned(),
        updated_at_ms: 1,
    }
}

fn wal_target_from_stored(svc: &StoredService) -> Result<RoutingTarget, String> {
    match (svc.active_revision.as_str(), svc.canary_revision.as_deref()) {
        ("v1", None) => Ok(RoutingTarget::V1Only),
        ("v2", None) => Ok(RoutingTarget::V2Only),
        ("v1", Some("v2")) => Ok(RoutingTarget::CanarySplit),
        ("none", None) => Ok(RoutingTarget::NoneHeld),
        other => Err(format!("unexpected persisted WAL target: {other:?}")),
    }
}

fn virtax_phase_to_pb(phase: VirtaxPhase) -> Result<Phase, String> {
    match phase {
        VirtaxPhase::Stopped => Ok(Phase::Stopped),
        VirtaxPhase::Running => Ok(Phase::Running),
        VirtaxPhase::Hibernated => Ok(Phase::Hibernated),
        VirtaxPhase::Absent => Err("cannot settle Absent Virtax machine".to_owned()),
    }
}

/// Replays a clean BFS trace step-by-step against REAL `sluice_proxy` (`ReplicaState`,
/// `HoldGate`, `RoutingTable`) AND REAL `sluice_ctrl` (`InMemoryVirtaxBackend`, `StateStore`,
/// `PointManager`, `DiskBank`, `PoolBudgetGuard`), with ZERO silent no-op arms.
pub fn replay_trace_against_production(
    trace: &[(Action, CompactState)],
    cfg: ModelConfig,
) -> Result<(), String> {
    let owned_trace = trace.to_vec();
    run_async(async move {
        if owned_trace.is_empty() {
            return Err("empty trace".to_owned());
        }
        let spec = make_refinement_spec(cfg);
        let init = owned_trace[0].1;

        let backend = Arc::new(InMemoryVirtaxBackend::new());
        let store =
            Arc::new(StateStore::open_in_memory().map_err(|e| format!("StateStore init: {e}"))?);
        let events = EventBus::new(Arc::clone(&store));
        let disk_bank = Arc::new(DiskBank::new(Arc::clone(&store)));
        let budget_guard = PoolBudgetGuard::default();
        let point_mgr = PointManager::new(
            backend.clone(),
            Arc::clone(&store),
            events.clone(),
            Arc::clone(&disk_bank),
            budget_guard.clone(),
            Arc::new(RunningPhaseDrillProbe),
            Duration::ZERO,
        );

        let managed_labels = |rev: &str| {
            BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_SERVICE.to_owned(), spec.name.clone()),
                ("sluice.revision".to_owned(), rev.to_owned()),
            ])
        };

        // Provision initial v1 VM in backend matching `CompactState::initial()`.
        let init_disk = backend
            .create_disk_from_image(
                "demo:v1",
                None,
                Some("refine-init-disk-v1".to_owned()),
                managed_labels("v1"),
            )
            .await
            .map_err(|e| format!("init disk create failed: {e}"))?;
        let init_vm = backend
            .create_machine(CreateMachineSpec {
                name: "refine-init-v1".to_owned(),
                source: MachineSource::OciDisk {
                    disk_id: init_disk.id,
                    cpus: 1,
                    memory_bytes: 256 * 1024 * 1024,
                    command: Vec::new(),
                    args: Vec::new(),
                    guest_services: Vec::new(),
                },
                network_id: spec.network_id.clone(),
                egress: EgressPolicy::None,
                labels: managed_labels("v1"),
                tags: Vec::new(),
                on_worker: None,
            })
            .await
            .map_err(|e| format!("init machine create failed: {e}"))?;

        let mut vm_ids: [Option<String>; 2] = [Some(init_vm.id), None];
        let mut current_point: Option<Point> = None;
        let mut golden_point: Option<Point> = None;

        store
            .upsert_service(&stored_service_for_wal_target(&spec, init.wal_target(), None))
            .map_err(|e| format!("init WAL upsert_service failed: {e}"))?;

        let mut replicas = [
            make_replica(0, init.phase(0)),
            make_replica(1, init.phase(1)),
        ];
        let mut stream_guards: [Vec<StreamGuard>; 2] = [Vec::new(), Vec::new()];
        let mut ws_guards: [Vec<WsGuard>; 2] = [Vec::new(), Vec::new()];
        let mut promoting_guard: [Option<StreamGuard>; 2] = [None, None];

        let ready_flag = Arc::new(AtomicBool::new(
            init.routing_target() != RoutingTarget::NoneHeld,
        ));
        let wake_callbacks = Arc::new(AtomicUsize::new(0));
        let wake_cb_clone = Arc::clone(&wake_callbacks);
        let mut hold_gate = HoldGate::new(
            usize::from(cfg.max_held_requests),
            Duration::from_secs(2),
            Some(Arc::new(move || {
                wake_cb_clone.fetch_add(1, Ordering::SeqCst);
            })),
        );
        let mut held_tasks: Vec<tokio::task::JoinHandle<Result<(), HoldError>>> = Vec::new();
        let mut pending_released_ok: usize = 0;

        let mut routing = RoutingTable::new(RoutingSnapshot {
            generation: 1,
            services: vec![ServiceRoute {
                spec: spec.clone(),
                pools: build_pools_for_target(init.routing_target(), &replicas),
                sticky: None,
                hold_gate: Arc::clone(&hold_gate),
            }],
        });
        let mut loaded_snap: Option<(usize, Arc<RoutingSnapshot>)> = None;

        let uri: Uri = "/work".parse().expect("valid uri");
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_static("refine.sluice.local"),
        );

        for (step_idx, &(action, model_state)) in owned_trace.iter().enumerate().skip(1) {
            let prev_state = owned_trace[step_idx - 1].1;
            match action {
                Action::Initial => {}
                Action::LoadSnapshot(r) => {
                    let r = usize::from(r);
                    let snap = routing.load_full();
                    let rev = format!("v{}", r + 1);
                    let present = snap.services[0]
                        .pools
                        .iter()
                        .any(|p| p.revision_id == rev && p.weight > 0);
                    if !present {
                        return Err(format!(
                            "step {step_idx} LoadSnapshot(v{}): replica not present in live RoutingSnapshot",
                            r + 1
                        ));
                    }
                    loaded_snap = Some((r, snap));
                }
                Action::BeginTryAcquire(r) => {
                    let r = usize::from(r);
                    let Some((snap_r, _snap)) = loaded_snap.take() else {
                        return Err(format!("step {step_idx} BeginTryAcquire without snapshot"));
                    };
                    if snap_r != r {
                        return Err(format!("step {step_idx} snapshot replica mismatch"));
                    }
                }
                Action::CommitAcquireStream(r) => {
                    let r = usize::from(r);
                    let guard = replicas[r].try_acquire_stream().ok_or_else(|| {
                        format!(
                            "step {step_idx} CommitAcquireStream(v{}): real ReplicaState rejected Healthy acquisition",
                            r + 1
                        )
                    })?;
                    stream_guards[r].push(guard);
                }
                Action::RollbackAcquireStream(r) => {
                    let r = usize::from(r);
                    if replicas[r].try_acquire_stream().is_some() {
                        return Err(format!(
                            "step {step_idx} RollbackAcquireStream(v{}): real ReplicaState erroneously admitted non-Healthy replica (phase={:?})",
                            r + 1,
                            replicas[r].phase()
                        ));
                    }
                }
                Action::ReleaseStream(r) => {
                    let r = usize::from(r);
                    let guard = stream_guards[r].pop().ok_or_else(|| {
                        format!(
                            "step {step_idx} ReleaseStream(v{}): no StreamGuard to drop",
                            r + 1
                        )
                    })?;
                    drop(guard);
                }
                Action::StartWsUpgrade(r) => {
                    let r = usize::from(r);
                    let guard = stream_guards[r].pop().ok_or_else(|| {
                        format!(
                            "step {step_idx} StartWsUpgrade(v{}): no StreamGuard",
                            r + 1
                        )
                    })?;
                    let ws = guard.promote_to_ws();
                    if replicas[r].total_active() < 2 {
                        return Err(format!(
                            "step {step_idx} StartWsUpgrade(v{}): total_active dropped below 2 during promote_to_ws",
                            r + 1
                        ));
                    }
                    ws_guards[r].push(ws);
                    promoting_guard[r] = Some(guard);
                }
                Action::FinishWsUpgrade(r) => {
                    let r = usize::from(r);
                    let guard = promoting_guard[r].take().ok_or_else(|| {
                        format!(
                            "step {step_idx} FinishWsUpgrade(v{}): no promoting guard",
                            r + 1
                        )
                    })?;
                    drop(guard);
                    if replicas[r].total_active() == 0 {
                        return Err(format!(
                            "step {step_idx} FinishWsUpgrade(v{}): transient zero after WS promotion",
                            r + 1
                        ));
                    }
                }
                Action::CloseWs(r) => {
                    let r = usize::from(r);
                    let ws = ws_guards[r].pop().ok_or_else(|| {
                        format!("step {step_idx} CloseWs(v{}): no WsGuard", r + 1)
                    })?;
                    drop(ws);
                }
                Action::CreateMachineOci { replica, .. } => {
                    let r = usize::from(replica);
                    let rev = format!("v{}", r + 1);
                    let disk = backend
                        .create_disk_from_image(
                            &format!("demo:{rev}"),
                            None,
                            Some(format!("refine-disk-{rev}-{step_idx}")),
                            managed_labels(&rev),
                        )
                        .await
                        .map_err(|e| format!("step {step_idx} create_disk_from_image: {e}"))?;
                    let placed = backend
                        .create_machine(CreateMachineSpec {
                            name: format!("refine-oci-{rev}-{step_idx}"),
                            source: MachineSource::OciDisk {
                                disk_id: disk.id,
                                cpus: 1,
                                memory_bytes: 256 * 1024 * 1024,
                                command: Vec::new(),
                                args: Vec::new(),
                                guest_services: Vec::new(),
                            },
                            network_id: spec.network_id.clone(),
                            egress: EgressPolicy::None,
                            labels: managed_labels(&rev),
                            tags: Vec::new(),
                            on_worker: None,
                        })
                        .await
                        .map_err(|e| format!("step {step_idx} CreateMachineOci: {e}"))?;
                    vm_ids[r] = Some(placed.id);
                    replicas[r].set_phase(ReplicaPhase::Warming);
                }
                Action::CreateMachineFromPoint { replica, .. }
                | Action::DispatchFromPointWake { replica, .. } => {
                    let r = usize::from(replica);
                    let rev = format!("v{}", r + 1);
                    let pt = golden_point.as_ref().ok_or_else(|| {
                        format!("step {step_idx} FromPoint without golden Point")
                    })?;
                    let fork = disk_bank
                        .create_from_point_with_fallback(
                            &spec,
                            pt,
                            &rev,
                            "primary",
                            format!("refine-from-point-{rev}-{step_idx}"),
                            backend.as_ref(),
                        )
                        .await
                        .map_err(|e| format!("step {step_idx} FromPoint fork failed: {e}"))?;
                    vm_ids[r] = Some(fork.placed.id);
                    replicas[r].set_phase(ReplicaPhase::Warming);
                }
                Action::StartMachine(_) => {
                    return Err(format!(
                        "step {step_idx} unexpected Machine.Start in clean Virtax trace"
                    ));
                }
                Action::VirtaxSettle(r) => {
                    let r = usize::from(r);
                    let vm_id = vm_ids[r]
                        .as_deref()
                        .ok_or_else(|| format!("step {step_idx} VirtaxSettle(v{}) missing VM", r + 1))?;
                    let target_pb = virtax_phase_to_pb(model_state.vx_phase(r))?;
                    let placed = wait_for_machine_phase(
                        backend.as_ref(),
                        vm_id,
                        target_pb,
                        Duration::from_secs(5),
                    )
                    .await
                    .map_err(|e| format!("step {step_idx} VirtaxSettle(v{}) failed: {e}", r + 1))?;
                    if !is_machine_settled(&placed, target_pb) {
                        return Err(format!(
                            "step {step_idx} VirtaxSettle(v{}) did not settle to {target_pb:?}",
                            r + 1
                        ));
                    }
                }
                Action::BeaconPromoteHealthy(r) => {
                    let r = usize::from(r);
                    replicas[r].set_phase(ReplicaPhase::Healthy);
                    if prev_state.routing_target() == RoutingTarget::NoneHeld {
                        ready_flag.store(true, Ordering::Release);
                        let new_pools =
                            build_pools_for_target(model_state.routing_target(), &replicas);
                        routing.cutover_pools("refine-svc", new_pools);
                        store
                            .upsert_service(&stored_service_for_wal_target(
                                &spec,
                                model_state.wal_target(),
                                golden_point.as_ref(),
                            ))
                            .map_err(|e| format!("step {step_idx} WAL sync on wake promote: {e}"))?;
                        for task in held_tasks.drain(..) {
                            let res = tokio::time::timeout(Duration::from_secs(1), task)
                                .await
                                .map_err(|_| {
                                    format!("step {step_idx} held caller did not release")
                                })?
                                .map_err(|e| format!("step {step_idx} held caller join err: {e}"))?;
                            if res != Ok(()) {
                                return Err(format!(
                                    "step {step_idx} held caller returned {res:?}, expected Ok(())"
                                ));
                            }
                            pending_released_ok += 1;
                        }
                    }
                }
                Action::ReplicaStartupFault(r) => {
                    replicas[usize::from(r)].set_phase(ReplicaPhase::Faulted);
                }
                Action::CommitWalTarget => {
                    let stored = stored_service_for_wal_target(
                        &spec,
                        model_state.wal_target(),
                        golden_point.as_ref(),
                    );
                    store
                        .upsert_service(&stored)
                        .map_err(|e| format!("step {step_idx} CommitWalTarget failed: {e}"))?;
                    let read_back = store
                        .get_service(&spec.name)
                        .map_err(|e| format!("step {step_idx} WAL readback failed: {e}"))?
                        .ok_or_else(|| format!("step {step_idx} WAL row missing"))?;
                    let persisted_target = wal_target_from_stored(&read_back)?;
                    if persisted_target != model_state.wal_target() {
                        return Err(format!(
                            "step {step_idx} WAL target mismatch: persisted={persisted_target:?} model={:?}",
                            model_state.wal_target()
                        ));
                    }
                }
                Action::StartCanarySplit => {
                    let new_pools = build_pools_for_target(RoutingTarget::CanarySplit, &replicas);
                    routing.cutover_pools("refine-svc", new_pools);
                    if !matches!(
                        routing.resolve(8080, &uri, &headers),
                        RouteResolution::Selected(_)
                    ) {
                        return Err(format!(
                            "step {step_idx} StartCanarySplit: RoutingTable::resolve failed"
                        ));
                    }
                }
                Action::AutoRollbackCanary => {
                    let rb = routing
                        .rollback_canary("refine-svc", "v2")
                        .ok_or_else(|| format!("step {step_idx} rollback_canary returned None"))?;
                    if rb.fallback_revision != "v1" {
                        return Err(format!(
                            "step {step_idx} rollback fallback={}, expected v1",
                            rb.fallback_revision
                        ));
                    }
                }
                Action::AtomicCutover(to_r) => {
                    let dst_target = RoutingTarget::for_single_replica(usize::from(to_r));
                    let new_pools = build_pools_for_target(dst_target, &replicas);
                    let _old = routing
                        .cutover_pools("refine-svc", new_pools)
                        .ok_or_else(|| format!("step {step_idx} cutover_pools returned None"))?;
                    if !routing.has_healthy_replica("refine-svc") {
                        return Err(format!(
                            "step {step_idx} AtomicCutover: zero healthy replicas after swap"
                        ));
                    }
                }
                Action::BeginHibernateService => {
                    ready_flag.store(false, Ordering::Release);
                    let _old = routing
                        .cutover_pools("refine-svc", Vec::new())
                        .ok_or_else(|| format!("step {step_idx} hibernate cutover_pools None"))?;
                    if routing.has_healthy_replica("refine-svc") {
                        return Err(format!(
                            "step {step_idx} BeginHibernateService: still reports healthy replica"
                        ));
                    }
                }
                Action::DrainTimeout(r) => {
                    let r = usize::from(r);
                    let outcome = replicas[r]
                        .drain(DrainPolicy {
                            drain_timeout_ms: 5,
                            h2_goaway_grace_ms: 1,
                        })
                        .await;
                    match outcome {
                        DrainOutcome::TimedOut {
                            remaining_in_flight,
                            remaining_ws,
                        } => {
                            if remaining_in_flight != model_state.committed_in_flight(r) as usize
                                || remaining_ws != model_state.active_ws(r) as usize
                            {
                                return Err(format!(
                                    "step {step_idx} DrainTimeout(v{}) mismatch: real=({remaining_in_flight},{remaining_ws}) model=({},{})",
                                    r + 1,
                                    model_state.committed_in_flight(r),
                                    model_state.active_ws(r)
                                ));
                            }
                        }
                        DrainOutcome::Drained { .. } => {
                            return Err(format!(
                                "step {step_idx} DrainTimeout(v{}): unexpectedly drained while active",
                                r + 1
                            ));
                        }
                    }
                }
                Action::AbortHibernateAfterDrainTimeout(r) => {
                    let r = usize::from(r);
                    replicas[r].set_phase(ReplicaPhase::Healthy);
                    ready_flag.store(true, Ordering::Release);
                    let restored = build_pools_for_target(model_state.routing_target(), &replicas);
                    routing.cutover_pools("refine-svc", restored);
                    store
                        .upsert_service(&stored_service_for_wal_target(
                            &spec,
                            model_state.wal_target(),
                            golden_point.as_ref(),
                        ))
                        .map_err(|e| format!("step {step_idx} WAL sync on abort hibernate: {e}"))?;
                    for task in held_tasks.drain(..) {
                        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
                        pending_released_ok += 1;
                    }
                }
                Action::FinishDrain(r) => {
                    let r = usize::from(r);
                    if !replicas[r].is_drained() {
                        return Err(format!(
                            "step {step_idx} FinishDrain(v{}): real ReplicaState not drained",
                            r + 1
                        ));
                    }
                    let outcome = replicas[r]
                        .drain(DrainPolicy {
                            drain_timeout_ms: 50,
                            h2_goaway_grace_ms: 1,
                        })
                        .await;
                    if !matches!(outcome, DrainOutcome::Drained { .. }) {
                        return Err(format!(
                            "step {step_idx} FinishDrain(v{}): expected Drained, got {outcome:?}",
                            r + 1
                        ));
                    }
                }
                Action::StopMachine(r) => {
                    let r = usize::from(r);
                    if !replicas[r].is_drained() {
                        return Err(format!(
                            "step {step_idx} StopMachine(v{}): real ReplicaState still active",
                            r + 1
                        ));
                    }
                    let vm_id = vm_ids[r]
                        .as_deref()
                        .ok_or_else(|| format!("step {step_idx} StopMachine(v{}) missing VM", r + 1))?;
                    backend
                        .stop_machine(vm_id, false, Some(20))
                        .await
                        .map_err(|e| format!("step {step_idx} stop_machine(v{}) failed: {e}", r + 1))?;
                    replicas[r].set_phase(ReplicaPhase::Quiesced);
                }
                Action::RemoveMachine(r) => {
                    let r = usize::from(r);
                    let vm_id = vm_ids[r].take().ok_or_else(|| {
                        format!("step {step_idx} RemoveMachine(v{}) missing VM", r + 1)
                    })?;
                    let _ = backend
                        .remove_machine(&vm_id)
                        .await
                        .map_err(|e| format!("step {step_idx} remove_machine(v{}) failed: {e}", r + 1))?;
                }
                Action::HibernateMachine(r) => {
                    let r = usize::from(r);
                    if !replicas[r].is_drained() {
                        return Err(format!(
                            "step {step_idx} HibernateMachine(v{}): real ReplicaState still active",
                            r + 1
                        ));
                    }
                    let vm_id = vm_ids[r].as_deref().ok_or_else(|| {
                        format!("step {step_idx} HibernateMachine(v{}) missing VM", r + 1)
                    })?;
                    backend
                        .hibernate_machine(vm_id)
                        .await
                        .map_err(|e| {
                            format!("step {step_idx} hibernate_machine(v{}) failed: {e}", r + 1)
                        })?;
                    replicas[r].set_phase(ReplicaPhase::Hibernated);
                }
                Action::DispatchWakeRpc(r) => {
                    let r = usize::from(r);
                    let vm_id = vm_ids[r].as_deref().ok_or_else(|| {
                        format!("step {step_idx} DispatchWakeRpc(v{}) missing VM", r + 1)
                    })?;
                    let will_fail = owned_trace[step_idx + 1..]
                        .iter()
                        .take_while(|&&(a, _)| a != Action::VirtaxSettle(r as u8))
                        .any(|&(a, _)| a == Action::WakeRpcFailed(r as u8));
                    if will_fail {
                        backend.set_fail_wake(Some("refinement injected wake failure".to_owned()));
                        let res = backend.wake_machine(vm_id).await;
                        backend.set_fail_wake(None);
                        if res.is_ok() {
                            return Err(format!(
                                "step {step_idx} DispatchWakeRpc(v{}) expected injected RPC error",
                                r + 1
                            ));
                        }
                    } else {
                        backend
                            .wake_machine(vm_id)
                            .await
                            .map_err(|e| {
                                format!("step {step_idx} wake_machine(v{}) failed: {e}", r + 1)
                            })?;
                    }
                    replicas[r].set_phase(ReplicaPhase::Warming);
                }
                Action::HoldGateArrive => {
                    let before_held = hold_gate.stats().held_count;
                    let g = Arc::clone(&hold_gate);
                    let rf = Arc::clone(&ready_flag);
                    held_tasks.push(tokio::spawn(async move {
                        g.wait_until_ready(|| rf.load(Ordering::Acquire)).await
                    }));
                    tokio::time::timeout(Duration::from_secs(1), async {
                        while hold_gate.stats().held_count <= before_held {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .map_err(|_| format!("step {step_idx} HoldGateArrive did not hold caller"))?;

                    // When at capacity, prove real HoldGate fail-fasts overflow (INV-6).
                    if hold_gate.stats().held_count == usize::from(cfg.max_held_requests) {
                        let overflow = hold_gate
                            .wait_until_ready(|| ready_flag.load(Ordering::Acquire))
                            .await;
                        if overflow != Err(HoldError::Overflow) {
                            return Err(format!(
                                "step {step_idx} HoldGate overflow returned {overflow:?}, expected Err(Overflow)"
                            ));
                        }
                    }
                }
                Action::HoldGateClientCancel => {
                    let task = held_tasks.pop().ok_or_else(|| {
                        format!("step {step_idx} HoldGateClientCancel with no held task")
                    })?;
                    task.abort();
                    let _ = task.await;
                }
                Action::NotifyWakeFailed | Action::WakeRpcFailed(_) => {
                    if let Action::WakeRpcFailed(r_u8) = action {
                        let r = usize::from(r_u8);
                        if model_state.vx_phase(r) == VirtaxPhase::Absent
                            && let Some(vm_id) = vm_ids[r].take()
                        {
                            let _ = stop_and_remove_machine_settled(
                                backend.as_ref(),
                                &vm_id,
                                true,
                                None,
                                Duration::from_secs(5),
                            )
                            .await;
                        }
                        replicas[r].set_phase(model_state.phase(r));
                    }
                    hold_gate.notify_wake_failed();
                    for task in held_tasks.drain(..) {
                        let res = tokio::time::timeout(Duration::from_secs(1), task)
                            .await
                            .map_err(|_| format!("step {step_idx} WakeFailed caller hung"))?
                            .map_err(|e| format!("step {step_idx} WakeFailed join err: {e}"))?;
                        if res != Err(HoldError::WakeFailed) {
                            return Err(format!(
                                "step {step_idx} expected Err(HoldError::WakeFailed), got {res:?}"
                            ));
                        }
                    }
                }
                Action::HoldGateRelease => {
                    if pending_released_ok == 0 {
                        return Err(format!(
                            "step {step_idx} HoldGateRelease with no released callers"
                        ));
                    }
                    pending_released_ok -= 1;
                }
                Action::CapturePointStart { .. } => {
                    let _usage = budget_guard
                        .check_capture_budget(&spec.name, backend.as_ref(), &events)
                        .await
                        .map_err(|e| format!("step {step_idx} PoolBudgetGuard check failed: {e}"))?;
                    let src_idx = if prev_state.phase(0) == ReplicaPhase::Healthy
                        && vm_ids[0].is_some()
                    {
                        0
                    } else if prev_state.phase(1) == ReplicaPhase::Healthy && vm_ids[1].is_some() {
                        1
                    } else {
                        return Err(format!(
                            "step {step_idx} CapturePointStart with no Healthy source VM"
                        ));
                    };
                    let src_vm_id = vm_ids[src_idx]
                        .as_deref()
                        .ok_or_else(|| format!("step {step_idx} source VM missing"))?;
                    let captured = backend
                        .capture_point(
                            src_vm_id,
                            Some(format!("refine-pt-{step_idx}")),
                            managed_labels(&format!("v{}", src_idx + 1)),
                        )
                        .await
                        .map_err(|e| format!("step {step_idx} capture_point failed: {e}"))?;
                    current_point = Some(captured);
                }
                Action::PointReadyAndPin => {
                    let pt_id = current_point
                        .as_ref()
                        .map(|p| p.id.clone())
                        .ok_or_else(|| format!("step {step_idx} PointReadyAndPin without Point"))?;
                    let ready = backend
                        .wait_point_ready(&pt_id)
                        .await
                        .map_err(|e| format!("step {step_idx} wait_point_ready failed: {e}"))?;
                    let pinned = backend
                        .pin_point(&ready.id, Vec::new())
                        .await
                        .map_err(|e| format!("step {step_idx} pin_point failed: {e}"))?;
                    // Confirm pinned Point cannot be deleted before Unpin.
                    if backend.remove_point(&pinned.id).await.is_ok() {
                        return Err(format!(
                            "step {step_idx} remove_point succeeded on pinned Point {}",
                            pinned.id
                        ));
                    }
                    let frozen_disk = pinned
                        .disks
                        .first()
                        .map(|d| d.disk.clone())
                        .unwrap_or_default();
                    store
                        .upsert_point(&StoredPoint {
                            point_id: pinned.id.clone(),
                            service_name: spec.name.clone(),
                            revision_id: "v1".to_owned(),
                            frozen_disk_id: frozen_disk,
                            pinned: true,
                            drill_passed: false,
                            is_golden: false,
                            created_at_ms: step_idx as u64,
                        })
                        .map_err(|e| format!("step {step_idx} store.upsert_point failed: {e}"))?;
                    current_point = Some(pinned);
                }
                Action::PointDrillPromoteGolden => {
                    let pinned = current_point.as_ref().ok_or_else(|| {
                        format!("step {step_idx} PointDrillPromoteGolden without pinned Point")
                    })?;
                    let drill = point_mgr.run_restore_drill(&spec, pinned, "v1").await;
                    if !drill.passed {
                        return Err(format!(
                            "step {step_idx} PointManager::run_restore_drill failed: {:?}",
                            drill.error
                        ));
                    }
                    let frozen_disk = pinned
                        .disks
                        .first()
                        .map(|d| d.disk.clone())
                        .ok_or_else(|| {
                            format!("step {step_idx} pinned Point missing frozen disk")
                        })?;
                    store
                        .set_golden_point(&spec.name, &pinned.id, &frozen_disk, step_idx as u64)
                        .map_err(|e| format!("step {step_idx} set_golden_point failed: {e}"))?;
                    let _ = disk_bank
                        .replenish_for_point(&spec.name, pinned, 1, backend.as_ref())
                        .await
                        .map_err(|e| {
                            format!("step {step_idx} DiskBank::replenish_for_point failed: {e}")
                        })?;
                    golden_point = Some(pinned.clone());
                }
                Action::PointUnpin => {
                    let pt = current_point
                        .as_ref()
                        .ok_or_else(|| format!("step {step_idx} PointUnpin without Point"))?;
                    let unpinned = backend
                        .unpin_point(&pt.id)
                        .await
                        .map_err(|e| format!("step {step_idx} unpin_point failed: {e}"))?;
                    if golden_point.as_ref().is_some_and(|g| g.id == pt.id) {
                        golden_point = None;
                    }
                    current_point = Some(unpinned);
                }
                Action::PointRemove => {
                    let pt = current_point
                        .take()
                        .ok_or_else(|| format!("step {step_idx} PointRemove without Point"))?;
                    backend
                        .remove_point(&pt.id)
                        .await
                        .map_err(|e| format!("step {step_idx} remove_point failed: {e}"))?;
                    store
                        .delete_point(&pt.id)
                        .map_err(|e| format!("step {step_idx} delete_point failed: {e}"))?;
                    if backend.get_point(&pt.id).await.is_ok() {
                        return Err(format!(
                            "step {step_idx} Point {} still exists after remove_point",
                            pt.id
                        ));
                    }
                }
                Action::SigkillSluiced => {
                    for task in held_tasks.drain(..) {
                        task.abort();
                        let _ = task.await;
                    }
                    pending_released_ok = 0;
                    loaded_snap = None;
                    promoting_guard = [None, None];
                    stream_guards[0].clear();
                    stream_guards[1].clear();
                    ws_guards[0].clear();
                    ws_guards[1].clear();
                    if prev_state.point_state() == PointState::Capturing {
                        current_point = None;
                    }
                }
                Action::RestartSluiced => {
                    // Verify real SQLite WAL matches the model's reconciled routing target (CTR-3).
                    let persisted = store
                        .get_service(&spec.name)
                        .map_err(|e| format!("step {step_idx} RestartSluiced WAL read: {e}"))?
                        .ok_or_else(|| {
                            format!("step {step_idx} RestartSluiced missing WAL service")
                        })?;
                    let persisted_target = wal_target_from_stored(&persisted)?;
                    if persisted_target != model_state.routing_target() {
                        return Err(format!(
                            "step {step_idx} RestartSluiced WAL target mismatch: persisted={persisted_target:?} model={:?}",
                            model_state.routing_target()
                        ));
                    }
                    for (r, vm_slot) in vm_ids.iter().enumerate() {
                        if model_state.routing_target().routes_to(r) {
                            let vm_id = vm_slot.as_deref().ok_or_else(|| {
                                format!(
                                    "step {step_idx} RestartSluiced CTR-3: routed v{} VM missing",
                                    r + 1
                                )
                            })?;
                            let placed = backend.get_machine(vm_id).await.map_err(|e| {
                                format!(
                                    "step {step_idx} RestartSluiced get_machine(v{}): {e}",
                                    r + 1
                                )
                            })?;
                            if placed.phase() != Phase::Running {
                                return Err(format!(
                                    "step {step_idx} RestartSluiced CTR-3: routed v{} VM phase={:?}, expected Running",
                                    r + 1,
                                    placed.phase()
                                ));
                            }
                        }
                    }

                    replicas = [
                        make_replica(0, model_state.phase(0)),
                        make_replica(1, model_state.phase(1)),
                    ];
                    ready_flag.store(
                        model_state.routing_target() != RoutingTarget::NoneHeld,
                        Ordering::Release,
                    );
                    let cb_clone = Arc::clone(&wake_callbacks);
                    hold_gate = HoldGate::new(
                        usize::from(cfg.max_held_requests),
                        Duration::from_secs(2),
                        Some(Arc::new(move || {
                            cb_clone.fetch_add(1, Ordering::SeqCst);
                        })),
                    );
                    routing = RoutingTable::new(RoutingSnapshot {
                        generation: 1,
                        services: vec![ServiceRoute {
                            spec: spec.clone(),
                            pools: build_pools_for_target(model_state.routing_target(), &replicas),
                            sticky: None,
                            hold_gate: Arc::clone(&hold_gate),
                        }],
                    });
                }
            }

            // Assert exact model-to-production state refinement whenever sluiced is alive.
            if model_state.sluiced_alive() {
                for (r, replica) in replicas.iter().enumerate() {
                    if replica.phase() != model_state.phase(r) {
                        return Err(format!(
                            "step {step_idx} ({}) phase mismatch on v{}: real={:?} model={:?}",
                            action.label(),
                            r + 1,
                            replica.phase(),
                            model_state.phase(r)
                        ));
                    }
                    if !model_state.acquiring(r) {
                        if replica.in_flight() != usize::from(model_state.in_flight(r)) {
                            return Err(format!(
                                "step {step_idx} ({}) in_flight mismatch on v{}: real={} model={}",
                                action.label(),
                                r + 1,
                                replica.in_flight(),
                                model_state.in_flight(r)
                            ));
                        }
                        if replica.active_ws() != usize::from(model_state.active_ws(r)) {
                            return Err(format!(
                                "step {step_idx} ({}) active_ws mismatch on v{}: real={} model={}",
                                action.label(),
                                r + 1,
                                replica.active_ws(),
                                model_state.active_ws(r)
                            ));
                        }
                    }
                }

                // When routing_target == NoneHeld and not recovering mid-wake from SIGKILL,
                // verify HoldGate held_count and wake_in_flight latch match the model exactly.
                if model_state.routing_target() == RoutingTarget::NoneHeld
                    && !matches!(action, Action::RestartSluiced)
                {
                    let stats = hold_gate.stats();
                    if stats.held_count != usize::from(model_state.hold_gate_held()) {
                        return Err(format!(
                            "step {step_idx} ({}) hold_gate held_count mismatch: real={} model={}",
                            action.label(),
                            stats.held_count,
                            model_state.hold_gate_held()
                        ));
                    }
                    if hold_gate.is_wake_in_flight() != model_state.wake_latch() {
                        return Err(format!(
                            "step {step_idx} ({}) hold_gate wake_in_flight mismatch: real={} model={}",
                            action.label(),
                            hold_gate.is_wake_in_flight(),
                            model_state.wake_latch()
                        ));
                    }
                }
            }
        }

        // Clean up any remaining tasks/guards.
        for task in held_tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        Ok(())
    })
}

/// Runs all real production coupling checks (`CTR-1`, `CTR-2`, `CTR-3`, Virtax Raft oracle parity,
/// and zero-dead-arm BFS adversarial trace replay against real `sluice-proxy` and `sluice-ctrl`).
pub fn run_production_refinement(cfg: ModelConfig) -> ProductionRefinementReport {
    let ctr1_ok = verify_production_egress_contract().is_ok();
    let ctr2_ok = verify_production_cow_abi_contract().is_ok();
    let ctr3_ok = verify_production_wal_cutover_durability().is_ok();
    let oracle_ok = verify_virtax_raft_oracle_parity().is_ok();

    let targets: &[TraceTarget] = &[
        ("cutover_stale_reader_dekker_race", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::V2Only
                && s.phase(0) == ReplicaPhase::Draining
                && s.acquiring(0)
        }),
        ("ws_active_during_cutover_drain", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::V2Only
                && s.phase(0) == ReplicaPhase::Draining
                && s.active_ws(0) >= 1
                && s.in_flight(0) == 0
        }),
        ("canary_split_with_live_traffic", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::CanarySplit
                && s.committed_in_flight(0) >= 1
                && s.committed_in_flight(1) >= 1
        }),
        ("hibernate_holdgate_coalesce_single_flight", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::NoneHeld
                && s.hold_gate_held() == 2
                && s.wake_latch()
                && s.wake_rpcs_active() == 1
        }),
        ("drain_timeout_during_hibernate", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::NoneHeld
                && s.phase(0) == ReplicaPhase::Draining
                && s.drain_timed_out(0)
                && s.committed_in_flight(0) >= 1
        }),
        ("non_atomic_arcswap_wal_crash_window", |s| {
            !s.sluiced_alive()
                && s.routing_target() == RoutingTarget::V2Only
                && s.wal_target() == RoutingTarget::V1Only
                && s.vx_phase(0) == VirtaxPhase::Running
        }),
        ("golden_point_frompoint_wake_and_gc", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::NoneHeld
                && s.point_state() == PointState::GoldenDrilled
                && s.vx_phase(0) == VirtaxPhase::Absent
                && s.vx_phase(1) == VirtaxPhase::Absent
                && s.hold_gate_held() == 1
                && s.wake_queued()
        }),
        ("stale_reader_loaded_before_cutover", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::V2Only
                && s.phase(0) == ReplicaPhase::Draining
                && s.stale_reader() == StaleReader::ReadingV1
        }),
    ];

    let verifier = BfsVerifier::new(cfg);
    let extracted = verifier.extract_shortest_traces(targets);

    let mut exercised_actions: BTreeSet<String> = BTreeSet::new();
    let mut replayed_traces = Vec::with_capacity(targets.len() + 3);

    for &(target_name, _) in targets {
        if let Some((_, base_trace)) = extracted.iter().find(|(n, _)| n == target_name) {
            // Extend BFS target traces through the critical post-race / post-crash / Point GC
            // completion steps so ZERO replay arms remain unexecuted.
            let suffix: &[Action] = match target_name {
                "cutover_stale_reader_dekker_race" => &[
                    Action::RollbackAcquireStream(0),
                    Action::FinishDrain(0),
                    Action::CommitWalTarget,
                    Action::StopMachine(0),
                    Action::VirtaxSettle(0),
                    Action::RemoveMachine(0),
                ],
                "ws_active_during_cutover_drain" => &[
                    Action::CloseWs(0),
                    Action::FinishDrain(0),
                    Action::CommitWalTarget,
                    Action::StopMachine(0),
                    Action::VirtaxSettle(0),
                    Action::RemoveMachine(0),
                ],
                "non_atomic_arcswap_wal_crash_window" => &[Action::RestartSluiced],
                "golden_point_frompoint_wake_and_gc" => &[
                    Action::DispatchFromPointWake {
                        replica: 0,
                        egress: VirtaxEgressEncoding::EverythingFalseDenyAll,
                    },
                    Action::VirtaxSettle(0),
                    Action::BeaconPromoteHealthy(0),
                    Action::HoldGateRelease,
                    Action::PointUnpin,
                    Action::PointRemove,
                ],
                "stale_reader_loaded_before_cutover" => {
                    &[Action::BeginTryAcquire(0), Action::RollbackAcquireStream(0)]
                }
                _ => &[],
            };

            let full_trace_res = if suffix.is_empty() {
                Ok(base_trace.clone())
            } else {
                extend_verified_clean_trace(base_trace, suffix, cfg)
            };

            match full_trace_res {
                Ok(full_trace) => {
                    match replay_trace_against_production(&full_trace, cfg) {
                        Ok(()) => {
                            for &(act, _) in full_trace.iter().skip(1) {
                                exercised_actions.insert(act.kind_name().to_owned());
                            }
                            replayed_traces.push(ReplayedTraceSummary {
                                name: target_name.to_owned(),
                                steps: full_trace.len().saturating_sub(1),
                                passed: true,
                                error: None,
                            });
                        }
                        Err(err) => replayed_traces.push(ReplayedTraceSummary {
                            name: target_name.to_owned(),
                            steps: full_trace.len().saturating_sub(1),
                            passed: false,
                            error: Some(err),
                        }),
                    }
                }
                Err(err) => replayed_traces.push(ReplayedTraceSummary {
                    name: target_name.to_owned(),
                    steps: base_trace.len().saturating_sub(1),
                    passed: false,
                    error: Some(err),
                }),
            }
        } else {
            replayed_traces.push(ReplayedTraceSummary {
                name: target_name.to_owned(),
                steps: 0,
                passed: false,
                error: Some("target state was not reachable in BFS".to_owned()),
            });
        }
    }

    // Also replay complete wake-failure + recovery (`HoldGate::notify_wake_failed()`),
    // canary auto-rollback, and hibernate drain-timeout abort traces.
    for (extra_name, extra_actions) in [
        (
            "holdgate_wake_failed_and_retry",
            vec![
                Action::BeginHibernateService,
                Action::FinishDrain(0),
                Action::CommitWalTarget,
                Action::HibernateMachine(0),
                Action::VirtaxSettle(0),
                Action::HoldGateArrive,
                Action::HoldGateArrive,
                Action::DispatchWakeRpc(0),
                Action::WakeRpcFailed(0),
                Action::HoldGateArrive,
                Action::DispatchWakeRpc(0),
                Action::HoldGateClientCancel,
                Action::VirtaxSettle(0),
                Action::BeaconPromoteHealthy(0),
            ],
        ),
        (
            "canary_rollback_and_drain_quiesce",
            vec![
                Action::CreateMachineOci {
                    replica: 1,
                    egress: VirtaxEgressEncoding::EverythingFalseDenyAll,
                },
                Action::VirtaxSettle(1),
                Action::BeaconPromoteHealthy(1),
                Action::StartCanarySplit,
                Action::CommitWalTarget,
                Action::LoadSnapshot(1),
                Action::BeginTryAcquire(1),
                Action::CommitAcquireStream(1),
                Action::AutoRollbackCanary,
                Action::ReleaseStream(1),
                Action::FinishDrain(1),
                Action::CommitWalTarget,
                Action::StopMachine(1),
                Action::VirtaxSettle(1),
                Action::RemoveMachine(1),
            ],
        ),
        (
            "hibernate_drain_timeout_abort_recovery",
            vec![
                Action::LoadSnapshot(0),
                Action::BeginTryAcquire(0),
                Action::CommitAcquireStream(0),
                Action::BeginHibernateService,
                Action::DrainTimeout(0),
                Action::AbortHibernateAfterDrainTimeout(0),
                Action::ReleaseStream(0),
            ],
        ),
    ] {
        match build_verified_clean_trace(&extra_actions, cfg).and_then(|tr| {
            replay_trace_against_production(&tr, cfg).map(|()| tr)
        }) {
            Ok(tr) => {
                for &(act, _) in tr.iter().skip(1) {
                    exercised_actions.insert(act.kind_name().to_owned());
                }
                replayed_traces.push(ReplayedTraceSummary {
                    name: extra_name.to_owned(),
                    steps: tr.len() - 1,
                    passed: true,
                    error: None,
                });
            }
            Err(err) => replayed_traces.push(ReplayedTraceSummary {
                name: extra_name.to_owned(),
                steps: 0,
                passed: false,
                error: Some(err),
            }),
        }
    }

    let all_passed = ctr1_ok
        && ctr2_ok
        && ctr3_ok
        && oracle_ok
        && replayed_traces.iter().all(|t| t.passed);

    ProductionRefinementReport {
        ctr1_egress_none_is_everything_false: ctr1_ok,
        ctr2_cow_snapshot_scales_by_4096: ctr2_ok,
        ctr3_production_wal_cutover_and_hibernate_timeout: ctr3_ok,
        virtax_raft_oracle_parity: oracle_ok,
        exercised_replay_actions: exercised_actions.into_iter().collect(),
        replayed_traces,
        all_passed,
    }
}

fn extend_verified_clean_trace(
    base: &[(Action, CompactState)],
    suffix: &[Action],
    cfg: ModelConfig,
) -> Result<Vec<(Action, CompactState)>, String> {
    let mut trace = base.to_vec();
    let mut cur = trace
        .last()
        .map(|&(_, s)| s)
        .ok_or_else(|| "cannot extend empty trace".to_owned())?;
    let mut scratch = Vec::with_capacity(64);
    for &act in suffix {
        crate::model::next_transitions(cur, cfg, None, &mut scratch);
        let Some(&(_, next)) = scratch.iter().find(|&&(a, _)| a == act) else {
            return Err(format!(
                "clean model does not enable extension action {} from {:?}",
                act.label(),
                cur.decode()
            ));
        };
        if let Some(inv) = crate::model::check_transition_invariants(cur, act, next, cfg)
            .or_else(|| crate::model::check_state_invariants(next, cfg))
        {
            return Err(format!(
                "clean trace extension violated {:?} on {}",
                inv,
                act.label()
            ));
        }
        cur = next;
        trace.push((act, cur));
    }
    Ok(trace)
}

fn build_verified_clean_trace(
    actions: &[Action],
    cfg: ModelConfig,
) -> Result<Vec<(Action, CompactState)>, String> {
    let init = vec![(Action::Initial, CompactState::initial())];
    extend_verified_clean_trace(&init, actions, cfg)
}
