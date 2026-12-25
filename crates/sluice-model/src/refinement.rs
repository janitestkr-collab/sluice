use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Uri};
use serde::{Deserialize, Serialize};
use sluice_ctrl::{
    CreateMachineSpec, InMemoryVirtaxBackend, LABEL_MANAGED, LABEL_SERVICE, MachineSource,
    VirtaxControlBackend, is_machine_settled, to_virtax_egress, wait_for_machine_phase,
};
use sluice_proto::pb::virtax::machine::{Phase, egress};
use sluice_proto::{
    DrainPolicy, EgressPolicy, EgressRule, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase,
    ScalePolicy, ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use sluice_proxy::{
    BackendEndpoint, DrainOutcome, HoldError, HoldGate, ReplicaState, RevisionPool,
    RouteResolution, RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker, StreamGuard, WsGuard,
};

use crate::bfs::{BfsVerifier, TraceTarget};
use crate::model::{
    Action, CompactState, ModelConfig, PointState, RoutingTarget, SAMPLE_COW_DIRTY_PAGES,
    StaleReader, VirtaxPhase, VirtaxRpc, validate_virtax_rpc,
};

/// Result of replaying one BFS-discovered adversarial trace against real `sluice-proxy` types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayedTraceSummary {
    pub name: String,
    pub steps: usize,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary of real production coupling checks (`CTR-1`, `CTR-2`, Virtax Raft oracle parity,
/// and BFS adversarial trace replay against `ReplicaState`, `HoldGate`, and `RoutingTable`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionRefinementReport {
    pub ctr1_egress_none_is_everything_false: bool,
    pub ctr2_cow_snapshot_scales_by_4096: bool,
    pub virtax_raft_oracle_parity: bool,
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

        // 6. Point Unpin -> Remove contract parity.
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

        // 7. Hibernate on settled Running -> Wake on settled Hibernated -> Stop -> Remove.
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

/// Replays a clean BFS trace step-by-step against REAL `sluice_proxy::ReplicaState`,
/// `sluice_proxy::HoldGate`, and `sluice_proxy::RoutingTable`, asserting exact state refinement
/// at every step.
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

        let mut replicas = [
            make_replica(0, init.phase(0)),
            make_replica(1, init.phase(1)),
        ];
        let mut stream_guards: [Vec<StreamGuard>; 2] = [Vec::new(), Vec::new()];
        let mut ws_guards: [Vec<WsGuard>; 2] = [Vec::new(), Vec::new()];
        let mut promoting_guard: [Option<StreamGuard>; 2] = [None, None];

        let ready_flag = Arc::new(AtomicBool::new(init.routing_target() != RoutingTarget::NoneHeld));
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
                        format!("step {step_idx} ReleaseStream(v{}): no StreamGuard to drop", r + 1)
                    })?;
                    drop(guard);
                }
                Action::StartWsUpgrade(r) => {
                    let r = usize::from(r);
                    let guard = stream_guards[r].pop().ok_or_else(|| {
                        format!("step {step_idx} StartWsUpgrade(v{}): no StreamGuard", r + 1)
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
                        format!("step {step_idx} FinishWsUpgrade(v{}): no promoting guard", r + 1)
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
                Action::CreateMachineOci { replica, .. }
                | Action::CreateMachineFromPoint { replica, .. }
                | Action::DispatchFromPointWake { replica, .. } => {
                    let r = usize::from(replica);
                    replicas[r].set_phase(ReplicaPhase::Warming);
                }
                Action::BeaconPromoteHealthy(r) => {
                    let r = usize::from(r);
                    replicas[r].set_phase(ReplicaPhase::Healthy);
                    if prev_state.routing_target() == RoutingTarget::NoneHeld {
                        ready_flag.store(true, Ordering::Release);
                        let new_pools =
                            build_pools_for_target(model_state.routing_target(), &replicas);
                        routing.cutover_pools("refine-svc", new_pools);
                        // All currently held callers wake up cleanly on notify_ready().
                        for task in held_tasks.drain(..) {
                            let res = tokio::time::timeout(Duration::from_secs(1), task)
                                .await
                                .map_err(|_| format!("step {step_idx} held caller did not release"))?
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
                Action::StartCanarySplit => {
                    let new_pools = build_pools_for_target(RoutingTarget::CanarySplit, &replicas);
                    routing.cutover_pools("refine-svc", new_pools);
                    if !matches!(routing.resolve(8080, &uri, &headers), RouteResolution::Selected(_)) {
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
                    replicas[r].set_phase(ReplicaPhase::Quiesced);
                }
                Action::HibernateMachine(r) => {
                    let r = usize::from(r);
                    if !replicas[r].is_drained() {
                        return Err(format!(
                            "step {step_idx} HibernateMachine(v{}): real ReplicaState still active",
                            r + 1
                        ));
                    }
                    replicas[r].set_phase(ReplicaPhase::Hibernated);
                }
                Action::DispatchWakeRpc(r) => {
                    replicas[usize::from(r)].set_phase(ReplicaPhase::Warming);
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
                    if let Action::WakeRpcFailed(r) = action {
                        replicas[usize::from(r)].set_phase(model_state.phase(usize::from(r)));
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
                }
                Action::RestartSluiced => {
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
                Action::StartMachine(_)
                | Action::VirtaxSettle(_)
                | Action::CommitWalTarget
                | Action::RemoveMachine(_)
                | Action::CapturePointStart { .. }
                | Action::PointReadyAndPin
                | Action::PointDrillPromoteGolden
                | Action::ReplenishDiskBank
                | Action::PointUnpin
                | Action::PointRemove => {}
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

/// Runs all real production coupling checks (`CTR-1`, `CTR-2`, Virtax Raft oracle parity,
/// and BFS adversarial trace replay against real `ReplicaState`, `HoldGate`, and `RoutingTable`).
pub fn run_production_refinement(cfg: ModelConfig) -> ProductionRefinementReport {
    let ctr1_ok = verify_production_egress_contract().is_ok();
    let ctr2_ok = verify_production_cow_abi_contract().is_ok();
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
        ("golden_point_diskbank_frompoint_wake", |s| {
            s.sluiced_alive()
                && s.routing_target() == RoutingTarget::NoneHeld
                && s.point_state() == PointState::GoldenDrilled
                && s.disk_bank_ready()
                && s.vx_phase(0) == VirtaxPhase::Absent
                && s.vx_phase(1) == VirtaxPhase::Absent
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

    let mut replayed_traces = Vec::with_capacity(targets.len());
    for &(target_name, _) in targets {
        if let Some((_, trace)) = extracted.iter().find(|(n, _)| n == target_name) {
            match replay_trace_against_production(trace, cfg) {
                Ok(()) => replayed_traces.push(ReplayedTraceSummary {
                    name: target_name.to_owned(),
                    steps: trace.len().saturating_sub(1),
                    passed: true,
                    error: None,
                }),
                Err(err) => replayed_traces.push(ReplayedTraceSummary {
                    name: target_name.to_owned(),
                    steps: trace.len().saturating_sub(1),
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

    // Also replay a complete wake-failure + recovery trace (`HoldGate::notify_wake_failed()`)
    // and canary auto-rollback trace constructed directly from valid clean `next_transitions`.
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
                    egress: crate::model::VirtaxEgressEncoding::EverythingFalseDenyAll,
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
        match build_verified_clean_trace(&extra_actions, cfg)
            .and_then(|tr| replay_trace_against_production(&tr, cfg).map(|()| tr.len() - 1))
        {
            Ok(steps) => replayed_traces.push(ReplayedTraceSummary {
                name: extra_name.to_owned(),
                steps,
                passed: true,
                error: None,
            }),
            Err(err) => replayed_traces.push(ReplayedTraceSummary {
                name: extra_name.to_owned(),
                steps: 0,
                passed: false,
                error: Some(err),
            }),
        }
    }

    let all_passed =
        ctr1_ok && ctr2_ok && oracle_ok && replayed_traces.iter().all(|t| t.passed);

    ProductionRefinementReport {
        ctr1_egress_none_is_everything_false: ctr1_ok,
        ctr2_cow_snapshot_scales_by_4096: ctr2_ok,
        virtax_raft_oracle_parity: oracle_ok,
        replayed_traces,
        all_passed,
    }
}

fn build_verified_clean_trace(
    actions: &[Action],
    cfg: ModelConfig,
) -> Result<Vec<(Action, CompactState)>, String> {
    let mut cur = CompactState::initial();
    let mut trace = Vec::with_capacity(actions.len() + 1);
    trace.push((Action::Initial, cur));
    let mut scratch = Vec::with_capacity(64);
    for &act in actions {
        crate::model::next_transitions(cur, cfg, None, &mut scratch);
        let Some(&(_, next)) = scratch.iter().find(|&&(a, _)| a == act) else {
            return Err(format!(
                "clean model does not enable action {} from {:?}",
                act.label(),
                cur.decode()
            ));
        };
        if let Some(inv) = crate::model::check_transition_invariants(cur, act, next, cfg)
            .or_else(|| crate::model::check_state_invariants(next, cfg))
        {
            return Err(format!(
                "clean trace violated {:?} on {}",
                inv,
                act.label()
            ));
        }
        cur = next;
        trace.push((act, cur));
    }
    Ok(trace)
}
