use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sluice_ctrl::{
    BurstRequest, CanaryRequest, ClusterEvent, CreateMachineSpec, CtrlError, CutoverRequest,
    DEFAULT_SETTLE_DELAY, DeployRequest, FS_WRITE_CHUNK_BYTES, InMemoryTelemetryProvider,
    InMemoryVirtaxBackend, L7HealthDrillProbe, LABEL_MANAGED, LABEL_REVISION, LABEL_ROLE,
    LABEL_SERVICE, MachineSource, Orchestrator, OrchestratorConfig, PoolUsage, StateStore,
    StoredReplica, VerifyPointRequest, VirtaxControlBackend, execute_l7_health_probe,
    is_machine_settled, stop_grace_ms_to_secs, to_virtax_egress,
};
use sluice_proto::pb::virtax::machine::{Phase, Point, PointDisk, egress};
use sluice_proto::{
    BeaconEvent, DrainPolicy, EgressPolicy, EgressRule, MatchRule, ProbeKind, ProbeSpec,
    ReceiptEventKind, ReplicaPhase, ScalePolicy, ServiceSpec, SloPolicy, TransportMode,
    UpstreamProtocol,
};
use sluice_proxy::{
    BackendEndpoint, BoxedIo, ConnectFuture, InsideTunnelDialer, ReplicaState, serve_tcp,
};
use sluice_sys::beacon::{HmacBeaconAuth, send_loopback_beacon};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

fn sample_spec(name: &str) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::Host {
            host: format!("{name}.internal"),
        },
        protocol: UpstreamProtocol::Http1,
        app_port: 8080,
        network_id: "net_prod".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/health".to_owned(),
            },
            interval_ms: 1_000,
            timeout_ms: 500,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 3_000,
            h2_goaway_grace_ms: 100,
        },
        scale: ScalePolicy {
            min_replicas: 1,
            max_replicas: 6,
            target_concurrency: 4,
            disk_bank_size: 2,
            idle_hibernate_after_s: 300,
            max_held_requests: 8,
            hold_timeout_ms: 3_000,
            max_concurrent_forks: 2,
        },
        canary_slo: SloPolicy {
            window_s: 10,
            min_samples: 5,
            max_5xx_ratio: 0.10,
            max_p99_ms: 5_000,
            auto_rollback: true,
        },
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

fn fast_config(auto_promote: bool) -> OrchestratorConfig {
    OrchestratorConfig {
        settle_delay: Duration::from_millis(5),
        auto_promote_on_running: auto_promote,
        ..OrchestratorConfig::default()
    }
}

async fn spawn_http_backend(
    status: StatusCode,
    body_text: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind backend");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from_static(body_text.as_bytes())))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn http_get(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect proxy");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.expect("send request");
    let status = res.status();
    let body = res
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn pool_budget_blocks_over_75_percent_and_caps_points_with_unpin_then_remove_and_orphan_gc() {
    assert_eq!(DEFAULT_SETTLE_DELAY, Duration::from_secs(3));

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().expect("in-memory sqlite"));
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store.clone(), telemetry, fast_config(true));

    let mut spec = sample_spec("payments");
    spec.max_retained_points = 3;
    spec.scale.disk_bank_size = 1;
    orch.upsert_service(spec.clone()).expect("upsert");

    let deployed = orch
        .deploy_revision(
            "payments",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                replicas: Some(1),
                capture_point: false,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1");
    let mch_id = deployed.machines[0].clone();

    // Inject an unreferenced orphan disk to prove orphan GC sweeps it.
    backend.insert_orphan_disk(
        "dsk_orphan_001",
        BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), "payments".to_owned()),
        ]),
    );

    // Capture 5 golden points in sequence; cap must enforce <= 3 retained points via Unpin -> Remove.
    let mut point_ids = Vec::new();
    for idx in 1..=5 {
        let (pt_id, drill, _gc) = orch
            .capture_golden_point("payments", &mch_id, &format!("v{idx}"))
            .await
            .expect("capture golden");
        assert!(drill.passed);
        point_ids.push(pt_id);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let remaining_points = backend
        .list_points(BTreeMap::from([(LABEL_SERVICE.to_owned(), "payments".to_owned())]))
        .await
        .expect("list points");
    assert!(
        remaining_points.len() <= 3,
        "retained points must never exceed 3 (got {})",
        remaining_points.len()
    );
    assert_eq!(
        store.list_points(Some("payments")).unwrap().len(),
        remaining_points.len()
    );

    // Verify Unpin strictly preceded Remove for every evicted point.
    let metrics = backend.metrics();
    assert!(metrics.unpin_calls >= 2);
    assert!(metrics.remove_point_calls >= 2);
    for evicted_id in &point_ids[..2] {
        let unpin_pos = metrics
            .point_operations
            .iter()
            .position(|op| op == &format!("unpin:{evicted_id}"))
            .expect("evicted point must be unpinned");
        let remove_pos = metrics
            .point_operations
            .iter()
            .position(|op| op == &format!("remove:{evicted_id}"))
            .expect("evicted point must be removed");
        assert!(unpin_pos < remove_pos, "Unpin must precede Remove");
    }

    // Verify orphan disk was garbage collected.
    let unused_disks = backend
        .list_disks(
            Some(true),
            BTreeMap::from([(LABEL_SERVICE.to_owned(), "payments".to_owned())]),
        )
        .await
        .expect("list unused disks");
    assert!(
        !unused_disks.iter().any(|d| d.id == "dsk_orphan_001"),
        "orphan disk must be GC'd"
    );

    // Now push pool utilization above 75% (48 GiB used of 60 GiB usable = 80%) -> must block capture.
    backend.set_pool_usage(PoolUsage {
        total_bytes: 64 * 1024 * 1024 * 1024,
        used_bytes: 48 * 1024 * 1024 * 1024,
        reserve_bytes: 4 * 1024 * 1024 * 1024,
    });

    let err = orch
        .capture_golden_point("payments", &mch_id, "v6")
        .await
        .expect_err("capture above 75% pool budget must be blocked");
    assert!(matches!(err, CtrlError::PoolBudgetBlocked { .. }));

    let events = orch.list_events(None, Some("payments"), 100).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::PoolBudgetBlocked),
        "PoolBudgetBlocked event must be emitted"
    );
}

#[tokio::test]
async fn dry_boot_restore_drill_aborts_broken_point_and_preserves_previous_golden() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store.clone(), telemetry, fast_config(true));

    orch.upsert_service(sample_spec("ledger")).unwrap();
    let dep = orch
        .deploy_revision(
            "ledger",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1 with healthy golden point");
    let first_golden = dep.golden_point_id.clone().expect("v1 golden point");
    assert!(dep.restore_drill.as_ref().is_some_and(|d| d.passed));

    let machines_before = backend.machine_count();
    let points_before = backend.point_count();

    // Inject unbootable point failure for subsequent dry-boot restore drills.
    backend.set_fail_all_restore_drills(Some("simulated v0.1.20 boot fault".to_owned()));

    let err = orch
        .capture_golden_point("ledger", &dep.machines[0], "v2-broken")
        .await
        .expect_err("broken point must fail dry-boot restore drill");
    assert!(matches!(err, CtrlError::RestoreDrillFailed { .. }));

    // Previous golden point must stay intact; candidate point and drill VM must be cleaned up.
    let status = orch.service_status("ledger").unwrap();
    assert_eq!(status.golden_point_id.as_deref(), Some(first_golden.as_str()));
    assert_eq!(
        backend.machine_count(),
        machines_before,
        "drill VM must be removed on failure"
    );
    assert_eq!(
        backend.point_count(),
        points_before,
        "broken candidate point must be unpinned and removed"
    );

    let events = orch.list_events(None, Some("ledger"), 100).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::RestoreDrillPassed)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::RestoreDrillFailed)
    );
}

#[tokio::test]
async fn live_memory_shrink_rejected_and_fs_write_chunked_at_256kib() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    orch.upsert_service(sample_spec("edge")).unwrap();
    let dep = orch
        .deploy_revision(
            "edge",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                memory_bytes: Some(512 * 1024 * 1024),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mch_id = dep.machines[0].clone();

    // 1. Live shrink on Running VM must be rejected without calling Machine.Resize.
    let shrink_err = orch
        .resize_machine(&mch_id, None, Some(256 * 1024 * 1024))
        .await
        .expect_err("live memory shrink must be rejected");
    assert!(matches!(
        shrink_err,
        CtrlError::LiveMemoryShrinkForbidden { .. }
    ));
    assert_eq!(backend.metrics().resize_calls, 0);

    // 2. Live grow on Running VM is permitted.
    let grown = orch
        .resize_machine(&mch_id, Some(2), Some(1024 * 1024 * 1024))
        .await
        .expect("live memory grow should succeed");
    assert_eq!(grown.shape.unwrap().memory, 1024 * 1024 * 1024);
    assert_eq!(backend.metrics().resize_calls, 1);

    // 3. Shrink on a Stopped VM is permitted.
    backend.stop_machine(&mch_id, false, None).await.unwrap();
    let shrunk = orch
        .resize_machine(&mch_id, None, Some(256 * 1024 * 1024))
        .await
        .expect("stopped machine shrink should succeed");
    assert_eq!(shrunk.shape.unwrap().memory, 256 * 1024 * 1024);

    // 4. Fs.Write chunking strictly caps every chunk at 256 KiB (262,144 bytes).
    let payload: Vec<u8> = (0..(700 * 1024)).map(|i| (i % 251) as u8).collect();
    let report = orch
        .write_guest_file(&mch_id, "/etc/sluice/config.bin", &payload, Some(0o644))
        .await
        .expect("chunked Fs.Write");
    assert_eq!(report.bytes_written, payload.len() as u64);
    assert_eq!(report.chunk_count, 3);
    assert_eq!(report.max_chunk_bytes, FS_WRITE_CHUNK_BYTES);
    let recorded_chunks = backend.metrics().fs_write_chunks;
    assert_eq!(
        recorded_chunks,
        vec![FS_WRITE_CHUNK_BYTES, FS_WRITE_CHUNK_BYTES, 700 * 1024 - 2 * FS_WRITE_CHUNK_BYTES]
    );
    assert_eq!(
        backend.written_file(&mch_id, "/etc/sluice/config.bin"),
        Some(payload)
    );
}

#[tokio::test]
async fn disk_bank_refuses_unready_point_and_falls_back_to_inline_copy_on_from_point_reject() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    let spec = sample_spec("bank-svc");
    orch.upsert_service(spec.clone()).unwrap();

    // Unready point must be rejected by DiskBank before Point.Ready.
    let unready_pt = Point {
        id: "pnt_unready".to_owned(),
        ready: false,
        disks: vec![PointDisk {
            name: "vda".to_owned(),
            disk: "dsk_not_ready".to_owned(),
        }],
        ..Default::default()
    };
    let err = orch
        .disk_bank()
        .replenish_for_point("bank-svc", &unready_pt, 2, backend.as_ref())
        .await
        .expect_err("DiskBank must refuse copying unready point");
    assert!(matches!(err, CtrlError::PointNotReady { .. }));

    // Deploy and capture golden point (populates DiskBank with 2 pre-copied disks).
    let dep = orch
        .deploy_revision(
            "bank-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let golden = dep.golden_point_id.clone().unwrap();
    assert_eq!(orch.disk_bank().available_for("bank-svc", &golden), 2);

    // Fast path: burst consumes pre-copied DiskBank disk.
    let burst1 = orch
        .burst_scale_out(
            "bank-svc",
            BurstRequest {
                count: Some(1),
                wait_ready_ms: None,
            },
        )
        .await
        .expect("burst fast path");
    assert_eq!(burst1.forks.len(), 1);
    assert!(burst1.forks[0].disk_bank_hit);
    assert!(!burst1.forks[0].used_inline_fallback);

    // Fallback path: reject pre-copied disks in FromPoint -> must seamlessly fall back to inline Disk.Copy + Create(FromPoint).
    backend.set_fail_pre_copied_from_point(true);
    let burst2 = orch
        .burst_scale_out(
            "bank-svc",
            BurstRequest {
                count: Some(1),
                wait_ready_ms: None,
            },
        )
        .await
        .expect("burst inline fallback");
    assert_eq!(burst2.forks.len(), 1);
    assert!(!burst2.forks[0].disk_bank_hit);
    assert!(burst2.forks[0].used_inline_fallback);
}

#[tokio::test]
async fn sigkill_crash_reconciliation_recovers_wal_state_and_purges_orphans() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("sluiced.db");
    let shared_backend = Arc::new(InMemoryVirtaxBackend::new());

    let live_v1_id: String;
    let orphan_drill_id: String;
    let draining_leftover_id: String;

    // First daemon lifetime: create state, then simulate SIGKILL by dropping Orchestrator directly.
    {
        let store = Arc::new(StateStore::open(&db_path).expect("open WAL db"));
        assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        let telemetry = Arc::new(InMemoryTelemetryProvider::default());
        let orch = Orchestrator::new(
            shared_backend.clone(),
            store.clone(),
            telemetry,
            fast_config(true),
        );

        orch.upsert_service(sample_spec("billing")).unwrap();
        let dep = orch
            .deploy_revision(
                "billing",
                DeployRequest {
                    revision: "v1".to_owned(),
                    image: Some("billing:v1".to_owned()),
                    capture_point: true,
                    cutover: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        live_v1_id = dep.machines[0].clone();

        // Simulate crash mid-drill: leave an orphaned drill VM and an orphan unused disk in Virtax.
        let drill_disk = shared_backend
            .create_disk_from_image(
                "billing:v1",
                None,
                Some("drill-orphan-disk".to_owned()),
                BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), "billing".to_owned()),
                    (LABEL_ROLE.to_owned(), "drill".to_owned()),
                ]),
            )
            .await
            .unwrap();
        let drill_vm = shared_backend
            .create_machine(CreateMachineSpec {
                name: "billing-drill-crash".to_owned(),
                source: MachineSource::OciDisk {
                    disk_id: drill_disk.id,
                    cpus: 1,
                    memory_bytes: 256 * 1024 * 1024,
                    command: Vec::new(),
                    args: Vec::new(),
                    guest_services: Vec::new(),
                },
                network_id: "net_prod".to_owned(),
                egress: EgressPolicy::None,
                labels: BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), "billing".to_owned()),
                    (LABEL_ROLE.to_owned(), "drill".to_owned()),
                ]),
                tags: vec!["drill".to_owned()],
                on_worker: None,
            })
            .await
            .unwrap();
        orphan_drill_id = drill_vm.id;

        // Simulate crash mid-cutover: a replica marked Draining in SQLite WAL.
        let leftover_disk = shared_backend
            .create_disk_from_image(
                "billing:v0",
                None,
                None,
                BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), "billing".to_owned()),
                ]),
            )
            .await
            .unwrap();
        let leftover_vm = shared_backend
            .create_machine(CreateMachineSpec {
                name: "billing-v0-draining".to_owned(),
                source: MachineSource::OciDisk {
                    disk_id: leftover_disk.id.clone(),
                    cpus: 1,
                    memory_bytes: 256 * 1024 * 1024,
                    command: Vec::new(),
                    args: Vec::new(),
                    guest_services: Vec::new(),
                },
                network_id: "net_prod".to_owned(),
                egress: EgressPolicy::None,
                labels: BTreeMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_SERVICE.to_owned(), "billing".to_owned()),
                    (LABEL_REVISION.to_owned(), "v0".to_owned()),
                    (LABEL_ROLE.to_owned(), "primary".to_owned()),
                ]),
                tags: vec![],
                on_worker: None,
            })
            .await
            .unwrap();
        draining_leftover_id = leftover_vm.id.clone();
        store
            .upsert_replica(&StoredReplica {
                machine_id: draining_leftover_id.clone(),
                service_name: "billing".to_owned(),
                revision_id: "v0".to_owned(),
                role: "primary".to_owned(),
                overlay_ip: Ipv4Addr::new(10, 64, 0, 99),
                app_port: 8080,
                phase: ReplicaPhase::Draining,
                origin_point_id: None,
                boot_disk_id: Some(leftover_disk.id),
                transport: TransportMode::DirectOverlay,
                created_at_ms: 1,
            })
            .unwrap();

        // Simulate orphan unreferenced disk.
        shared_backend.insert_orphan_disk(
            "dsk_sigkill_leak",
            BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_SERVICE.to_owned(), "billing".to_owned()),
            ]),
        );

        // Hard drop simulates SIGKILL.
        drop(orch);
    }

    // Second daemon lifetime: reopen same SQLite WAL file and reconcile against live backend.
    let store2 = Arc::new(StateStore::open(&db_path).expect("reopen WAL db"));
    let telemetry2 = Arc::new(InMemoryTelemetryProvider::default());
    let orch2 = Orchestrator::new(
        shared_backend.clone(),
        store2,
        telemetry2,
        fast_config(true),
    );
    let report = orch2
        .reconcile_after_restart()
        .await
        .expect("reconcile after SIGKILL");

    assert_eq!(report.restored_services, 1);
    assert_eq!(report.reattached_replicas, 1);
    assert!(report.removed_orphan_machines.contains(&orphan_drill_id));
    assert!(report.removed_orphan_machines.contains(&draining_leftover_id));
    assert!(
        report
            .removed_orphan_disks
            .iter()
            .any(|d| d == "dsk_sigkill_leak")
    );

    // Live v1 machine must be preserved and routable immediately after restart.
    assert!(orch2.routing().has_healthy_replica("billing"));
    let status = orch2.service_status("billing").unwrap();
    assert_eq!(status.replicas.len(), 1);
    assert_eq!(status.replicas[0].id, live_v1_id);
    assert_eq!(status.replicas[0].phase, ReplicaPhase::Healthy);

    // Orphan VMs must be gone from Virtax.
    assert!(shared_backend.get_machine(&orphan_drill_id).await.is_err());
    assert!(
        shared_backend
            .get_machine(&draining_leftover_id)
            .await
            .is_err()
    );

    // ReconciledAfterRestart event must be persisted.
    let events = orch2.list_events(None, None, 100).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::ReconciledAfterRestart)
    );
}

#[tokio::test]
async fn hold_gate_single_flight_wake_overflow_503_and_max_concurrent_forks() {
    let (up_addr, up_task) = spawn_http_backend(StatusCode::OK, "awake-ok").await;

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_default_overlay_ip(Some(Ipv4Addr::LOCALHOST));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    let mut spec = sample_spec("sleepy");
    spec.app_port = up_addr.port();
    spec.scale.max_held_requests = 16;
    spec.scale.max_concurrent_forks = 2;
    spec.scale.max_replicas = 6;
    orch.upsert_service(spec).unwrap();

    let dep = orch
        .deploy_revision(
            "sleepy",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Hibernate the service (drains then hibernates).
    let hib = orch.hibernate_service("sleepy").await.expect("hibernate");
    assert_eq!(hib.hibernated_machines, dep.machines);
    assert!(!orch.routing().has_healthy_replica("sleepy"));

    // Start the real SluiceProxy listener and fire 12 concurrent requests at the hibernated service.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_handle = serve_tcp(listener, orch.proxy().clone()).await.unwrap();
    let proxy_addr = proxy_handle.local_addr();

    let mut req_tasks = Vec::new();
    for _ in 0..12 {
        req_tasks.push(tokio::spawn(async move {
            http_get(proxy_addr, "sleepy.internal", "/work").await
        }));
    }
    for task in req_tasks {
        let (code, body) = task.await.unwrap();
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, "awake-ok");
    }

    // Thundering herd must coalesce onto exactly ONE Machine.Wake RPC.
    assert_eq!(
        backend.metrics().wake_calls,
        1,
        "12 concurrent cold requests must trigger exactly 1 Machine.Wake RPC"
    );
    let events = orch.list_events(None, Some("sleepy"), 100).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::HoldGateCoalesced)
    );

    // Verify BurstAutoscaler respects max_concurrent_forks = 2 when bursting 4 replicas.
    let burst = orch
        .burst_scale_out(
            "sleepy",
            BurstRequest {
                count: Some(4),
                wait_ready_ms: None,
            },
        )
        .await
        .expect("burst 4 replicas");
    assert_eq!(burst.forks.len(), 4);
    assert!(
        burst.peak_concurrent_forks <= 2,
        "peak concurrent forks ({}) must not exceed max_concurrent_forks (2)",
        burst.peak_concurrent_forks
    );

    // Verify HoldGate overflow returns 503 Retry-After: 1 when capacity is 0 / exceeded.
    let mut tiny_spec = sample_spec("tiny-gate");
    tiny_spec.app_port = up_addr.port();
    tiny_spec.scale.max_held_requests = 0;
    orch.upsert_service(tiny_spec).unwrap();
    let (code, _body) = http_get(proxy_addr, "tiny-gate.internal", "/work").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);

    let _ = proxy_handle.shutdown(DrainPolicy::default()).await;
    up_task.abort();
}

#[tokio::test]
async fn beacon_loopback_hmac_promotes_warming_to_healthy_and_releases_hold_gate() {
    let (up_addr, up_task) = spawn_http_backend(StatusCode::OK, "promoted-by-beacon").await;

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_default_overlay_ip(Some(Ipv4Addr::LOCALHOST));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());

    // auto_promote_on_running = false: replicas MUST stay Warming until verified beacon arrives.
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(false));

    let secret = b"sluice-test-hmac-secret-32-bytes!".to_vec();
    let auth = HmacBeaconAuth::new(secret.clone()).unwrap();
    let beacon_addr = orch
        .start_loopback_beacon_listener("127.0.0.1:0".parse().unwrap(), auth.clone())
        .await
        .expect("bind loopback beacon server");

    let mut spec = sample_spec("beacon-svc");
    spec.app_port = up_addr.port();
    spec.scale.hold_timeout_ms = 4_000;
    orch.upsert_service(spec).unwrap();

    let dep = orch
        .deploy_revision(
            "beacon-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: false,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mch_id = dep.machines[0].clone();

    // Before beacon, replica is Warming and NOT yet routable.
    let rep = orch.get_replica_state("beacon-svc", &mch_id).unwrap();
    assert_eq!(rep.phase(), ReplicaPhase::Warming);
    assert!(!orch.routing().has_healthy_replica("beacon-svc"));

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // 1. Invalid HMAC signature must be rejected and leave replica Warming.
    let wrong_auth =
        HmacBeaconAuth::new(b"wrong-beacon-hmac-secret-32-bytes".to_vec()).unwrap();
    let ready_event = BeaconEvent {
        machine_id: mch_id.clone(),
        overlay_ip: Ipv4Addr::LOCALHOST,
        app_port: up_addr.port(),
        app_ready: true,
        restored_seq: 1,
        restored_why: "point".to_owned(),
        labels: BTreeMap::from([(LABEL_SERVICE.to_owned(), "beacon-svc".to_owned())]),
        verified_at_ns: 100,
    };
    assert!(
        send_loopback_beacon(beacon_addr, &wrong_auth, &ready_event, now_ms)
            .await
            .is_err()
    );
    assert_eq!(rep.phase(), ReplicaPhase::Warming);

    // 2. Valid HMAC beacon with app_ready = false must NOT promote prematurely.
    let mut not_ready = ready_event.clone();
    not_ready.app_ready = false;
    send_loopback_beacon(beacon_addr, &auth, &not_ready, now_ms)
        .await
        .expect("send unready beacon");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(rep.phase(), ReplicaPhase::Warming);

    // 3. Start proxy, fire request (held in HoldGate), then send verified app_ready=true beacon.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_handle = serve_tcp(listener, orch.proxy().clone()).await.unwrap();
    let proxy_addr = proxy_handle.local_addr();

    let req_task = tokio::spawn(async move {
        http_get(proxy_addr, "beacon-svc.internal", "/work").await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    send_loopback_beacon(beacon_addr, &auth, &ready_event, now_ms)
        .await
        .expect("send valid ready beacon");

    let (status, body) = tokio::time::timeout(Duration::from_secs(3), req_task)
        .await
        .expect("request should release after beacon promotion")
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "promoted-by-beacon");
    assert_eq!(rep.phase(), ReplicaPhase::Healthy);

    let events = orch.list_events(None, Some("beacon-svc"), 50).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::BeaconVerified)
    );

    let _ = proxy_handle.shutdown(DrainPolicy::default()).await;
    up_task.abort();
}

#[tokio::test]
async fn slo_auto_rollback_enforces_mechanical_drain_fence_before_machine_stop() {
    let (v1_addr, v1_task) = spawn_http_backend(StatusCode::OK, "v1-healthy").await;
    let (v2_addr, v2_task) = spawn_http_backend(StatusCode::INTERNAL_SERVER_ERROR, "v2-fault").await;

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    let mut spec = sample_spec("checkout");
    spec.canary_slo = SloPolicy {
        window_s: 10,
        min_samples: 4,
        max_5xx_ratio: 0.05,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };
    spec.drain = DrainPolicy {
        drain_timeout_ms: 5_000,
        h2_goaway_grace_ms: 100,
    };
    orch.upsert_service(spec).unwrap();

    // Create backend machines explicitly and wire their ReplicaStates to the two local test servers.
    let v1_disk = backend
        .create_disk_from_image("checkout:v1", None, None, BTreeMap::new())
        .await
        .unwrap();
    let v1_vm = backend
        .create_machine(CreateMachineSpec {
            name: "checkout-v1".to_owned(),
            source: MachineSource::OciDisk {
                disk_id: v1_disk.id.clone(),
                cpus: 1,
                memory_bytes: 256 * 1024 * 1024,
                command: Vec::new(),
                args: Vec::new(),
                guest_services: Vec::new(),
            },
            network_id: "net_prod".to_owned(),
            egress: EgressPolicy::None,
            labels: BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_SERVICE.to_owned(), "checkout".to_owned()),
                (LABEL_REVISION.to_owned(), "v1".to_owned()),
            ]),
            tags: vec![],
            on_worker: None,
        })
        .await
        .unwrap();

    let v2_disk = backend
        .create_disk_from_image("checkout:v2", None, None, BTreeMap::new())
        .await
        .unwrap();
    let v2_vm = backend
        .create_machine(CreateMachineSpec {
            name: "checkout-v2".to_owned(),
            source: MachineSource::OciDisk {
                disk_id: v2_disk.id.clone(),
                cpus: 1,
                memory_bytes: 256 * 1024 * 1024,
                command: Vec::new(),
                args: Vec::new(),
                guest_services: Vec::new(),
            },
            network_id: "net_prod".to_owned(),
            egress: EgressPolicy::None,
            labels: BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_SERVICE.to_owned(), "checkout".to_owned()),
                (LABEL_REVISION.to_owned(), "v2".to_owned()),
            ]),
            tags: vec![],
            on_worker: None,
        })
        .await
        .unwrap();

    let v1_rep = ReplicaState::new(
        v1_vm.id.clone(),
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: v1_vm.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let v2_rep = ReplicaState::new(
        v2_vm.id.clone(),
        "v2",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: v2_vm.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    orch.attach_replica("checkout", "v1", "primary", v1_rep, None, Some(v1_disk.id))
        .unwrap();
    orch.attach_replica(
        "checkout",
        "v2",
        "canary",
        Arc::clone(&v2_rep),
        None,
        Some(v2_disk.id),
    )
    .unwrap();

    // Activate 100% canary split (or sticky canary) so requests hit v2 immediately.
    orch.set_canary(
        "checkout",
        CanaryRequest {
            revision: "v2".to_owned(),
            weight: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Hold BOTH an in-flight StreamGuard AND an active WebSocket WsGuard on v2_rep BEFORE SLO trips.
    let active_stream = v2_rep.try_acquire_stream().expect("acquire stream guard");
    let active_ws = active_stream.promote_to_ws();
    assert_eq!(v2_rep.in_flight(), 1);
    assert_eq!(v2_rep.active_ws(), 1);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_handle = serve_tcp(listener, orch.proxy().clone()).await.unwrap();
    let proxy_addr = proxy_handle.local_addr();

    // Send 5 requests to trip the canary SLO breaker (min_samples = 4, 100% 500s).
    for _ in 0..5 {
        let _ = http_get(proxy_addr, "checkout.internal", "/work").await;
    }

    // Confirm SLO tripped and routed traffic back to v1, while v2 is Draining.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(v2_rep.phase(), ReplicaPhase::Draining);
    let (status_after_trip, body_after_trip) =
        http_get(proxy_addr, "checkout.internal", "/work").await;
    assert_eq!(status_after_trip, StatusCode::OK);
    assert_eq!(body_after_trip, "v1-healthy");

    // Mechanical fence check #1: with in_flight == 1 && active_ws == 1, Machine.Stop MUST NOT be called!
    assert_eq!(
        backend.metrics().stop_calls,
        0,
        "Machine.Stop must be fenced while in_flight > 0 or active_ws > 0"
    );

    // Drop StreamGuard only -> active_ws is still 1 -> Machine.Stop STILL MUST NOT be called!
    drop(active_stream);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(v2_rep.in_flight(), 0);
    assert_eq!(v2_rep.active_ws(), 1);
    assert_eq!(
        backend.metrics().stop_calls,
        0,
        "Machine.Stop must remain fenced while active_ws > 0"
    );

    // Drop WsGuard -> now in_flight == 0 && active_ws == 0 -> fence releases and Machine.Stop fires!
    drop(active_ws);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if backend.metrics().stop_calls >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Machine.Stop should run immediately once in_flight == 0 && active_ws == 0"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let events = orch.list_events(None, Some("checkout"), 50).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::CanarySloTripped)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == ReceiptEventKind::AutoRollbackComplete)
    );

    let _ = proxy_handle.shutdown(DrainPolicy::default()).await;
    v1_task.abort();
    v2_task.abort();
}

struct MockTunnelDialer {
    dials: Arc<AtomicUsize>,
}

impl InsideTunnelDialer for MockTunnelDialer {
    fn open_tunnel<'a>(&'a self, _machine_id: &'a str, _port: u16) -> ConnectFuture<'a> {
        let dials = Arc::clone(&self.dials);
        Box::pin(async move {
            dials.fetch_add(1, Ordering::AcqRel);
            let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = server_io.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\ntunnel-served";
                let _ = server_io.write_all(resp).await;
                let _ = server_io.shutdown().await;
            });
            Ok(Box::pin(client_io) as BoxedIo)
        })
    }
}

#[tokio::test]
async fn direct_overlay_automatically_falls_back_to_inside_tunnel() {
    // Bind and immediately drop a TCP port so DirectOverlay gets guaranteed ECONNREFUSED.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let tunnel_dials = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_inside_tunnel_dialer(Some(Arc::new(MockTunnelDialer {
        dials: Arc::clone(&tunnel_dials),
    })));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend, store, telemetry, fast_config(true));

    let mut spec = sample_spec("isolated");
    spec.transport = TransportMode::DirectOverlay;
    spec.app_port = dead_port;
    orch.upsert_service(spec).unwrap();

    let rep = ReplicaState::new(
        "mch_tunnel_01",
        "v1",
        BackendEndpoint {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dead_port),
            machine_id: "mch_tunnel_01".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    orch.attach_replica("isolated", "v1", "primary", rep, None, None)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_handle = serve_tcp(listener, orch.proxy().clone()).await.unwrap();
    let (status, body) = http_get(proxy_handle.local_addr(), "isolated.internal", "/").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "tunnel-served");
    assert_eq!(tunnel_dials.load(Ordering::Acquire), 1);

    let _ = proxy_handle.shutdown(DrainPolicy::default()).await;
}

#[tokio::test]
async fn verify_point_endpoint_reports_pass_and_fail_cleanly() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    orch.upsert_service(sample_spec("verify-svc")).unwrap();
    let dep = orch
        .deploy_revision(
            "verify-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let pt_id = dep.golden_point_id.unwrap();

    let pass = orch
        .verify_point(
            "verify-svc",
            VerifyPointRequest {
                point_id: Some(pt_id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(pass.passed);
    assert_eq!(pass.point_id, pt_id);

    backend.fail_restore_drill_for_point(&pt_id, "corrupt root snapshot");
    let fail = orch
        .verify_point(
            "verify-svc",
            VerifyPointRequest {
                point_id: Some(pt_id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!fail.passed);
    assert!(fail.error.unwrap().contains("corrupt root snapshot"));
}

#[tokio::test]
async fn hibernate_enforces_mechanical_drain_fence_before_machine_hibernate() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    orch.upsert_service(sample_spec("hib-fence")).unwrap();
    let dep = orch
        .deploy_revision(
            "hib-fence",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mch_id = dep.machines[0].clone();
    let rep = orch.get_replica_state("hib-fence", &mch_id).unwrap();

    let stream_guard = rep.try_acquire_stream().expect("acquire stream");
    let ws_guard = stream_guard.promote_to_ws();

    let orch_hib = Arc::clone(&orch);
    let hib_task = tokio::spawn(async move { orch_hib.hibernate_service("hib-fence").await });

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        backend.metrics().hibernate_calls,
        0,
        "Machine.Hibernate must be fenced while in_flight > 0 or active_ws > 0"
    );

    drop(stream_guard);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        backend.metrics().hibernate_calls,
        0,
        "Machine.Hibernate must stay fenced while active_ws > 0"
    );

    drop(ws_guard);
    let resp = tokio::time::timeout(Duration::from_secs(2), hib_task)
        .await
        .expect("hibernate should complete after guards drop")
        .unwrap()
        .expect("hibernate ok");
    assert_eq!(resp.hibernated_machines, vec![mch_id]);
    assert_eq!(backend.metrics().hibernate_calls, 1);
}

#[test]
fn virtax_egress_none_encodes_everything_false_and_wildcard_ports_empty_and_grace_ms_to_secs() {
    // EgressPolicy::None MUST encode as Everything(false) (empty Rules is allow-all in Virtax eBPF).
    let none = to_virtax_egress(&EgressPolicy::None);
    assert_eq!(none.egress, Some(egress::Egress::Everything(false)));

    let all = to_virtax_egress(&EgressPolicy::All);
    assert_eq!(all.egress, Some(egress::Egress::Everything(true)));

    // port_start=0 && port_end=0 MUST encode as empty ports vec (Port(0) is rejected by Virtax).
    let wildcard = to_virtax_egress(&EgressPolicy::Rules {
        rules: vec![EgressRule {
            cidr: "10.0.0.0/8".to_owned(),
            protocol: "tcp".to_owned(),
            port_start: 0,
            port_end: 0,
            allow: true,
        }],
    });
    let Some(egress::Egress::Rules(rules)) = wildcard.egress else {
        panic!("expected Rules egress");
    };
    assert_eq!(rules.rules.len(), 1);
    assert!(
        rules.rules[0].ports.is_empty(),
        "0..0 wildcard rule must emit empty ports vec"
    );

    // StopRequest.grace converts ms -> secs (div_ceil) and sends None on force=true.
    assert_eq!(stop_grace_ms_to_secs(false, Some(15_000)), Some(15));
    assert_eq!(stop_grace_ms_to_secs(false, Some(1_500)), Some(2));
    assert_eq!(stop_grace_ms_to_secs(false, Some(0)), Some(0));
    assert_eq!(stop_grace_ms_to_secs(true, Some(15_000)), None);
}

#[tokio::test]
async fn real_virtax_parity_auto_starts_enforces_settled_remove_and_threads_cred_and_guestd() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_async_phase_delay(Duration::from_millis(25));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(
        backend.clone(),
        store.clone(),
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            default_registry_credential: Some("rgc_local_01".to_owned()),
            default_guest_service: Some("sluice-guestd".to_owned()),
            hostd_url: Some("http://10.64.255.205:7490".to_owned()),
            ..OrchestratorConfig::default()
        },
    );

    orch.upsert_service(sample_spec("parity-svc")).unwrap();
    let dep = orch
        .deploy_revision(
            "parity-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("172.17.0.1:5000/demo:v1".to_owned()),
                command: vec!["/sluice-demo-app".to_owned()],
                args: vec!["--revision=v1".to_owned()],
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy must succeed with async_phase_delay and zero post-create start_machine");

    // Zero post-create Machine.Start calls (Virtax auto-starts after Create).
    assert_eq!(backend.metrics().start_calls, 0);
    // Registry credential, command/args, and sluice-guestd UsesService threaded through.
    assert_eq!(
        backend.metrics().last_disk_credential.as_deref(),
        Some("rgc_local_01")
    );
    let placed = backend.get_machine(&dep.machines[0]).await.unwrap();
    let inside = placed.inside.expect("FromOci.inside must be populated");
    assert_eq!(inside.run.as_ref().unwrap().command, vec!["/sluice-demo-app"]);
    assert_eq!(inside.run.as_ref().unwrap().args, vec!["--revision=v1"]);
    assert_eq!(inside.services.len(), 1);
    assert_eq!(inside.services[0].service, "sluice-guestd");
    assert!(
        inside.services[0]
            .config
            .as_deref()
            .unwrap()
            .contains("10.64.255.205:7490/v1/ready")
    );

    // Verify InMemoryVirtaxBackend rejects post-create Machine.Start and premature Machine.Remove.
    assert!(backend.start_machine(&dep.machines[0]).await.is_err());
    assert!(backend.remove_machine(&dep.machines[0]).await.is_err());

    // Cutover with stop_old=true awaits settled Stopped, removes old VM/disk & SQLite row.
    let v1_id = dep.machines[0].clone();
    let cut = orch
        .cutover(
            "parity-svc",
            CutoverRequest {
                to_revision: "v2".to_owned(),
                image: Some("172.17.0.1:5000/demo:v2".to_owned()),
                stop_old: true,
                ..Default::default()
            },
        )
        .await
        .expect("cutover with stop_old=true");
    assert_eq!(cut.new_revision, "v2");
    assert!(backend.get_machine(&v1_id).await.is_err(), "old VM must be removed");
    assert_eq!(
        store.list_replicas(Some("parity-svc")).unwrap().len(),
        1,
        "stale SQLite replica row must be deleted"
    );
    assert_eq!(backend.metrics().last_stop_grace_secs, Some(3));
}

#[tokio::test]
async fn oscillating_keep_old_cutovers_reactivate_quiesced_replicas_without_provisioning() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    orch.upsert_service(sample_spec("oscillate-svc")).unwrap();
    let dep_v1 = orch
        .deploy_revision(
            "oscillate-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                replicas: Some(1),
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let dep_v2 = orch
        .deploy_revision(
            "oscillate-svc",
            DeployRequest {
                revision: "v2".to_owned(),
                image: Some("demo:v2".to_owned()),
                replicas: Some(1),
                cutover: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let v1_id = dep_v1.machines[0].clone();
    let v2_id = dep_v2.machines[0].clone();
    assert_eq!(backend.machine_count(), 2);

    // Cutover #1: v1 -> v2 with --keep-old (v1 transitions to Quiesced).
    let c1 = orch
        .cutover(
            "oscillate-svc",
            CutoverRequest {
                to_revision: "v2".to_owned(),
                stop_old: false,
                ..Default::default()
            },
        )
        .await
        .expect("cutover #1 to v2");
    assert_eq!(c1.new_machines, vec![v2_id.clone()]);
    assert_eq!(
        orch.get_replica_state("oscillate-svc", &v1_id).unwrap().phase(),
        ReplicaPhase::Quiesced
    );
    assert_eq!(backend.machine_count(), 2);

    // Cutover #2: v2 -> v1 with --keep-old MUST reactivate kept Quiesced v1 without provisioning.
    let c2 = orch
        .cutover(
            "oscillate-svc",
            CutoverRequest {
                to_revision: "v1".to_owned(),
                stop_old: false,
                ..Default::default()
            },
        )
        .await
        .expect("cutover #2 back to v1");
    assert_eq!(c2.new_machines, vec![v1_id.clone()]);
    assert_eq!(
        orch.get_replica_state("oscillate-svc", &v1_id).unwrap().phase(),
        ReplicaPhase::Healthy
    );
    assert_eq!(
        orch.get_replica_state("oscillate-svc", &v2_id).unwrap().phase(),
        ReplicaPhase::Quiesced
    );
    assert_eq!(
        backend.machine_count(),
        2,
        "oscillating --keep-old cutovers must not provision duplicate VMs"
    );

    // Cutover #3: v1 -> v2 with --keep-old reactivates v2 cleanly too.
    let c3 = orch
        .cutover(
            "oscillate-svc",
            CutoverRequest {
                to_revision: "v2".to_owned(),
                stop_old: false,
                ..Default::default()
            },
        )
        .await
        .expect("cutover #3 back to v2");
    assert_eq!(c3.new_machines, vec![v2_id]);
    assert_eq!(backend.machine_count(), 2);
}

#[tokio::test]
async fn slo_tracker_preserved_across_rebuild_sticky_persists_and_missing_overlay_ip_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("sticky.db");
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open(&db_path).unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(backend.clone(), store, telemetry, fast_config(true));

    orch.upsert_service(sample_spec("svc-a")).unwrap();
    orch.deploy_revision(
        "svc-a",
        DeployRequest {
            revision: "v1".to_owned(),
            image: Some("demo:v1".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    orch.set_canary(
        "svc-a",
        CanaryRequest {
            revision: "v2".to_owned(),
            weight: 20,
            sticky_header: Some("x-tenant".to_owned()),
            sticky_mode: Some("hash".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Record samples into svc-a's canary SloTracker, then mutate an unrelated service svc-b.
    let snap_before = orch.routing().load_full();
    let canary_slo = snap_before
        .services
        .iter()
        .find(|s| s.spec.name == "svc-a")
        .unwrap()
        .pools
        .iter()
        .find(|p| p.revision_id == "v2")
        .unwrap()
        .slo
        .clone();
    canary_slo.record_outcome(500, None, 1_000, false);
    canary_slo.record_outcome(500, None, 1_000, false);
    assert_eq!(canary_slo.snapshot().total_samples, 2);

    // Unrelated upsert_service triggers rebuild_routing_snapshot; canary SloTracker MUST survive.
    orch.upsert_service(sample_spec("svc-b")).unwrap();
    let snap_after = orch.routing().load_full();
    let preserved_slo = snap_after
        .services
        .iter()
        .find(|s| s.spec.name == "svc-a")
        .unwrap()
        .pools
        .iter()
        .find(|p| p.revision_id == "v2")
        .unwrap()
        .slo
        .clone();
    assert_eq!(
        preserved_slo.snapshot().total_samples,
        2,
        "unrelated service rebuild must not wipe active canary SloTracker"
    );

    // Missing overlay IP MUST return hard error instead of falling back to 127.0.0.1.
    backend.set_omit_overlay_ip(true);
    let ip_err = orch
        .deploy_revision(
            "svc-b",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("missing overlay IP must fail");
    assert!(ip_err.to_string().contains("IPv4 overlay address"));
    backend.set_omit_overlay_ip(false);

    // Restart from same SQLite WAL DB and verify sticky affinity is preserved.
    drop(orch);
    let store2 = Arc::new(StateStore::open(&db_path).unwrap());
    let orch2 = Orchestrator::new(
        backend,
        store2,
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(true),
    );
    orch2.reconcile_after_restart().await.unwrap();
    let snap2 = orch2.routing().load_full();
    let restored_svc_a = snap2
        .services
        .iter()
        .find(|s| s.spec.name == "svc-a")
        .unwrap();
    let sticky = restored_svc_a
        .sticky
        .as_ref()
        .expect("sticky affinity must be restored from SQLite WAL");
    assert_eq!(sticky.header_name, "x-tenant");
    assert_eq!(sticky.mode, sluice_proxy::StickyMode::ConsistentHash);
}

#[tokio::test]
async fn cutover_waits_for_healthy_before_replacing_live_replicas_and_l7_drill_probe_enforces_http() {
    let (ok_addr, ok_task) = spawn_http_backend(StatusCode::OK, "ok").await;
    let (bad_addr, bad_task) = spawn_http_backend(StatusCode::INTERNAL_SERVER_ERROR, "boom").await;

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_default_overlay_ip(Some(Ipv4Addr::LOCALHOST));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());

    let orch = Orchestrator::new(
        backend.clone(),
        store,
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: false,
            readiness_timeout: Duration::from_millis(200),
            drill_probe: Arc::new(L7HealthDrillProbe {
                overall_timeout: Duration::from_millis(1_500),
            }),
            ..OrchestratorConfig::default()
        },
    );

    let mut spec = sample_spec("l7-svc");
    spec.app_port = ok_addr.port();
    spec.health_probe.interval_ms = 50;
    spec.health_probe.timeout_ms = 500;
    orch.upsert_service(spec.clone()).unwrap();

    // Deploy v1 with real L7 HTTP health probe drill -> passes against 200 OK server.
    let dep = orch
        .deploy_revision(
            "l7-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("L7 drill must pass against healthy 200 OK backend");
    let v1_id = dep.machines[0].clone();
    let v1_golden = dep.golden_point_id.clone().unwrap();

    // Promote v1 to Healthy via verified beacon.
    orch.process_beacon(BeaconEvent {
        machine_id: v1_id.clone(),
        overlay_ip: Ipv4Addr::LOCALHOST,
        app_port: ok_addr.port(),
        app_ready: true,
        restored_seq: 0,
        restored_why: "boot".to_owned(),
        labels: BTreeMap::new(),
        verified_at_ns: 1,
    })
    .unwrap();
    assert!(orch.routing().has_healthy_replica("l7-svc"));

    // Attempt rolling cutover to v2 WITHOUT sending a readiness beacon for v2 -> MUST time out and keep v1 live!
    let cut_err = orch
        .cutover(
            "l7-svc",
            CutoverRequest {
                to_revision: "v2".to_owned(),
                image: Some("demo:v2".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("cutover must not replace live Healthy v1 with Warming v2");
    assert!(matches!(cut_err, CtrlError::ReadinessTimeout { .. }));
    assert_eq!(orch.service_status("l7-svc").unwrap().active_revision, "v1");

    // Point health_probe at failing 500 server -> L7HealthDrillProbe MUST fail #2058 drill & preserve v1 golden!
    let mut bad_spec = spec;
    bad_spec.app_port = bad_addr.port();
    orch.upsert_service(bad_spec).unwrap();
    let drill_err = orch
        .capture_golden_point("l7-svc", &v1_id, "v2-unhealthy")
        .await
        .expect_err("L7 drill must reject HTTP 500 backend");
    assert!(matches!(drill_err, CtrlError::RestoreDrillFailed { .. }));
    assert_eq!(
        orch.service_status("l7-svc")
            .unwrap()
            .golden_point_id
            .as_deref(),
        Some(v1_golden.as_str())
    );

    ok_task.abort();
    bad_task.abort();
}

#[tokio::test]
async fn background_maintenance_triggers_autoscale_and_idle_hibernation() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(
        backend.clone(),
        store,
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            maintenance_interval: Duration::from_millis(50),
            ..OrchestratorConfig::default()
        },
    );

    let mut spec = sample_spec("auto-svc");
    spec.scale.target_concurrency = 1;
    spec.scale.max_replicas = 3;
    spec.scale.idle_hibernate_after_s = 1;
    orch.upsert_service(spec).unwrap();

    let dep = orch
        .deploy_revision(
            "auto-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let rep = orch.get_replica_state("auto-svc", &dep.machines[0]).unwrap();

    // Hold 2 active streams (> target_concurrency=1) so background evaluate_autoscale forks a burst replica.
    let g1 = rep.try_acquire_stream().unwrap();
    let g2 = rep.try_acquire_stream().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while orch.service_status("auto-svc").unwrap().replicas.len() < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("background evaluate_autoscale should fork burst replica");
    drop(g1);
    drop(g2);

    // Wait for idle_hibernate_after_s = 1s -> background loop must hibernate all healthy replicas.
    tokio::time::timeout(Duration::from_secs(3), async {
        while backend.metrics().hibernate_calls < 2 {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("background idle_hibernate_after_s loop should hibernate idle replicas");
}

#[tokio::test]
async fn reconcile_after_restart_preserves_template_disks_without_service_label() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let orch = Orchestrator::new(
        backend.clone(),
        store.clone(),
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(true),
    );
    orch.upsert_service(sample_spec("template-guard")).unwrap();

    // Template disk with sluice.managed=true but NO sluice.service label (must be preserved).
    backend.insert_orphan_disk(
        "dsk_template_managed",
        BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            ("sluice.bench".to_owned(), "sb999".to_owned()),
            ("sluice.bench.template".to_owned(), "true".to_owned()),
        ]),
    );
    // Template disk without sluice.managed (harness base_disk_id shape, must be preserved).
    backend.insert_orphan_disk(
        "dsk_template_bench",
        BTreeMap::from([
            ("sluice.bench".to_owned(), "sb999".to_owned()),
            ("sluice.bench.template".to_owned(), "true".to_owned()),
        ]),
    );
    // Unused orphan disk WITH sluice.service label (must be swept).
    backend.insert_orphan_disk(
        "dsk_service_orphan",
        BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), "template-guard".to_owned()),
        ]),
    );

    let report = orch
        .reconcile_after_restart()
        .await
        .expect("reconcile_after_restart");

    assert!(
        report
            .removed_orphan_disks
            .iter()
            .any(|d| d == "dsk_service_orphan"),
        "service-labeled orphan disk must be swept"
    );
    assert!(
        !report
            .removed_orphan_disks
            .iter()
            .any(|d| d == "dsk_template_managed" || d == "dsk_template_bench"),
        "template disks without sluice.service must never be swept"
    );
    assert!(backend.wait_disk_ready("dsk_template_managed").await.is_ok());
    assert!(backend.wait_disk_ready("dsk_template_bench").await.is_ok());
    assert!(matches!(
        backend.wait_disk_ready("dsk_service_orphan").await,
        Err(CtrlError::DiskNotFound(_))
    ));
}

#[tokio::test]
async fn early_fork_and_provision_beacons_before_phase_running_promote_to_healthy() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_async_phase_delay(Duration::from_millis(90));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let orch = Orchestrator::new(
        backend.clone(),
        store.clone(),
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(false), // Strict beacon mode: zero auto-promotion on Phase::Running.
    );
    orch.upsert_service(sample_spec("early-fork-svc")).unwrap();

    // Simulate Virtax v0.1.20 hook ordering: deliver verified app_ready=true beacon as soon as
    // MachineCreated fires — strictly BEFORE Phase::Running settles 90ms later!
    let mut ev_rx = backend.subscribe_events(None).await.unwrap();
    let orch_beacon = Arc::clone(&orch);
    let beacon_driver = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let ClusterEvent::MachineCreated { machine, .. } = ev {
                let _ = orch_beacon.process_beacon(BeaconEvent {
                    machine_id: machine,
                    overlay_ip: Ipv4Addr::new(10, 64, 0, 20),
                    app_port: 8080,
                    app_ready: true,
                    restored_seq: 1,
                    restored_why: "carried".to_owned(),
                    labels: BTreeMap::from([(
                        LABEL_SERVICE.to_owned(),
                        "early-fork-svc".to_owned(),
                    )]),
                    verified_at_ns: 1_798_185_600_000_000_000,
                });
            }
        }
    });

    // 1. Deploy v1 + golden Point: early beacon cached before replica insert promotes v1 to Healthy.
    let dep = orch
        .deploy_revision(
            "early-fork-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1");
    let v1_id = dep.machines[0].clone();
    let golden_pt = dep.golden_point_id.clone().expect("golden point");
    assert_eq!(
        orch.get_replica_state("early-fork-svc", &v1_id)
            .unwrap()
            .phase(),
        ReplicaPhase::Healthy,
        "early beacon arriving before Phase::Running must promote deployed replica immediately"
    );

    // 2. Burst scale-out from golden Point: early AfterStartFromPoint beacon must promote burst fork!
    let burst = orch
        .burst_scale_out(
            "early-fork-svc",
            BurstRequest {
                count: Some(1),
                wait_ready_ms: Some(1_000),
            },
        )
        .await
        .expect("burst scale out");
    assert_eq!(burst.forks.len(), 1);
    assert_eq!(
        burst.forks[0].phase,
        ReplicaPhase::Healthy,
        "early AfterStartFromPoint beacon must promote burst fork without stalling"
    );
    let burst_id = burst.forks[0].machine_id.clone();
    assert_eq!(
        orch.get_replica_state("early-fork-svc", &burst_id)
            .unwrap()
            .phase(),
        ReplicaPhase::Healthy
    );
    let stored_burst = store
        .list_replicas(Some("early-fork-svc"))
        .unwrap()
        .into_iter()
        .find(|r| r.machine_id == burst_id)
        .expect("stored burst replica");
    assert_eq!(stored_burst.phase, ReplicaPhase::Healthy);

    // 3. Provision FromPoint via deploy_revision: early beacon promotes immediately.
    let dep_pt = orch
        .deploy_revision(
            "early-fork-svc",
            DeployRequest {
                revision: "v2".to_owned(),
                point_id: Some(golden_pt),
                cutover: false,
                ..Default::default()
            },
        )
        .await
        .expect("deploy from point");
    assert_eq!(
        orch.get_replica_state("early-fork-svc", &dep_pt.machines[0])
            .unwrap()
            .phase(),
        ReplicaPhase::Healthy
    );

    beacon_driver.abort();
}

#[tokio::test]
async fn early_wake_beacon_before_phase_running_promotes_and_wake_error_reverts() {
    let (up_addr, up_task) = spawn_http_backend(StatusCode::OK, "woken-early-ok").await;

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_default_overlay_ip(Some(Ipv4Addr::LOCALHOST));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let orch = Orchestrator::new(
        backend.clone(),
        store.clone(),
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(false), // Strict beacon mode.
    );
    let mut spec = sample_spec("early-wake-svc");
    spec.app_port = up_addr.port();
    spec.scale.hold_timeout_ms = 3_000;
    orch.upsert_service(spec).unwrap();

    let dep = orch
        .deploy_revision(
            "early-wake-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1");
    let vm_id = dep.machines[0].clone();
    assert!(
        orch.process_beacon(BeaconEvent {
            machine_id: vm_id.clone(),
            overlay_ip: Ipv4Addr::LOCALHOST,
            app_port: up_addr.port(),
            app_ready: true,
            restored_seq: 0,
            restored_why: "booted".to_owned(),
            labels: BTreeMap::new(),
            verified_at_ns: 1_798_185_600_000_000_000,
        })
        .unwrap()
    );

    // Enable async delay so wake stays (phase=Hibernated, wanted=Running) for 120ms.
    backend.set_async_phase_delay(Duration::from_millis(120));
    orch.hibernate_service("early-wake-svc")
        .await
        .expect("hibernate");
    let rep = orch.get_replica_state("early-wake-svc", &vm_id).unwrap();
    assert_eq!(rep.phase(), ReplicaPhase::Hibernated);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy = serve_tcp(listener, orch.proxy().clone())
        .await
        .expect("start proxy");
    let proxy_addr = proxy.local_addr();

    // Send a request that enters HoldGate and triggers single-flight wake.
    let req_task = tokio::spawn(async move {
        http_get(proxy_addr, "early-wake-svc.internal", "/hello").await
    });

    // Wait until Machine.Wake has been dispatched (wanted == Running) while phase is STILL Hibernated!
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let placed = backend.get_machine(&vm_id).await.unwrap();
            if placed.wanted() == Phase::Running {
                assert_eq!(
                    placed.phase(),
                    Phase::Hibernated,
                    "beacon must arrive strictly before Phase::Running settles"
                );
                assert_eq!(
                    rep.phase(),
                    ReplicaPhase::Warming,
                    "perform_single_flight_wake must transition Hibernated -> Warming before wake_machine"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("wake_machine dispatched");

    // Fire AfterWake beacon BEFORE Phase::Running settles!
    let promoted = orch
        .process_beacon(BeaconEvent {
            machine_id: vm_id.clone(),
            overlay_ip: Ipv4Addr::LOCALHOST,
            app_port: up_addr.port(),
            app_ready: true,
            restored_seq: 1,
            restored_why: "wake".to_owned(),
            labels: BTreeMap::new(),
            verified_at_ns: 1_798_185_601_000_000_000,
        })
        .expect("process early wake beacon");
    assert!(promoted, "early AfterWake beacon must promote Warming -> Healthy");

    let (status, body) = tokio::time::timeout(Duration::from_secs(2), req_task)
        .await
        .expect("held request timed out")
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "woken-early-ok");

    // Wait past async_phase_delay so wait_for_machine_phase(Running) completes — must NOT clobber Healthy back to Warming!
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        rep.phase(),
        ReplicaPhase::Healthy,
        "Phase::Running completion must never overwrite Healthy back to Warming"
    );
    let stored = store
        .list_replicas(Some("early-wake-svc"))
        .unwrap()
        .into_iter()
        .find(|r| r.machine_id == vm_id)
        .unwrap();
    assert_eq!(stored.phase, ReplicaPhase::Healthy);

    // Part B: Hibernate again, inject wake_machine RPC error -> replica must revert to Hibernated!
    backend.set_async_phase_delay(Duration::ZERO);
    orch.hibernate_service("early-wake-svc")
        .await
        .expect("second hibernate");
    assert_eq!(rep.phase(), ReplicaPhase::Hibernated);

    backend.set_fail_wake(Some("injected wake failure".to_owned()));
    let (fail_status, _) = http_get(proxy_addr, "early-wake-svc.internal", "/fail").await;
    assert_eq!(fail_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        rep.phase(),
        ReplicaPhase::Hibernated,
        "failed wake_machine must revert Warming back to Hibernated"
    );

    let _ = proxy.shutdown(DrainPolicy::default()).await;
    up_task.abort();
}

#[tokio::test]
async fn hibernate_service_awaits_settled_hibernated_phase_and_preserves_phase_on_rpc_error() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    backend.set_async_phase_delay(Duration::from_millis(90));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let orch = Orchestrator::new(
        backend.clone(),
        store.clone(),
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(true),
    );
    orch.upsert_service(sample_spec("hib-settled-svc")).unwrap();

    let dep = orch
        .deploy_revision(
            "hib-settled-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1");
    let vm_id = dep.machines[0].clone();

    // 1. Failing hibernate_machine RPC must NOT mark replica Hibernated locally or in SQLite.
    backend.set_fail_hibernate(Some("injected hibernate error".to_owned()));
    let err = orch
        .hibernate_service("hib-settled-svc")
        .await
        .expect_err("injected hibernate failure must bubble up");
    assert!(matches!(err, CtrlError::BackendRpc { op: "Machine.Hibernate", .. }));
    assert_eq!(
        orch.get_replica_state("hib-settled-svc", &vm_id)
            .unwrap()
            .phase(),
        ReplicaPhase::Healthy,
        "failed hibernate_machine must not corrupt local ReplicaPhase to Hibernated"
    );
    let stored_before = store
        .list_replicas(Some("hib-settled-svc"))
        .unwrap()
        .into_iter()
        .find(|r| r.machine_id == vm_id)
        .unwrap();
    assert_eq!(stored_before.phase, ReplicaPhase::Healthy);

    // 2. Real async hibernate must await settled Phase::Hibernated before returning!
    backend.set_fail_hibernate(None);
    let t0 = std::time::Instant::now();
    let res = orch
        .hibernate_service("hib-settled-svc")
        .await
        .expect("hibernate must succeed after settling");
    let elapsed = t0.elapsed();
    assert_eq!(res.hibernated_machines, vec![vm_id.clone()]);
    assert!(
        elapsed >= Duration::from_millis(75),
        "hibernate_service returned before async Phase::Hibernated settled ({elapsed:?})"
    );
    let placed = backend.get_machine(&vm_id).await.unwrap();
    assert!(
        is_machine_settled(&placed, Phase::Hibernated),
        "Virtax machine must already be settled Hibernated when hibernate_service returns (phase={:?}, wanted={:?})",
        placed.phase(),
        placed.wanted()
    );
    assert_eq!(
        orch.get_replica_state("hib-settled-svc", &vm_id)
            .unwrap()
            .phase(),
        ReplicaPhase::Hibernated
    );
    // Immediate wake after hibernate_service returns must never hit WrongPhase!
    backend
        .wake_machine(&vm_id)
        .await
        .expect("immediate wake after hibernate_service must succeed without WrongPhase");
}

struct LocalForwardTunnelDialer {
    target: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl InsideTunnelDialer for LocalForwardTunnelDialer {
    fn open_tunnel<'a>(&'a self, _machine_id: &'a str, _port: u16) -> ConnectFuture<'a> {
        let target = self.target;
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::AcqRel);
            let stream = TcpStream::connect(target)
                .await
                .map_err(sluice_proxy::ProxyError::Connect)?;
            let _ = stream.set_nodelay(true);
            Ok(Box::pin(stream) as BoxedIo)
        })
    }
}

#[tokio::test]
async fn l7_health_probe_http_and_grpc_support_inside_tunnel_and_fallback() {
    // 1. HTTP/1.1 target reachable only via mock InsideTunnelDialer.
    let (http_addr, http_task) = spawn_http_backend(StatusCode::OK, "ok").await;
    let http_calls = Arc::new(AtomicUsize::new(0));
    let http_dialer: Arc<dyn InsideTunnelDialer> = Arc::new(LocalForwardTunnelDialer {
        target: http_addr,
        calls: Arc::clone(&http_calls),
    });
    let http_probe = ProbeSpec {
        probe: ProbeKind::Http {
            path: "/health".to_owned(),
        },
        interval_ms: 100,
        timeout_ms: 2_000,
    };
    let unreachable: SocketAddr = "127.0.0.1:1".parse().unwrap();

    execute_l7_health_probe(
        unreachable,
        &http_probe,
        TransportMode::InsideTunnel,
        Some(&http_dialer),
        "mch_http_tun",
    )
    .await
    .expect("HTTP probe with InsideTunnel transport must succeed via tunnel dialer");
    assert_eq!(http_calls.load(Ordering::Acquire), 1);

    execute_l7_health_probe(
        unreachable,
        &http_probe,
        TransportMode::DirectOverlay,
        Some(&http_dialer),
        "mch_http_fallback",
    )
    .await
    .expect("HTTP probe with DirectOverlay must fall back to InsideTunnel on TCP failure");
    assert_eq!(http_calls.load(Ordering::Acquire), 2);

    // 2. HTTP/2 gRPC target reachable only via mock InsideTunnelDialer.
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = grpc_listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(TokioIo::new(stream), svc)
                .await;
            });
        }
    });

    let grpc_calls = Arc::new(AtomicUsize::new(0));
    let grpc_dialer: Arc<dyn InsideTunnelDialer> = Arc::new(LocalForwardTunnelDialer {
        target: grpc_addr,
        calls: Arc::clone(&grpc_calls),
    });
    let grpc_probe = ProbeSpec {
        probe: ProbeKind::Grpc {
            service: "sluice.probe.Probe".to_owned(),
        },
        interval_ms: 100,
        timeout_ms: 2_000,
    };

    execute_l7_health_probe(
        unreachable,
        &grpc_probe,
        TransportMode::InsideTunnel,
        Some(&grpc_dialer),
        "mch_grpc_tun",
    )
    .await
    .expect("gRPC probe with InsideTunnel transport must succeed via tunnel dialer");
    assert_eq!(grpc_calls.load(Ordering::Acquire), 1);

    execute_l7_health_probe(
        unreachable,
        &grpc_probe,
        TransportMode::DirectOverlay,
        Some(&grpc_dialer),
        "mch_grpc_fallback",
    )
    .await
    .expect("gRPC probe with DirectOverlay must fall back to InsideTunnel on TCP failure");
    assert_eq!(grpc_calls.load(Ordering::Acquire), 2);

    http_task.abort();
    grpc_task.abort();
}

struct WalOrderSpyBackend {
    inner: Arc<InMemoryVirtaxBackend>,
    db_path: std::path::PathBuf,
    service_name: String,
    stop_observations: std::sync::Mutex<Vec<(String, Option<String>)>>,
}

impl WalOrderSpyBackend {
    fn new(
        inner: Arc<InMemoryVirtaxBackend>,
        db_path: std::path::PathBuf,
        service_name: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            db_path,
            service_name: service_name.into(),
            stop_observations: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn stop_observations(&self) -> Vec<(String, Option<String>)> {
        self.stop_observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl VirtaxControlBackend for WalOrderSpyBackend {
    fn cluster_version(
        &self,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<sluice_ctrl::ClusterVersionInfo, CtrlError>>
    {
        self.inner.cluster_version()
    }

    fn cluster_pool(&self) -> sluice_ctrl::backend::BoxFuture<'_, Result<PoolUsage, CtrlError>> {
        self.inner.cluster_pool()
    }

    fn subscribe_events(
        &self,
        after: Option<u64>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<tokio::sync::mpsc::Receiver<ClusterEvent>, CtrlError>,
    > {
        self.inner.subscribe_events(after)
    }

    fn create_disk_from_image(
        &self,
        image: &str,
        credential: Option<String>,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::machine::Disk, CtrlError>,
    > {
        self.inner
            .create_disk_from_image(image, credential, name, labels)
    }

    fn copy_disk(
        &self,
        source_disk_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::machine::Disk, CtrlError>,
    > {
        self.inner.copy_disk(source_disk_id, name, labels)
    }

    fn wait_disk_ready(
        &self,
        disk_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::machine::Disk, CtrlError>,
    > {
        self.inner.wait_disk_ready(disk_id)
    }

    fn list_disks(
        &self,
        unused: Option<bool>,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<Vec<sluice_proto::pb::virtax::machine::Disk>, CtrlError>,
    > {
        self.inner.list_disks(unused, labels)
    }

    fn remove_disk(&self, disk_id: &str) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.remove_disk(disk_id)
    }

    fn create_machine(
        &self,
        spec: CreateMachineSpec,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::cluster::Placed, CtrlError>,
    > {
        self.inner.create_machine(spec)
    }

    fn get_machine(
        &self,
        machine_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::cluster::Placed, CtrlError>,
    > {
        self.inner.get_machine(machine_id)
    }

    fn list_machines(
        &self,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<Vec<sluice_proto::pb::virtax::cluster::Placed>, CtrlError>,
    > {
        self.inner.list_machines(labels)
    }

    fn start_machine(
        &self,
        machine_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.start_machine(machine_id)
    }

    fn stop_machine(
        &self,
        machine_id: &str,
        force: bool,
        grace_ms: Option<u64>,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        let wal_rev = StateStore::open(&self.db_path)
            .ok()
            .and_then(|s| s.get_service(&self.service_name).ok().flatten())
            .map(|svc| svc.active_revision);
        self.stop_observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((machine_id.to_owned(), wal_rev));
        self.inner.stop_machine(machine_id, force, grace_ms)
    }

    fn hibernate_machine(
        &self,
        machine_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.hibernate_machine(machine_id)
    }

    fn wake_machine(
        &self,
        machine_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.wake_machine(machine_id)
    }

    fn remove_machine(
        &self,
        machine_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Vec<String>, CtrlError>> {
        self.inner.remove_machine(machine_id)
    }

    fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> sluice_ctrl::backend::BoxFuture<
        '_,
        Result<sluice_proto::pb::virtax::cluster::Placed, CtrlError>,
    > {
        self.inner
            .resize_machine(machine_id, cpus, memory_bytes)
    }

    fn capture_point(
        &self,
        machine_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.capture_point(machine_id, name, labels)
    }

    fn wait_point_ready(
        &self,
        point_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.wait_point_ready(point_id)
    }

    fn pin_point(
        &self,
        point_id: &str,
        workers: Vec<String>,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.pin_point(point_id, workers)
    }

    fn unpin_point(
        &self,
        point_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.unpin_point(point_id)
    }

    fn get_point(
        &self,
        point_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Point, CtrlError>> {
        self.inner.get_point(point_id)
    }

    fn list_points(
        &self,
        labels: BTreeMap<String, String>,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<Vec<Point>, CtrlError>> {
        self.inner.list_points(labels)
    }

    fn remove_point(
        &self,
        point_id: &str,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<(), CtrlError>> {
        self.inner.remove_point(point_id)
    }

    fn write_file_chunked(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> sluice_ctrl::backend::BoxFuture<'_, Result<sluice_ctrl::FsWriteReport, CtrlError>> {
        self.inner.write_file_chunked(machine_id, path, data, mode)
    }

    fn inside_tunnel_dialer(&self) -> Option<Arc<dyn InsideTunnelDialer>> {
        self.inner.inside_tunnel_dialer()
    }
}

#[tokio::test]
async fn cutover_commits_wal_before_stopping_old_vm_and_hibernate_timeout_restores_healthy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("ctr3-wal.sqlite");
    let store = Arc::new(StateStore::open(&db_path).expect("open on-disk WAL store"));
    assert_eq!(
        store.journal_mode().expect("journal_mode").to_lowercase(),
        "wal"
    );

    let inner_backend = Arc::new(InMemoryVirtaxBackend::new());
    let spy = Arc::new(WalOrderSpyBackend::new(
        Arc::clone(&inner_backend),
        db_path.clone(),
        "ctr3-svc",
    ));
    let orch = Orchestrator::new(
        spy.clone(),
        Arc::clone(&store),
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(true),
    );

    let mut spec = sample_spec("ctr3-svc");
    spec.drain.drain_timeout_ms = 30;
    orch.upsert_service(spec).expect("upsert service");

    let dep = orch
        .deploy_revision(
            "ctr3-svc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy v1");
    let v1_vm = dep.machines[0].clone();

    let cutover = orch
        .cutover(
            "ctr3-svc",
            CutoverRequest {
                to_revision: "v2".to_owned(),
                image: Some("demo:v2".to_owned()),
                stop_old: true,
                ..Default::default()
            },
        )
        .await
        .expect("cutover v1->v2");
    let v2_vm = cutover.new_machines[0].clone();

    // CTR-3: At the exact instant Machine.Stop(v1) ran, on-disk SQLite WAL MUST already
    // have committed active_revision == "v2".
    let observations = spy.stop_observations();
    assert!(
        !observations.is_empty(),
        "expected Machine.Stop observation for replaced v1 replica"
    );
    let (stopped_id, observed_wal_rev) = &observations[0];
    assert_eq!(stopped_id, &v1_vm);
    assert_eq!(
        observed_wal_rev.as_deref(),
        Some("v2"),
        "CTR-3 violation: SQLite WAL active_revision must commit 'v2' BEFORE Machine.Stop(v1)"
    );

    // Simulate SIGKILL + restart against the same on-disk WAL + Virtax backend.
    drop(orch);
    drop(store);
    let reopened = Arc::new(StateStore::open(&db_path).expect("reopen WAL store"));
    let recovered = Orchestrator::new(
        inner_backend.clone(),
        reopened,
        Arc::new(InMemoryTelemetryProvider::default()),
        fast_config(true),
    );
    recovered
        .reconcile_after_restart()
        .await
        .expect("reconcile after restart");
    assert_eq!(
        recovered
            .service_status("ctr3-svc")
            .expect("service status")
            .active_revision,
        "v2"
    );
    assert!(
        recovered.routing().has_healthy_replica("ctr3-svc"),
        "reconciled v2 replica must remain Healthy and routable after SIGKILL"
    );

    // Hibernate DrainOutcome::TimedOut MUST restore ReplicaPhase::Healthy and routing snapshot.
    let v2_rep = recovered
        .get_replica_state("ctr3-svc", &v2_vm)
        .expect("v2 replica present");
    let active_guard = v2_rep.try_acquire_stream().expect("acquire active stream");
    let err = recovered
        .hibernate_service("ctr3-svc")
        .await
        .expect_err("hibernate must time out while active stream is held");
    assert!(
        matches!(
            err,
            CtrlError::DrainTimedOut {
                remaining_in_flight: 1,
                remaining_ws: 0,
                ..
            }
        ),
        "unexpected hibernate error: {err:?}"
    );
    assert_eq!(
        v2_rep.phase(),
        ReplicaPhase::Healthy,
        "DrainOutcome::TimedOut must restore ReplicaPhase::Healthy instead of stranding Draining"
    );
    assert!(
        recovered.routing().has_healthy_replica("ctr3-svc"),
        "DrainOutcome::TimedOut must rebuild routing snapshot with Healthy v2 replica"
    );
    let second_guard = v2_rep
        .try_acquire_stream()
        .expect("new stream admission must succeed after hibernate timeout recovery");
    drop(second_guard);
    drop(active_guard);
}
