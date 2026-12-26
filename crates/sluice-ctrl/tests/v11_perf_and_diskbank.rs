#![forbid(unsafe_code)]

//! Sluice v1.1.1 non-blocking single-flight `DiskBank` background replenishment,
//! deterministic `Notify`/barrier concurrency proofs (F-1..F-4), live `Orchestrator::burst_scale_out`
//! non-blocking verification, `#1936` pool budget, and `disk_bank_size <= 32` cap proofs.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use sluice_ctrl::backend::{BoxFuture, ClusterEvent, ClusterVersionInfo};
use sluice_ctrl::{
    BurstRequest, CreateMachineSpec, CtrlError, DeployRequest, DiskBank, FsWriteReport,
    InMemoryTelemetryProvider, InMemoryVirtaxBackend, Orchestrator, OrchestratorConfig, PoolUsage,
    ReplenishTaskHandle, StateStore, VirtaxControlBackend,
};
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::machine::{Disk, Point, PointDisk};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MAX_DISK_BANK_SIZE, MatchRule, ProbeKind, ProbeSpec, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use tokio::sync::{Barrier, Notify, mpsc};

/// Wraps `InMemoryVirtaxBackend` with deterministic `Notify` gates (`on_copy_entered` +
/// `release_copy`, plus optional `wait_disk_ready` and `create_machine` gates) and atomic
/// concurrency telemetry. Zero wall-clock sleeps are used to synchronize concurrent phases.
struct DelayedCopyBackend {
    inner: Arc<InMemoryVirtaxBackend>,
    gate_copies: AtomicBool,
    on_copy_entered: Notify,
    release_copy: Notify,
    gate_wait_ready: AtomicBool,
    on_wait_ready_entered: Notify,
    release_wait_ready: Notify,
    gate_create_machine: AtomicBool,
    on_create_machine_entered: Notify,
    release_create_machine: Notify,
    copy_calls: AtomicUsize,
    active_copies: AtomicUsize,
    max_concurrent_copies: AtomicUsize,
}

impl DelayedCopyBackend {
    fn gated(inner: Arc<InMemoryVirtaxBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            gate_copies: AtomicBool::new(true),
            on_copy_entered: Notify::new(),
            release_copy: Notify::new(),
            gate_wait_ready: AtomicBool::new(false),
            on_wait_ready_entered: Notify::new(),
            release_wait_ready: Notify::new(),
            gate_create_machine: AtomicBool::new(false),
            on_create_machine_entered: Notify::new(),
            release_create_machine: Notify::new(),
            copy_calls: AtomicUsize::new(0),
            active_copies: AtomicUsize::new(0),
            max_concurrent_copies: AtomicUsize::new(0),
        })
    }

    fn ungated(inner: Arc<InMemoryVirtaxBackend>) -> Arc<Self> {
        let backend = Self::gated(inner);
        backend.gate_copies.store(false, Ordering::SeqCst);
        backend
    }

    fn set_gate_copies(&self, enabled: bool) {
        self.gate_copies.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.release_copy.notify_waiters();
            self.release_copy.notify_one();
        }
    }

    fn set_gate_wait_ready(&self, enabled: bool) {
        self.gate_wait_ready.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.release_wait_ready.notify_waiters();
            self.release_wait_ready.notify_one();
        }
    }

    fn set_gate_create_machine(&self, enabled: bool) {
        self.gate_create_machine.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.release_create_machine.notify_waiters();
            self.release_create_machine.notify_one();
        }
    }

    async fn wait_copy_entered(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.on_copy_entered.notified())
            .await
            .expect("timed out waiting for copy_disk to reach on_copy_entered gate");
    }

    fn release_one_copy(&self) {
        self.release_copy.notify_one();
    }

    fn release_all_copies(&self) {
        self.set_gate_copies(false);
    }

    async fn wait_disk_ready_entered(&self) {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.on_wait_ready_entered.notified(),
        )
        .await
        .expect("timed out waiting for wait_disk_ready gate");
    }

    fn release_one_wait_ready(&self) {
        self.release_wait_ready.notify_one();
    }

    async fn wait_create_machine_entered(&self) {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.on_create_machine_entered.notified(),
        )
        .await
        .expect("timed out waiting for create_machine gate");
    }

    fn release_one_create_machine(&self) {
        self.release_create_machine.notify_one();
    }

    fn reset_copy_stats(&self) {
        self.copy_calls.store(0, Ordering::SeqCst);
        self.max_concurrent_copies.store(0, Ordering::SeqCst);
    }

    fn copy_calls(&self) -> usize {
        self.copy_calls.load(Ordering::SeqCst)
    }

    fn active_copies(&self) -> usize {
        self.active_copies.load(Ordering::SeqCst)
    }

    fn max_concurrent_copies(&self) -> usize {
        self.max_concurrent_copies.load(Ordering::SeqCst)
    }
}

struct CopyConcurrencyGuard<'a> {
    active: &'a AtomicUsize,
}

impl Drop for CopyConcurrencyGuard<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl VirtaxControlBackend for DelayedCopyBackend {
    fn cluster_version(&self) -> BoxFuture<'_, Result<ClusterVersionInfo, CtrlError>> {
        self.inner.cluster_version()
    }

    fn cluster_pool(&self) -> BoxFuture<'_, Result<PoolUsage, CtrlError>> {
        self.inner.cluster_pool()
    }

    fn subscribe_events(
        &self,
        after: Option<u64>,
    ) -> BoxFuture<'_, Result<mpsc::Receiver<ClusterEvent>, CtrlError>> {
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
        let source = source_disk_id.to_owned();
        Box::pin(async move {
            self.copy_calls.fetch_add(1, Ordering::SeqCst);
            let now = self.active_copies.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent_copies.fetch_max(now, Ordering::SeqCst);
            let _guard = CopyConcurrencyGuard {
                active: &self.active_copies,
            };
            if self.gate_copies.load(Ordering::SeqCst) {
                let release = self.release_copy.notified();
                tokio::pin!(release);
                release.as_mut().enable();
                self.on_copy_entered.notify_one();
                if self.gate_copies.load(Ordering::SeqCst) {
                    release.await;
                }
            }
            self.inner.copy_disk(&source, name, labels).await
        })
    }

    fn wait_disk_ready(&self, disk_id: &str) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let disk_id = disk_id.to_owned();
        Box::pin(async move {
            if self.gate_wait_ready.load(Ordering::SeqCst) {
                let release = self.release_wait_ready.notified();
                tokio::pin!(release);
                release.as_mut().enable();
                self.on_wait_ready_entered.notify_one();
                if self.gate_wait_ready.load(Ordering::SeqCst) {
                    release.await;
                }
            }
            self.inner.wait_disk_ready(&disk_id).await
        })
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
        Box::pin(async move {
            if self.gate_create_machine.load(Ordering::SeqCst) {
                let release = self.release_create_machine.notified();
                tokio::pin!(release);
                release.as_mut().enable();
                self.on_create_machine_entered.notify_one();
                if self.gate_create_machine.load(Ordering::SeqCst) {
                    release.await;
                }
            }
            self.inner.create_machine(spec).await
        })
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
}

fn sample_spec(name: &str, disk_bank_size: usize) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::Host {
            host: format!("{name}.local"),
        },
        protocol: UpstreamProtocol::Http1,
        app_port: 8080,
        network_id: "net_v11".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/healthz".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 500,
        },
        drain: DrainPolicy::default(),
        scale: ScalePolicy {
            min_replicas: 1,
            max_replicas: 8,
            target_concurrency: 16,
            disk_bank_size,
            idle_hibernate_after_s: 300,
            max_held_requests: 64,
            hold_timeout_ms: 1_000,
            max_concurrent_forks: 4,
        },
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

async fn seed_ready_point(inner: &Arc<InMemoryVirtaxBackend>, point_id: &str) -> Point {
    let base_disk = inner
        .create_disk_from_image(
            "demo:v1",
            None,
            Some(format!("frozen-{point_id}")),
            BTreeMap::new(),
        )
        .await
        .unwrap();
    let pt = Point {
        id: point_id.to_owned(),
        ready: true,
        disks: vec![PointDisk {
            name: "vda".to_owned(),
            disk: base_disk.id,
        }],
        ..Default::default()
    };
    inner.insert_raw_point(pt.clone());
    pt
}

async fn wait_until_replenish_idle(bank: &DiskBank, service: &str, point_id: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while bank.is_replenish_in_flight(service, point_id) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for DiskBank background replenishment to settle");
}

#[tokio::test]
async fn v11_disk_bank_burst_claim_non_blocking_and_single_flight_replenish() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_sf").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));

    // Populate initial DiskBank synchronously via inner backend.
    let target_size = 4;
    let initial = bank
        .replenish_for_point("burst-svc", &point, target_size, inner.as_ref())
        .await
        .unwrap();
    assert_eq!(initial.len(), target_size);
    assert_eq!(bank.available_for("burst-svc", &point.id), target_size);

    // Deterministic Notify-gated backend: copy_disk blocks on `release_copy` until explicitly released.
    let gated_backend = DelayedCopyBackend::gated(Arc::clone(&inner));
    let gated_dyn: Arc<dyn VirtaxControlBackend> = gated_backend.clone();
    gated_backend.reset_copy_stats();

    // 1. Burst claim #1 returns immediately even though `copy_disk` is deterministically parked.
    let claimed1 = bank
        .claim_disk_for_burst("burst-svc", &point, target_size, Arc::clone(&gated_dyn))
        .expect("expected warm DiskBank hit");
    assert!(!claimed1.is_empty());
    assert!(
        bank.is_replenish_in_flight("burst-svc", &point.id),
        "background single-flight replenish should be active immediately after claim"
    );

    // Wait deterministically until background copy #1 has entered `copy_disk` and parked at the gate.
    gated_backend.wait_copy_entered().await;
    assert_eq!(gated_backend.active_copies(), 1);
    assert_eq!(bank.available_for("burst-svc", &point.id), target_size - 1);

    // 2. Burst fork #2 via `create_from_point_with_background_replenish` completes immediately
    //    WHILE copy #1 is still parked on `release_copy` (proving zero blocking on disk copy).
    let spec = sample_spec("burst-svc", target_size);
    let fork2 = tokio::time::timeout(
        Duration::from_secs(2),
        bank.create_from_point_with_background_replenish(
            &spec,
            &point,
            "v1",
            "burst",
            "burst-vm-2".to_owned(),
            Arc::clone(&gated_dyn),
        ),
    )
    .await
    .expect("create_from_point_with_background_replenish must not block on gated copy_disk")
    .unwrap();
    assert!(fork2.disk_bank_hit);
    assert!(!fork2.used_inline_fallback);
    assert_eq!(gated_backend.active_copies(), 1);

    // 3. Fire 8 duplicate `spawn_replenish_for_point` calls while copy #1 is parked -> all Ok(None).
    for _ in 0..8 {
        let spawned: Option<ReplenishTaskHandle> = bank
            .spawn_replenish_for_point(
                "burst-svc",
                point.clone(),
                target_size,
                Arc::clone(&gated_dyn),
            )
            .unwrap();
        assert!(
            spawned.is_none(),
            "single-flight guard must suppress duplicate background replenish spawns"
        );
    }

    // Release copy #1 -> copy #2 must enter deterministically next -> release copy #2.
    gated_backend.release_one_copy();
    gated_backend.wait_copy_entered().await;
    assert_eq!(bank.available_for("burst-svc", &point.id), target_size - 1);
    gated_backend.release_one_copy();

    wait_until_replenish_idle(&bank, "burst-svc", &point.id).await;

    assert_eq!(
        bank.available_for("burst-svc", &point.id),
        target_size,
        "DiskBank must top up to exact disk_bank_size without exceeding it"
    );
    assert_eq!(
        gated_backend.max_concurrent_copies(),
        1,
        "single-flight per-point guard must serialize disk copies (max_concurrent_copies == 1)"
    );
    assert_eq!(
        gated_backend.copy_calls(),
        2,
        "exact deficit of 2 disks copied (zero duplicate copies)"
    );
}

#[tokio::test]
async fn v11_create_from_point_with_background_replenish_overlaps_copy_with_create_machine() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_overlap").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));

    let target_size = 2;
    bank.replenish_for_point("overlap-svc", &point, target_size, inner.as_ref())
        .await
        .unwrap();

    let gated_backend = DelayedCopyBackend::gated(Arc::clone(&inner));
    gated_backend.set_gate_create_machine(true);
    let gated_dyn: Arc<dyn VirtaxControlBackend> = gated_backend.clone();
    let spec = sample_spec("overlap-svc", target_size);

    let bank_task = Arc::clone(&bank);
    let pt_task = point.clone();
    let fork_handle = tokio::spawn(async move {
        bank_task
            .create_from_point_with_background_replenish(
                &spec,
                &pt_task,
                "v1",
                "burst",
                "overlap-vm-1".to_owned(),
                gated_dyn,
            )
            .await
    });

    // `create_machine` is parked in flight AND background `copy_disk` already entered concurrently!
    gated_backend.wait_create_machine_entered().await;
    gated_backend.wait_copy_entered().await;
    assert!(bank.is_replenish_in_flight("overlap-svc", &point.id));
    assert_eq!(gated_backend.active_copies(), 1);

    // Release `create_machine` while `copy_disk` stays parked -> fork returns immediately.
    gated_backend.release_one_create_machine();
    let fork = tokio::time::timeout(Duration::from_secs(2), fork_handle)
        .await
        .expect("fork must return while copy_disk is still parked")
        .unwrap()
        .unwrap();
    assert!(fork.disk_bank_hit);
    assert!(!fork.used_inline_fallback);

    // Release `copy_disk` -> DiskBank refills back to target_size.
    gated_backend.release_all_copies();
    wait_until_replenish_idle(&bank, "overlap-svc", &point.id).await;
    assert_eq!(bank.available_for("overlap-svc", &point.id), target_size);
    assert_eq!(gated_backend.copy_calls(), 1);
}

#[tokio::test]
async fn v11_disk_bank_spawn_replenish_enforces_1936_pool_budget_and_32_cap() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_caps").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));
    let backend_dyn: Arc<dyn VirtaxControlBackend> = inner.clone();

    // 1. `disk_bank_size > 32` (`MAX_DISK_BANK_SIZE`) is rejected synchronously before spawning.
    for bad_size in [MAX_DISK_BANK_SIZE + 1, 128, usize::MAX] {
        let err = bank
            .spawn_replenish_for_point(
                "cap-svc",
                point.clone(),
                bad_size,
                Arc::clone(&backend_dyn),
            )
            .expect_err("target_size > 32 must be rejected");
        assert!(matches!(err, CtrlError::InvalidArgument(_)));
    }
    assert_eq!(inner.metrics().disk_copy_calls, 0);

    // 2. Unready Point is rejected synchronously before spawning.
    let unready = Point {
        id: "pnt_unready_v11".to_owned(),
        ready: false,
        disks: point.disks.clone(),
        ..Default::default()
    };
    let err = bank
        .spawn_replenish_for_point("cap-svc", unready, 2, Arc::clone(&backend_dyn))
        .expect_err("unready point must be rejected");
    assert!(matches!(err, CtrlError::PointNotReady { .. }));
    assert_eq!(inner.metrics().disk_copy_calls, 0);

    // 3. #1936 pool budget (>75% usable utilization) blocks both sync & background DiskBank copies.
    inner.set_pool_usage(PoolUsage {
        total_bytes: 64 * 1024 * 1024 * 1024,
        used_bytes: 48 * 1024 * 1024 * 1024, // 48 / 60 = 80% > 75% ceiling
        reserve_bytes: 4 * 1024 * 1024 * 1024,
    });
    let sync_err = bank
        .replenish_for_point("cap-svc", &point, 2, inner.as_ref())
        .await
        .expect_err("#1936 pool budget >75% must block synchronous replenish");
    assert!(matches!(sync_err, CtrlError::PoolBudgetBlocked { .. }));

    let bg_handle = bank
        .spawn_replenish_for_point("cap-svc", point.clone(), 2, Arc::clone(&backend_dyn))
        .unwrap()
        .expect("background task spawns and checks #1936 budget before copying");
    let bg_res = bg_handle.await.unwrap();
    assert!(matches!(bg_res, Err(CtrlError::PoolBudgetBlocked { .. })));
    assert_eq!(inner.metrics().disk_copy_calls, 0);
    assert!(!bank.is_replenish_in_flight("cap-svc", &point.id));

    // 4. Once pool headroom returns under 75%, background replenishment succeeds cleanly up to cap.
    inner.set_pool_usage(PoolUsage {
        total_bytes: 64 * 1024 * 1024 * 1024,
        used_bytes: 20 * 1024 * 1024 * 1024, // 20 / 60 = 33.3% <= 75%
        reserve_bytes: 4 * 1024 * 1024 * 1024,
    });
    let ok_handle = bank
        .spawn_replenish_for_point("cap-svc", point.clone(), 3, Arc::clone(&backend_dyn))
        .unwrap()
        .expect("should spawn replenish once headroom recovers");
    let created = ok_handle.await.unwrap().unwrap();
    assert_eq!(created.len(), 3);
    assert_eq!(bank.available_for("cap-svc", &point.id), 3);
    assert!(!bank.is_replenish_in_flight("cap-svc", &point.id));
}

#[tokio::test]
async fn v11_disk_bank_background_replenish_discards_superseded_purged_point() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let old_point = seed_ready_point(&inner, "pnt_old").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));

    let gated_backend = DelayedCopyBackend::gated(Arc::clone(&inner));
    let gated_dyn: Arc<dyn VirtaxControlBackend> = gated_backend.clone();

    let bg_handle = bank
        .spawn_replenish_for_point("purge-svc", old_point.clone(), 3, Arc::clone(&gated_dyn))
        .unwrap()
        .expect("spawned background replenish");

    // Deterministically wait until copy #1 is mid-flight, then supersede `pnt_old` with `pnt_new`.
    gated_backend.wait_copy_entered().await;
    let _ = bank
        .purge_stale_for_service("purge-svc", Some("pnt_new"), inner.as_ref())
        .await;

    // Release copy #1: epoch mismatch must discard it and stop before starting copies #2 or #3.
    gated_backend.release_all_copies();

    let created = bg_handle.await.unwrap().unwrap();
    assert!(
        created.is_empty(),
        "stale copy completing after purge_stale_for_service must be discarded"
    );
    assert_eq!(
        gated_backend.copy_calls(),
        1,
        "replenish_loop must stop immediately after discarding the mid-flight copy"
    );
    assert!(!bank.is_replenish_in_flight("purge-svc", &old_point.id));
    assert_eq!(bank.available_for("purge-svc", &old_point.id), 0);
    assert!(bank.all_tracked_disks().is_empty());
    assert!(store.list_disk_bank(Some("purge-svc")).unwrap().is_empty());
}

/// F-1 regression test (a): 0ms immediate `purge_stale_for_service` right after
/// `spawn_replenish_for_point` (before the spawned task is ever polled on current_thread).
/// Because `in_flight` and `start_epoch` are captured atomically under `slots`, the queued
/// task MUST observe the post-purge epoch mismatch on entry and perform zero `copy_disk` calls.
#[tokio::test]
async fn v11_disk_bank_zero_ms_immediate_purge_invalidates_unpolled_replenish_f1() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let old_point = seed_ready_point(&inner, "pnt_old_0ms").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));

    let backend = DelayedCopyBackend::ungated(Arc::clone(&inner));
    let backend_dyn: Arc<dyn VirtaxControlBackend> = backend.clone();

    for iter in 0..16 {
        backend.reset_copy_stats();
        // Queue background replenish WITHOUT yielding to the executor.
        let bg_handle = bank
            .spawn_replenish_for_point(
                "purge-0ms-svc",
                old_point.clone(),
                3,
                Arc::clone(&backend_dyn),
            )
            .unwrap()
            .expect("should spawn replenish before purge");

        // 0ms immediate purge BEFORE bg_handle has ever been polled!
        let _ = bank
            .purge_stale_for_service("purge-0ms-svc", Some("pnt_new_0ms"), inner.as_ref())
            .await;

        let created = bg_handle.await.unwrap().unwrap();
        assert!(
            created.is_empty(),
            "iter {iter}: F-1 regression — unpolled replenish must see start_epoch captured at spawn and discard"
        );
        assert_eq!(
            backend.copy_calls(),
            0,
            "iter {iter}: F-1 regression — purged unpolled replenish must execute zero copy_disk calls"
        );
        assert!(!bank.is_replenish_in_flight("purge-0ms-svc", &old_point.id));
        assert_eq!(bank.available_for("purge-0ms-svc", &old_point.id), 0);
        assert!(
            store
                .list_disk_bank(Some("purge-0ms-svc"))
                .unwrap()
                .is_empty()
        );
    }
}

/// F-2 regression test (b): Concurrent burst claim right at `replenish_loop` exit.
/// Synchronizes a burst `claim_disk_for_burst` via a `Barrier` against `wait_disk_ready`
/// release on the final copy so both race across the loop-exit window. With `in_flight`
/// release consolidated atomically under `slots`, zero wakeups can be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v11_disk_bank_concurrent_burst_claim_at_replenish_exit_f2() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_exit_f2").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));
    let target_size = 2;

    bank.replenish_for_point("exit-f2-svc", &point, target_size, inner.as_ref())
        .await
        .unwrap();

    let backend = DelayedCopyBackend::ungated(Arc::clone(&inner));
    let backend_dyn: Arc<dyn VirtaxControlBackend> = backend.clone();

    for iter in 0..64 {
        backend.set_gate_wait_ready(true);

        // Claim 1 disk (2 -> 1), triggering a 1-copy background replenishment.
        let first_claim = bank
            .claim_disk_for_burst(
                "exit-f2-svc",
                &point,
                target_size,
                Arc::clone(&backend_dyn),
            )
            .expect("expected warm disk at start of iteration");
        assert!(!first_claim.is_empty());

        // Park the replenisher inside `wait_disk_ready`, immediately before SQLite persist +
        // slots push (len -> 2) + atomic exit.
        backend.wait_disk_ready_entered().await;
        // Disable gate for any follow-up copy triggered by the racing claim.
        backend.set_gate_wait_ready(false);

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let be_release = Arc::clone(&backend);
        let release_task = tokio::spawn(async move {
            b1.wait().await;
            be_release.release_one_wait_ready();
        });

        let b2 = Arc::clone(&barrier);
        let bank_claim = Arc::clone(&bank);
        let pt_claim = point.clone();
        let dyn_claim = Arc::clone(&backend_dyn);
        let claim_task = tokio::spawn(async move {
            b2.wait().await;
            for _ in 0..(iter % 3) {
                tokio::task::yield_now().await;
            }
            bank_claim.claim_disk_for_burst("exit-f2-svc", &pt_claim, target_size, dyn_claim)
        });

        let (rel_res, claim_res) = tokio::join!(release_task, claim_task);
        rel_res.unwrap();
        let second_claim = claim_res.unwrap();
        assert!(
            second_claim.is_some(),
            "iter {iter}: concurrent burst claim must succeed"
        );

        wait_until_replenish_idle(&bank, "exit-f2-svc", &point.id).await;

        assert_eq!(
            bank.available_for("exit-f2-svc", &point.id),
            target_size,
            "iter {iter}: F-2 lost-wakeup regression — DiskBank left under-filled after replenish exit"
        );
        assert_eq!(
            store.list_disk_bank(Some("exit-f2-svc")).unwrap().len(),
            target_size,
            "iter {iter}: SQLite disk_bank row count must match in-memory queue"
        );
    }

    assert_eq!(
        backend.max_concurrent_copies(),
        1,
        "single-flight invariant must hold across all 64 exit-race iterations"
    );
}

/// F-4 regression test (c): Parallel `tokio::join!` multi-task burst-claim contention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v11_disk_bank_parallel_join_burst_claim_contention() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_join").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));
    let target_size = 4;

    bank.replenish_for_point("join-svc", &point, target_size, inner.as_ref())
        .await
        .unwrap();

    // Part 1: 4 concurrent burst claims via `tokio::join!` while `copy_disk` is deterministically parked.
    let backend = DelayedCopyBackend::gated(Arc::clone(&inner));
    let backend_dyn: Arc<dyn VirtaxControlBackend> = backend.clone();
    let start_barrier = Arc::new(Barrier::new(4));

    let spawn_claimer = || {
        let b = Arc::clone(&start_barrier);
        let bank = Arc::clone(&bank);
        let pt = point.clone();
        let dyn_be = Arc::clone(&backend_dyn);
        tokio::spawn(async move {
            b.wait().await;
            bank.claim_disk_for_burst("join-svc", &pt, target_size, dyn_be)
        })
    };

    let (c1, c2, c3, c4) = tokio::join!(
        spawn_claimer(),
        spawn_claimer(),
        spawn_claimer(),
        spawn_claimer(),
    );
    let claimed: HashSet<String> = [c1, c2, c3, c4]
        .into_iter()
        .map(|r| r.unwrap().expect("each of 4 parallel claimers gets a warm disk"))
        .collect();
    assert_eq!(
        claimed.len(),
        target_size,
        "all 4 parallel burst claimers must receive distinct pre-copied disk IDs"
    );
    assert_eq!(bank.available_for("join-svc", &point.id), 0);

    // Wait for copy #1 to park at gate, then fire 4 parallel duplicate `spawn_replenish_for_point`.
    backend.wait_copy_entered().await;
    let dup_barrier = Arc::new(Barrier::new(4));
    let spawn_dup = || {
        let b = Arc::clone(&dup_barrier);
        let bank = Arc::clone(&bank);
        let pt = point.clone();
        let dyn_be = Arc::clone(&backend_dyn);
        tokio::spawn(async move {
            b.wait().await;
            bank.spawn_replenish_for_point("join-svc", pt, target_size, dyn_be)
                .unwrap()
                .is_some()
        })
    };
    let (d1, d2, d3, d4) = tokio::join!(spawn_dup(), spawn_dup(), spawn_dup(), spawn_dup());
    assert!(!d1.unwrap() && !d2.unwrap() && !d3.unwrap() && !d4.unwrap());

    // Release copies and verify single-flight refills all 4 slots cleanly.
    backend.release_all_copies();
    wait_until_replenish_idle(&bank, "join-svc", &point.id).await;
    assert_eq!(bank.available_for("join-svc", &point.id), target_size);
    assert_eq!(backend.max_concurrent_copies(), 1);
    assert_eq!(backend.copy_calls(), target_size);

    // Part 2: Ungated high-contention rounds of parallel `tokio::join!` burst claims + refills.
    for round in 0..8 {
        let round_barrier = Arc::new(Barrier::new(4));
        let spawn_contender = || {
            let b = Arc::clone(&round_barrier);
            let bank = Arc::clone(&bank);
            let pt = point.clone();
            let dyn_be = Arc::clone(&backend_dyn);
            tokio::spawn(async move {
                b.wait().await;
                bank.claim_disk_for_burst("join-svc", &pt, target_size, dyn_be)
            })
        };
        let (r1, r2, r3, r4) = tokio::join!(
            spawn_contender(),
            spawn_contender(),
            spawn_contender(),
            spawn_contender(),
        );
        let round_claimed: HashSet<String> = [r1, r2, r3, r4]
            .into_iter()
            .filter_map(|r| r.unwrap())
            .collect();
        assert_eq!(
            round_claimed.len(),
            target_size,
            "round {round}: all 4 contenders must claim 4 unique disks"
        );
        wait_until_replenish_idle(&bank, "join-svc", &point.id).await;
        assert_eq!(bank.available_for("join-svc", &point.id), target_size);
    }

    assert_eq!(backend.max_concurrent_copies(), 1);
    assert_eq!(
        store.list_disk_bank(Some("join-svc")).unwrap().len(),
        target_size
    );
}

/// F-3 end-to-end regression test: `Orchestrator::burst_scale_out` returns immediately without
/// blocking on background `DiskBank` replenishment, and `ReplenishTaskHandle` is re-exported.
#[tokio::test]
async fn v11_orchestrator_burst_scale_out_non_blocking_background_replenish_f3() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let gated_backend = DelayedCopyBackend::ungated(Arc::clone(&inner));
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let cfg = OrchestratorConfig {
        settle_delay: Duration::ZERO,
        auto_promote_on_running: true,
        ..OrchestratorConfig::default()
    };
    let orch = Orchestrator::new(gated_backend.clone(), store, telemetry, cfg);

    let spec = sample_spec("orch-burst-svc", 2);
    orch.upsert_service(spec).unwrap();

    // Deploy & capture golden Point (fills initial DiskBank with 2 warm disks while ungated).
    let dep = orch
        .deploy_revision(
            "orch-burst-svc",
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
    let golden = dep.golden_point_id.expect("golden point captured");
    assert_eq!(orch.disk_bank().available_for("orch-burst-svc", &golden), 2);

    // Enable copy_disk gate BEFORE burst_scale_out: if burst_scale_out still synchronously
    // awaited `replenish_for_point`, it would deadlock here and trip the timeout.
    gated_backend.reset_copy_stats();
    gated_backend.set_gate_copies(true);

    let burst = tokio::time::timeout(
        Duration::from_secs(2),
        orch.burst_scale_out(
            "orch-burst-svc",
            BurstRequest {
                count: Some(1),
                wait_ready_ms: None,
            },
        ),
    )
    .await
    .expect("Orchestrator::burst_scale_out must return without blocking on DiskBank copy_disk")
    .unwrap();

    assert_eq!(burst.forks.len(), 1);
    assert!(burst.forks[0].disk_bank_hit);
    assert!(!burst.forks[0].used_inline_fallback);
    assert_eq!(burst.disk_bank_remaining, 1);

    // Background replenishment was kicked off automatically and is parked at `on_copy_entered`.
    gated_backend.wait_copy_entered().await;
    assert!(orch.disk_bank().is_replenish_in_flight("orch-burst-svc", &golden));

    // Release background copy -> DiskBank refills back to 2.
    gated_backend.release_all_copies();
    wait_until_replenish_idle(orch.disk_bank().as_ref(), "orch-burst-svc", &golden).await;
    assert_eq!(orch.disk_bank().available_for("orch-burst-svc", &golden), 2);
    assert_eq!(gated_backend.copy_calls(), 1);
    assert_eq!(gated_backend.max_concurrent_copies(), 1);
}
