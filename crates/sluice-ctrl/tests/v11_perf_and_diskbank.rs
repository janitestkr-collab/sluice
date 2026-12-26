#![forbid(unsafe_code)]

//! Sluice v1.1 non-blocking single-flight `DiskBank` background replenishment,
//! burst claim tail-latency, `#1936` pool budget, and `disk_bank_size <= 32` cap proofs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sluice_ctrl::backend::{BoxFuture, ClusterEvent, ClusterVersionInfo};
use sluice_ctrl::{
    CreateMachineSpec, CtrlError, DiskBank, FsWriteReport, InMemoryVirtaxBackend, PoolUsage,
    StateStore, VirtaxControlBackend,
};
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::machine::{Disk, Point, PointDisk};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MAX_DISK_BANK_SIZE, MatchRule, ProbeKind, ProbeSpec, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use tokio::sync::mpsc;

/// Wraps `InMemoryVirtaxBackend` with deterministic `copy_disk` latency and atomic concurrency
/// telemetry to prove non-blocking burst claims and single-flight deduplication.
struct DelayedCopyBackend {
    inner: Arc<InMemoryVirtaxBackend>,
    copy_delay: Duration,
    copy_calls: AtomicUsize,
    active_copies: AtomicUsize,
    max_concurrent_copies: AtomicUsize,
}

impl DelayedCopyBackend {
    fn new(inner: Arc<InMemoryVirtaxBackend>, copy_delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner,
            copy_delay,
            copy_calls: AtomicUsize::new(0),
            active_copies: AtomicUsize::new(0),
            max_concurrent_copies: AtomicUsize::new(0),
        })
    }

    fn reset_copy_stats(&self) {
        self.copy_calls.store(0, Ordering::SeqCst);
        self.max_concurrent_copies.store(0, Ordering::SeqCst);
    }

    fn copy_calls(&self) -> usize {
        self.copy_calls.load(Ordering::SeqCst)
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
        let delay = self.copy_delay;
        Box::pin(async move {
            self.copy_calls.fetch_add(1, Ordering::SeqCst);
            let now = self.active_copies.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent_copies.fetch_max(now, Ordering::SeqCst);
            let _guard = CopyConcurrencyGuard {
                active: &self.active_copies,
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.inner.copy_disk(&source, name, labels).await
        })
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

async fn seed_ready_point(
    inner: &Arc<InMemoryVirtaxBackend>,
    point_id: &str,
) -> Point {
    let base_disk = inner
        .create_disk_from_image("demo:v1", None, Some(format!("frozen-{point_id}")), BTreeMap::new())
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

#[tokio::test]
async fn v11_disk_bank_burst_claim_non_blocking_and_single_flight_replenish() {
    let inner = Arc::new(InMemoryVirtaxBackend::new());
    let point = seed_ready_point(&inner, "pnt_v11_sf").await;
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let bank = Arc::new(DiskBank::new(Arc::clone(&store)));

    // Populate initial DiskBank synchronously (0ms delay via inner backend).
    let target_size = 4;
    let initial = bank
        .replenish_for_point("burst-svc", &point, target_size, inner.as_ref())
        .await
        .unwrap();
    assert_eq!(initial.len(), target_size);
    assert_eq!(bank.available_for("burst-svc", &point.id), target_size);

    // Attach slow 60ms copy_disk backend to measure non-blocking claim + single-flight background top-up.
    let slow_backend = DelayedCopyBackend::new(Arc::clone(&inner), Duration::from_millis(60));
    let slow_dyn: Arc<dyn VirtaxControlBackend> = slow_backend.clone();
    slow_backend.reset_copy_stats();

    // 1. Burst claim #1 via `claim_disk_for_burst` must return immediately without awaiting the 60ms copy.
    let t0 = Instant::now();
    let claimed1 = bank
        .claim_disk_for_burst("burst-svc", &point, target_size, Arc::clone(&slow_dyn))
        .expect("expected warm DiskBank hit");
    let claim1_elapsed = t0.elapsed();
    assert!(!claimed1.is_empty());
    assert!(
        claim1_elapsed < Duration::from_millis(30),
        "burst claim blocked for {:?} (expected immediate return << 60ms copy latency)",
        claim1_elapsed
    );
    assert!(
        bank.is_replenish_in_flight("burst-svc", &point.id),
        "background single-flight replenish should be active immediately after claim"
    );

    // 2. Burst fork #2 via `create_from_point_with_background_replenish` also returns immediately
    //    AND does NOT spawn a duplicate replenishment task while #1 is in flight.
    let spec = sample_spec("burst-svc", target_size);
    let t1 = Instant::now();
    let fork2 = bank
        .create_from_point_with_background_replenish(
            &spec,
            &point,
            "v1",
            "burst",
            "burst-vm-2".to_owned(),
            Arc::clone(&slow_dyn),
        )
        .await
        .unwrap();
    let claim2_elapsed = t1.elapsed();
    assert!(fork2.disk_bank_hit);
    assert!(!fork2.used_inline_fallback);
    assert!(
        claim2_elapsed < Duration::from_millis(30),
        "second burst fork blocked for {:?} (expected immediate return << 60ms copy latency)",
        claim2_elapsed
    );

    // 3. Fire 8 concurrent `spawn_replenish_for_point` calls -> every duplicate must return Ok(None).
    for _ in 0..8 {
        let spawned = bank
            .spawn_replenish_for_point("burst-svc", point.clone(), target_size, Arc::clone(&slow_dyn))
            .unwrap();
        assert!(
            spawned.is_none(),
            "single-flight guard must suppress duplicate background replenish spawns"
        );
    }

    // Wait for the single background task to finish refilling the 2 consumed slots.
    tokio::time::timeout(Duration::from_secs(2), async {
        while bank.is_replenish_in_flight("burst-svc", &point.id) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("background replenishment must finish cleanly");

    assert_eq!(
        bank.available_for("burst-svc", &point.id),
        target_size,
        "DiskBank must top up to exact disk_bank_size without exceeding it"
    );
    assert_eq!(
        slow_backend.max_concurrent_copies(),
        1,
        "single-flight per-point guard must serialize disk copies (max_concurrent_copies == 1)"
    );
    assert_eq!(
        slow_backend.copy_calls(),
        2,
        "exact deficit of 2 disks copied (zero duplicate copies)"
    );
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
            .spawn_replenish_for_point("cap-svc", point.clone(), bad_size, Arc::clone(&backend_dyn))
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

    let slow_backend = DelayedCopyBackend::new(Arc::clone(&inner), Duration::from_millis(80));
    let slow_dyn: Arc<dyn VirtaxControlBackend> = slow_backend.clone();

    let bg_handle = bank
        .spawn_replenish_for_point("purge-svc", old_point.clone(), 3, Arc::clone(&slow_dyn))
        .unwrap()
        .expect("spawned background replenish");

    // Let copy #1 enter flight, then supersede `pnt_old` with `pnt_new`.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = bank
        .purge_stale_for_service("purge-svc", Some("pnt_new"), inner.as_ref())
        .await;

    let created = bg_handle.await.unwrap().unwrap();
    assert!(
        created.is_empty(),
        "stale copy completing after purge_stale_for_service must be discarded"
    );
    assert_eq!(bank.available_for("purge-svc", &old_point.id), 0);
    assert!(bank.all_tracked_disks().is_empty());
    assert!(store.list_disk_bank(Some("purge-svc")).unwrap().is_empty());
}
