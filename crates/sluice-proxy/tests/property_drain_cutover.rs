use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};

use sluice_proxy::{
    BackendEndpoint, DrainOutcome, HoldGate, ReplicaState, RevisionPool, RouteResolution,
    RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker, StickyAffinity, StickyMode,
    StreamGuard, TrackedBody, TrackedRequestBody, WsGuard,
};

/// Deterministic SplitMix64 PRNG so every property-test failure is 100% reproducible.
#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        (self.next_u64() % denominator) < numerator
    }
}

struct ScriptedBody {
    frames: VecDeque<Result<Frame<Bytes>, &'static str>>,
}

impl ScriptedBody {
    fn new(frames: Vec<Result<Frame<Bytes>, &'static str>>) -> Self {
        Self {
            frames: frames.into(),
        }
    }
}

impl Body for ScriptedBody {
    type Data = Bytes;
    type Error = &'static str;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.frames.pop_front())
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }
}

fn make_replica(id: String, rev: &str, port: u16, phase: ReplicaPhase) -> Arc<ReplicaState> {
    ReplicaState::new(
        id.clone(),
        rev.to_owned(),
        BackendEndpoint {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            machine_id: id,
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::AutoHttp,
        },
        phase,
    )
}

fn make_spec(slo: SloPolicy) -> ServiceSpec {
    ServiceSpec {
        name: "prop-svc".to_owned(),
        match_rule: MatchRule::HostAndPath {
            host: "prop.sluice.local".to_owned(),
            prefix: "/api".to_owned(),
        },
        protocol: UpstreamProtocol::AutoHttp,
        app_port: 8080,
        network_id: "net_prop".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Grpc {
                service: "sluice.probe.Probe".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 250,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 2_000,
            h2_goaway_grace_ms: 10,
        },
        scale: ScalePolicy::default(),
        canary_slo: slo,
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

type PinnedTrackedBody = Pin<Box<TrackedBody<ScriptedBody, Arc<StreamGuard>>>>;
type PinnedTrackedReqBody = Pin<Box<TrackedRequestBody<ScriptedBody, Arc<StreamGuard>>>>;

enum ActiveStream {
    HttpOrGrpc {
        body: PinnedTrackedBody,
        req_body: Option<PinnedTrackedReqBody>,
        replica: Arc<ReplicaState>,
        cb_fires: Arc<AtomicUsize>,
        expect_error: bool,
        saw_trailers: bool,
    },
    EmptyDrop {
        body: Option<TrackedBody<Empty<Bytes>, Arc<StreamGuard>>>,
        replica: Arc<ReplicaState>,
        cb_fires: Arc<AtomicUsize>,
    },
    WebSocket {
        guard: Option<WsGuard>,
        replica: Arc<ReplicaState>,
    },
}

/// 10,000-iteration randomized property suite interleaving:
/// - Atomic `ArcSwap<RoutingSnapshot>` blue/green cutovers
/// - Weighted canary splits and sticky header affinity
/// - Multi-frame HTTP/1.1, SSE, and bidi gRPC (`TRAILERS` + `grpc-status`) streams
/// - WebSocket `101` `StreamGuard -> WsGuard` atomic promotions
/// - Abrupt mid-stream client cancellations and upstream stream errors
/// - Rolling 10s SLO circuit-breaker trips and automatic canary rollback + clean drain
///
/// Proves:
/// 1. 0 dropped non-aborted requests across all cutovers and rollbacks
/// 2. 0 requests ever admitted to a `Draining` or `Quiesced` replica
/// 3. 0 transient-zero gaps during `StreamGuard -> WsGuard` promotion
/// 4. 0 premature drain completions while any stream or WS guard is alive
/// 5. 0 leaked `StreamGuard`s or `WsGuard`s across all 10,000 iterations
/// 6. Exact-once completion callback firing on every `TrackedBody`
#[tokio::test]
async fn randomized_10000_iter_drain_cutover_grpc_ws_abort_slo_rollback() {
    const ITERATIONS: usize = 10_000;
    const SEED: u64 = 0x5101_CE20_2601_0001;

    let mut rng = SplitMix64::new(SEED);
    let uri: Uri = "/api/v1/work".parse().unwrap();

    let mut total_admitted_requests: u64 = 0;
    let mut total_completed_clean: u64 = 0;
    let mut total_client_aborts: u64 = 0;
    let mut total_ws_upgrades: u64 = 0;
    let mut total_cutovers: u64 = 0;
    let total_slo_rollbacks = Arc::new(AtomicUsize::new(0));

    for iter in 0..ITERATIONS {
        let slo_policy = SloPolicy {
            window_s: 10,
            min_samples: 4 + rng.gen_range(5) as u64,
            max_5xx_ratio: 0.15,
            max_p99_ms: 250,
            auto_rollback: true,
        };
        let spec = make_spec(slo_policy);

        let mut next_replica_num = 0usize;
        let mut all_replicas: Vec<Arc<ReplicaState>> = Vec::new();
        let mut draining_replicas: Vec<Arc<ReplicaState>> = Vec::new();

        let primary_count = 1 + rng.gen_range(2);
        let mut primary_replicas = Vec::with_capacity(primary_count);
        for _ in 0..primary_count {
            next_replica_num += 1;
            let r = make_replica(
                format!("mch_{iter}_{next_replica_num}"),
                "v1",
                10_000 + (next_replica_num as u16),
                ReplicaPhase::Healthy,
            );
            all_replicas.push(Arc::clone(&r));
            primary_replicas.push(r);
        }

        let has_canary = rng.gen_bool(7, 10);
        let mut pools = vec![RevisionPool {
            revision_id: "v1".to_owned(),
            weight: if has_canary { 60 } else { 100 },
            is_canary: false,
            replicas: primary_replicas,
            slo: SloTracker::new(slo_policy),
        }];

        let mut canary_rev_opt: Option<String> = None;
        let mut canary_rolled_back = false;
        if has_canary {
            next_replica_num += 1;
            let r_can = make_replica(
                format!("mch_{iter}_{next_replica_num}"),
                "v2-canary",
                10_000 + (next_replica_num as u16),
                ReplicaPhase::Healthy,
            );
            all_replicas.push(Arc::clone(&r_can));
            pools.push(RevisionPool {
                revision_id: "v2-canary".to_owned(),
                weight: 40,
                is_canary: true,
                replicas: vec![r_can],
                slo: SloTracker::new(slo_policy),
            });
            canary_rev_opt = Some("v2-canary".to_owned());
        }

        let sticky = match rng.gen_range(3) {
            0 => None,
            1 => Some(StickyAffinity {
                header_name: "x-sluice-revision".to_owned(),
                mode: StickyMode::ExactRevision,
            }),
            _ => Some(StickyAffinity {
                header_name: "x-tenant".to_owned(),
                mode: StickyMode::ConsistentHash,
            }),
        };

        let table = RoutingTable::new(RoutingSnapshot {
            generation: 1,
            services: vec![ServiceRoute {
                spec: spec.clone(),
                pools,
                sticky,
                hold_gate: HoldGate::new(32, Duration::from_millis(50), None),
            }],
        });

        let mut active_streams: Vec<ActiveStream> = Vec::new();
        let mut epoch_sec: u64 = 1;
        let mut rev_seq: u32 = 2;

        let ops = 16 + rng.gen_range(16);
        for _step in 0..ops {
            let op = rng.gen_range(100);

            if op < 48 {
                // Admit new request (HTTP/1.1, bidi gRPC with trailers, empty 204, or WS upgrade).
                let mut headers = HeaderMap::new();
                headers.insert(
                    http::header::HOST,
                    HeaderValue::from_static("prop.sluice.local"),
                );
                if rng.gen_bool(1, 4) {
                    headers.insert(
                        HeaderName::from_static("x-tenant"),
                        HeaderValue::from_str(if rng.gen_bool(1, 2) {
                            "tenant-a"
                        } else {
                            "tenant-b"
                        })
                        .unwrap(),
                    );
                }

                let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
                    panic!("iter={iter}: unexpected non-selected route while healthy replicas exist");
                };
                assert_eq!(
                    dec.replica.phase(),
                    ReplicaPhase::Healthy,
                    "iter={iter}: routed to non-healthy replica"
                );
                total_admitted_requests += 1;

                let kind = rng.gen_range(10);
                if kind < 2 {
                    // WebSocket 101 upgrade: promote before dropping StreamGuard -> never dips to 0!
                    let ws_guard = dec.guard.promote_to_ws();
                    assert!(dec.replica.active_ws() >= 1);
                    assert!(dec.replica.total_active() >= 2);
                    drop(dec.guard);
                    assert!(
                        dec.replica.total_active() >= 1,
                        "iter={iter}: transient zero during StreamGuard -> WsGuard handoff"
                    );
                    total_ws_upgrades += 1;
                    active_streams.push(ActiveStream::WebSocket {
                        guard: Some(ws_guard),
                        replica: dec.replica,
                    });
                } else if kind == 2 {
                    // Empty 204/trailers-only response dropped without polling.
                    let cb_fires = Arc::new(AtomicUsize::new(0));
                    let cb_c = Arc::clone(&cb_fires);
                    let slo = Arc::clone(&dec.slo);
                    let sec = epoch_sec;
                    let shared = Arc::new(dec.guard);
                    let body = TrackedBody::new(
                        Empty::<Bytes>::new(),
                        shared,
                        204,
                        Some(0),
                        Instant::now(),
                        Some(Box::new(move |out| {
                            cb_c.fetch_add(1, Ordering::SeqCst);
                            let _ = slo.record_outcome_at(
                                sec,
                                out.status_code,
                                out.grpc_status,
                                500,
                                out.stream_error,
                            );
                        })),
                    );
                    active_streams.push(ActiveStream::EmptyDrop {
                        body: Some(body),
                        replica: dec.replica,
                        cb_fires,
                    });
                } else {
                    // Multi-frame HTTP/gRPC stream (some bidi with TrackedRequestBody, some canary faults).
                    let is_fault = dec.is_canary && rng.gen_bool(6, 10);
                    let is_stream_err = is_fault && rng.gen_bool(1, 3);
                    let status_code = if is_fault && !is_stream_err && rng.gen_bool(1, 2) {
                        503
                    } else {
                        200
                    };
                    let grpc_code = if is_fault && !is_stream_err && status_code == 200 {
                        13
                    } else {
                        0
                    };

                    let mut frames = vec![Ok(Frame::data(Bytes::from_static(b"chunk-a")))];
                    if is_stream_err {
                        frames.push(Err("upstream reset"));
                    } else {
                        frames.push(Ok(Frame::data(Bytes::from_static(b"chunk-b"))));
                        let mut trailers = HeaderMap::new();
                        trailers.insert(
                            "grpc-status",
                            HeaderValue::from_str(&grpc_code.to_string()).unwrap(),
                        );
                        frames.push(Ok(Frame::trailers(trailers)));
                    }

                    let cb_fires = Arc::new(AtomicUsize::new(0));
                    let cb_c = Arc::clone(&cb_fires);
                    let slo = Arc::clone(&dec.slo);
                    let sec = epoch_sec;
                    let is_canary = dec.is_canary;
                    let canary_rev = dec.revision_id.clone();
                    let tbl = Arc::clone(&table);
                    let slo_rb_counter = Arc::clone(&total_slo_rollbacks);
                    let latency_us = if is_fault && rng.gen_bool(1, 4) {
                        400_000
                    } else {
                        1_500
                    };

                    let shared = Arc::new(dec.guard);
                    let req_body = if rng.gen_bool(1, 2) {
                        Some(Box::pin(TrackedRequestBody::new(
                            ScriptedBody::new(vec![Ok(Frame::data(Bytes::from_static(b"req-1")))]),
                            Arc::clone(&shared),
                        )))
                    } else {
                        None
                    };

                    let body = Box::pin(TrackedBody::new(
                        ScriptedBody::new(frames),
                        shared,
                        status_code,
                        None,
                        Instant::now(),
                        Some(Box::new(move |out| {
                            cb_c.fetch_add(1, Ordering::SeqCst);
                            if !out.cancelled
                                && slo
                                    .record_outcome_at(
                                        sec,
                                        out.status_code,
                                        out.grpc_status,
                                        latency_us,
                                        out.stream_error,
                                    )
                                    .is_some()
                                && is_canary
                                && tbl.rollback_canary("prop-svc", &canary_rev).is_some()
                            {
                                slo_rb_counter.fetch_add(1, Ordering::SeqCst);
                            }
                        })),
                    ));

                    active_streams.push(ActiveStream::HttpOrGrpc {
                        body,
                        req_body,
                        replica: dec.replica,
                        cb_fires,
                        expect_error: is_stream_err,
                        saw_trailers: false,
                    });
                }
            } else if op < 78 && !active_streams.is_empty() {
                // Advance or cancel a random active stream.
                let idx = rng.gen_range(active_streams.len());
                let remove = match &mut active_streams[idx] {
                    ActiveStream::HttpOrGrpc {
                        body,
                        req_body,
                        replica,
                        cb_fires,
                        expect_error,
                        saw_trailers,
                    } => {
                        if let Some(rb) = req_body.as_mut() {
                            // Poll client-streaming request body forward.
                            if rb.as_mut().frame().await.is_none() {
                                *req_body = None;
                            }
                        }

                        if rng.gen_bool(1, 6) {
                            // Abrupt client cancellation mid-stream!
                            total_client_aborts += 1;
                            true
                        } else {
                            match body.as_mut().frame().await {
                                Some(Ok(frame)) => {
                                    if frame.is_trailers() {
                                        *saw_trailers = true;
                                    }
                                    assert!(
                                        replica.in_flight() >= 1,
                                        "iter={iter}: in_flight dropped prematurely while body active"
                                    );
                                    false
                                }
                                Some(Err(_)) => {
                                    assert!(
                                        *expect_error,
                                        "iter={iter}: unexpected stream error"
                                    );
                                    assert_eq!(cb_fires.load(Ordering::SeqCst), 1);
                                    total_completed_clean += 1;
                                    true
                                }
                                None => {
                                    assert!(
                                        *saw_trailers || *expect_error,
                                        "iter={iter}: clean stream finished without preserving trailers"
                                    );
                                    assert_eq!(cb_fires.load(Ordering::SeqCst), 1);
                                    total_completed_clean += 1;
                                    true
                                }
                            }
                        }
                    }
                    ActiveStream::EmptyDrop {
                        body,
                        replica,
                        cb_fires,
                    } => {
                        assert!(replica.in_flight() >= 1);
                        drop(body.take());
                        assert_eq!(cb_fires.load(Ordering::SeqCst), 1);
                        total_completed_clean += 1;
                        true
                    }
                    ActiveStream::WebSocket { guard, replica } => {
                        assert!(replica.active_ws() >= 1);
                        drop(guard.take());
                        total_completed_clean += 1;
                        true
                    }
                };

                if remove {
                    let removed = active_streams.swap_remove(idx);
                    if let ActiveStream::HttpOrGrpc {
                        body,
                        req_body,
                        cb_fires,
                        ..
                    } = removed
                    {
                        drop(body);
                        drop(req_body);
                        assert_eq!(
                            cb_fires.load(Ordering::SeqCst),
                            1,
                            "iter={iter}: TrackedBody completion must fire exactly once"
                        );
                    }
                }
            } else if op < 90 {
                // Atomic blue/green cutover while streams and WebSockets are active!
                rev_seq += 1;
                let new_rev = format!("v{rev_seq}");
                next_replica_num += 1;
                let fresh = make_replica(
                    format!("mch_{iter}_{next_replica_num}"),
                    &new_rev,
                    10_000 + (next_replica_num as u16),
                    ReplicaPhase::Healthy,
                );
                all_replicas.push(Arc::clone(&fresh));

                let replaced = table
                    .cutover_pools(
                        "prop-svc",
                        vec![RevisionPool {
                            revision_id: new_rev.clone(),
                            weight: 100,
                            is_canary: false,
                            replicas: vec![Arc::clone(&fresh)],
                            slo: SloTracker::new(slo_policy),
                        }],
                    )
                    .expect("service exists");
                canary_rev_opt = None;
                draining_replicas.extend(replaced);
                total_cutovers += 1;

                // Assert any draining replica with active streams is NOT reported drained.
                for r in &draining_replicas {
                    if r.in_flight() > 0 || r.active_ws() > 0 {
                        assert!(
                            !r.is_drained(),
                            "iter={iter}: replica with active streams falsely reported drained"
                        );
                    }
                }
            } else if op < 96 {
                // Advance SLO rolling clock across 1s buckets (testing 10s ring wrap-around).
                epoch_sec += 1 + rng.gen_range(4) as u64;
            } else if let Some(ref can_rev) = canary_rev_opt
                && !canary_rolled_back
            {
                // Explicit canary rollback event mid-flight.
                if let Some(rb) = table.rollback_canary("prop-svc", can_rev) {
                    draining_replicas.extend(rb.drained_replicas);
                    canary_rolled_back = true;
                    total_slo_rollbacks.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        // Complete every remaining in-flight stream and WebSocket cleanly (proving 0 drops).
        for stream in active_streams.drain(..) {
            match stream {
                ActiveStream::HttpOrGrpc {
                    mut body,
                    mut req_body,
                    cb_fires,
                    expect_error,
                    saw_trailers,
                    ..
                } => {
                    if let Some(mut rb) = req_body.take() {
                        while rb.as_mut().frame().await.is_some() {}
                    }
                    let res = body.as_mut().collect().await;
                    if expect_error {
                        assert!(res.is_err());
                    } else {
                        let collected = res.expect("non-error stream must not drop");
                        assert!(
                            saw_trailers || collected.trailers().is_some(),
                            "iter={iter}: non-error stream must preserve trailers"
                        );
                    }
                    drop(body);
                    assert_eq!(cb_fires.load(Ordering::SeqCst), 1);
                    total_completed_clean += 1;
                }
                ActiveStream::EmptyDrop {
                    mut body, cb_fires, ..
                } => {
                    drop(body.take());
                    assert_eq!(cb_fires.load(Ordering::SeqCst), 1);
                    total_completed_clean += 1;
                }
                ActiveStream::WebSocket { mut guard, .. } => {
                    drop(guard.take());
                    total_completed_clean += 1;
                }
            }
        }

        // Verify ZERO leaked StreamGuards and ZERO leaked WsGuards on EVERY replica!
        for replica in &all_replicas {
            assert_eq!(
                replica.in_flight(),
                0,
                "iter={iter}: leaked StreamGuard on {}",
                replica.id
            );
            assert_eq!(
                replica.active_ws(),
                0,
                "iter={iter}: leaked WsGuard on {}",
                replica.id
            );
            assert!(replica.is_drained());
        }

        // Every drained replica transitions cleanly to Quiesced without timeout.
        for replica in draining_replicas {
            let outcome = replica.drain(spec.drain).await;
            assert!(
                matches!(outcome, DrainOutcome::Drained { .. }),
                "iter={iter}: drained replica {} failed to quiesce",
                replica.id
            );
            assert_eq!(replica.phase(), ReplicaPhase::Quiesced);
        }
    }

    assert_eq!(
        total_completed_clean + total_client_aborts,
        total_admitted_requests,
        "accounting invariant: every admitted request either completed cleanly or was client-aborted"
    );
    assert!(total_admitted_requests > 100_000);
    assert!(total_cutovers > 10_000);
    assert!(total_ws_upgrades > 10_000);
    assert!(total_slo_rollbacks.load(Ordering::SeqCst) > 1_000);
}

/// Multi-threaded concurrent stress test hammering lock-free `ArcSwap` cutovers,
/// `StreamGuard` / `WsGuard` promotions, and `drain()` across 8 worker tasks and 100 rapid cutovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lockfree_cutover_and_guard_stress_zero_leaks() {
    let slo = SloPolicy::default();
    let spec = make_spec(slo);
    let initial = make_replica("mch_init".to_owned(), "v0", 12_000, ReplicaPhase::Healthy);
    let all_replicas = Arc::new(tokio::sync::Mutex::new(vec![Arc::clone(&initial)]));

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v0".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![initial],
                slo: SloTracker::new(slo),
            }],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(1), None),
        }],
    });

    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for worker_id in 0..8usize {
        let tbl = Arc::clone(&table);
        let stop_c = Arc::clone(&stop);
        let served_c = Arc::clone(&served);
        workers.push(tokio::spawn(async move {
            let uri: Uri = "/api/ping".parse().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::HOST,
                HeaderValue::from_static("prop.sluice.local"),
            );
            let mut seq = 0usize;
            while !stop_c.load(Ordering::Acquire) {
                seq += 1;
                let RouteResolution::Selected(dec) = tbl.resolve(8080, &uri, &headers) else {
                    panic!("worker {worker_id}: dropped request during live cutover");
                };
                if seq.is_multiple_of(5) {
                    let ws = dec.guard.promote_to_ws();
                    drop(dec.guard);
                    tokio::task::yield_now().await;
                    drop(ws);
                } else {
                    let body = TrackedBody::new(
                        ScriptedBody::new(vec![Ok(Frame::data(Bytes::from_static(b"ok")))]),
                        dec.guard,
                        200,
                        Some(0),
                        Instant::now(),
                        None,
                    );
                    let _ = body.collect().await.unwrap();
                }
                served_c.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    // Wait until workers are actively serving traffic before starting rapid cutovers.
    tokio::time::timeout(Duration::from_secs(2), async {
        while served.load(Ordering::Relaxed) < 100 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("workers must begin serving before cutover loop");

    // Perform 100 live atomic cutovers and synchronously verify each replaced replica drains to Quiesced!
    for rev in 1..=100u32 {
        tokio::task::yield_now().await;
        let next_rep = make_replica(
            format!("mch_rev_{rev}"),
            &format!("v{rev}"),
            12_000 + (rev as u16),
            ReplicaPhase::Healthy,
        );
        all_replicas.lock().await.push(Arc::clone(&next_rep));

        let old = table
            .cutover_pools(
                "prop-svc",
                vec![RevisionPool {
                    revision_id: format!("v{rev}"),
                    weight: 100,
                    is_canary: false,
                    replicas: vec![Arc::clone(&next_rep)],
                    slo: SloTracker::new(slo),
                }],
            )
            .expect("service exists");

        for r in old {
            let outcome = r.drain(spec.drain).await;
            assert!(matches!(outcome, DrainOutcome::Drained { .. }));
            assert_eq!(r.phase(), ReplicaPhase::Quiesced);
            assert_eq!(r.in_flight(), 0);
            assert_eq!(r.active_ws(), 0);
        }
    }

    stop.store(true, Ordering::Release);
    for w in workers {
        w.await.unwrap();
    }

    assert!(served.load(Ordering::Relaxed) > 0);
    for r in all_replicas.lock().await.iter() {
        assert_eq!(r.in_flight(), 0, "leaked StreamGuard on {}", r.id);
        assert_eq!(r.active_ws(), 0, "leaked WsGuard on {}", r.id);
    }
}
