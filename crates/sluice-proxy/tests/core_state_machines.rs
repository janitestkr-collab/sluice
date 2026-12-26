use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use tokio::sync::Mutex;

use sluice_proxy::{
    BackendEndpoint, DrainOutcome, ExactRevisionPolicy, HoldError, HoldGate, ReplicaState,
    RevisionPool, RouteResolution, RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker,
    SloTripReason, StickyAffinity, StickyMode, StreamOutcome, TrackedBody,
    sign_exact_revision_token,
};

fn test_endpoint(id: &str, port: u16) -> BackendEndpoint {
    BackendEndpoint {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        machine_id: id.to_owned(),
        transport: TransportMode::DirectOverlay,
        protocol: UpstreamProtocol::AutoHttp,
    }
}

fn test_spec(name: &str, rule: MatchRule) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: rule,
        protocol: UpstreamProtocol::AutoHttp,
        app_port: 8080,
        network_id: "net_test".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/healthz".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 250,
        },
        drain: DrainPolicy::default(),
        scale: ScalePolicy::default(),
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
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
}

#[tokio::test]
async fn drain_waits_for_both_in_flight_and_ws_without_transient_zero() {
    let replica = ReplicaState::new(
        "mch_1",
        "v1",
        test_endpoint("mch_1", 9001),
        ReplicaPhase::Healthy,
    );

    // Non-healthy phases reject admission.
    let warming = ReplicaState::new(
        "mch_warm",
        "v1",
        test_endpoint("mch_warm", 9002),
        ReplicaPhase::Warming,
    );
    assert!(warming.try_acquire_stream().is_none());
    assert_eq!(warming.in_flight(), 0);

    let g1 = replica.try_acquire_stream().expect("healthy admits stream");
    let g2 = replica.try_acquire_stream().expect("healthy admits stream");
    assert_eq!(replica.in_flight(), 2);
    assert_eq!(replica.total_requests(), 2);

    // Promote g2 to WebSocket before dropping g2: total_active must never dip below 2.
    let ws = g2.promote_to_ws();
    assert_eq!(replica.in_flight(), 2);
    assert_eq!(replica.active_ws(), 1);
    drop(g2);
    assert_eq!(replica.in_flight(), 1);
    assert_eq!(replica.active_ws(), 1);
    assert!(!replica.is_drained());

    let drain_replica = Arc::clone(&replica);
    let drain_task = tokio::spawn(async move {
        drain_replica
            .drain(DrainPolicy {
                drain_timeout_ms: 2_000,
                h2_goaway_grace_ms: 10,
            })
            .await
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(replica.phase(), ReplicaPhase::Draining);
    assert!(
        replica.try_acquire_stream().is_none(),
        "draining replica must reject new streams"
    );
    assert!(!drain_task.is_finished());

    // Dropping HTTP stream alone must NOT finish drain while WS is active.
    drop(g1);
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(replica.in_flight(), 0);
    assert_eq!(replica.active_ws(), 1);
    assert!(!drain_task.is_finished());

    // Dropping WS guard wakes drained_notify and transitions to Quiesced.
    drop(ws);
    let outcome = drain_task.await.expect("drain task join");
    assert!(matches!(outcome, DrainOutcome::Drained { .. }));
    assert_eq!(replica.phase(), ReplicaPhase::Quiesced);
    assert!(replica.is_drained());
}

#[tokio::test]
async fn drain_times_out_cleanly_when_stream_stays_stuck() {
    let replica = ReplicaState::new(
        "mch_stuck",
        "v1",
        test_endpoint("mch_stuck", 9003),
        ReplicaPhase::Healthy,
    );
    let _g = replica.try_acquire_stream().unwrap();
    let _ws = replica.try_acquire_ws().unwrap();

    let outcome = replica
        .drain(DrainPolicy {
            drain_timeout_ms: 40,
            h2_goaway_grace_ms: 5,
        })
        .await;
    assert_eq!(
        outcome,
        DrainOutcome::TimedOut {
            remaining_in_flight: 1,
            remaining_ws: 1,
        }
    );
    assert_eq!(replica.phase(), ReplicaPhase::Draining);
}

#[tokio::test]
async fn tracked_body_handles_eof_grpc_trailers_empty_drop_and_abrupt_cancel() {
    let replica = ReplicaState::new(
        "mch_body",
        "v1",
        test_endpoint("mch_body", 9010),
        ReplicaPhase::Healthy,
    );

    // 1) Clean gRPC response with trailers (`grpc-status: 13`) preserved verbatim.
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("13"));
    trailers.insert("grpc-message", HeaderValue::from_static("boom"));
    let scripted = ScriptedBody::new(vec![
        Ok(Frame::data(Bytes::from_static(b"payload"))),
        Ok(Frame::trailers(trailers)),
    ]);
    let observed = Arc::new(Mutex::new(None::<StreamOutcome>));
    let obs_clone = Arc::clone(&observed);
    let guard = replica.try_acquire_stream().unwrap();
    let body = TrackedBody::new(
        scripted,
        guard,
        200,
        None,
        Instant::now(),
        Some(Box::new(move |out| {
            *obs_clone.try_lock().unwrap() = Some(out);
        })),
    );
    assert_eq!(replica.in_flight(), 1);
    let collected = body.collect().await.expect("collect body");
    let got_trailers = collected.trailers().expect("trailers preserved");
    assert_eq!(got_trailers.get("grpc-status").unwrap(), "13");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"payload"));
    assert_eq!(replica.in_flight(), 0);
    let out = observed.lock().await.expect("completion invoked");
    assert_eq!(out.grpc_status, Some(13));
    assert!(!out.cancelled);
    assert!(!out.stream_error);

    // 2) Abrupt client cancellation mid-stream drops guard immediately and wakes drained_notify.
    let scripted_cancel = ScriptedBody::new(vec![
        Ok(Frame::data(Bytes::from_static(b"chunk-1"))),
        Ok(Frame::data(Bytes::from_static(b"chunk-2"))),
    ]);
    let cancel_obs = Arc::new(Mutex::new(None::<StreamOutcome>));
    let cancel_clone = Arc::clone(&cancel_obs);
    let guard = replica.try_acquire_stream().unwrap();
    let mut body = TrackedBody::new(
        scripted_cancel,
        guard,
        200,
        None,
        Instant::now(),
        Some(Box::new(move |out| {
            *cancel_clone.try_lock().unwrap() = Some(out);
        })),
    );
    let first = body.frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"chunk-1"));
    assert_eq!(replica.in_flight(), 1);
    drop(body);
    assert_eq!(replica.in_flight(), 0);
    let out = cancel_obs.lock().await.expect("cancel completion invoked");
    assert!(out.cancelled);
    assert!(!out.stream_error);

    // 3) Empty end-stream body dropped without polling still decrements in_flight cleanly.
    let empty_obs = Arc::new(Mutex::new(None::<StreamOutcome>));
    let empty_clone = Arc::clone(&empty_obs);
    let guard = replica.try_acquire_stream().unwrap();
    let body = TrackedBody::new(
        Empty::<Bytes>::new(),
        guard,
        204,
        Some(0),
        Instant::now(),
        Some(Box::new(move |out| {
            *empty_clone.try_lock().unwrap() = Some(out);
        })),
    );
    assert_eq!(replica.in_flight(), 1);
    drop(body);
    assert_eq!(replica.in_flight(), 0);
    let out = empty_obs.lock().await.expect("empty completion invoked");
    assert_eq!(out.status_code, 204);
    assert_eq!(out.grpc_status, Some(0));
    assert!(!out.cancelled);

    // 4) Stream error frame decrements in_flight immediately and marks stream_error.
    let err_obs = Arc::new(Mutex::new(None::<StreamOutcome>));
    let err_clone = Arc::clone(&err_obs);
    let guard = replica.try_acquire_stream().unwrap();
    let body = TrackedBody::new(
        ScriptedBody::new(vec![Err("upstream reset")]),
        guard,
        200,
        None,
        Instant::now(),
        Some(Box::new(move |out| {
            *err_clone.try_lock().unwrap() = Some(out);
        })),
    );
    assert!(body.collect().await.is_err());
    assert_eq!(replica.in_flight(), 0);
    let out = err_obs.lock().await.expect("error completion invoked");
    assert!(out.stream_error);
}

#[tokio::test]
async fn routing_table_supports_weighted_canary_sticky_headers_and_sub_5ms_atomic_flips() {
    let v1 = ReplicaState::new(
        "mch_v1",
        "v1",
        test_endpoint("mch_v1", 9101),
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_v2",
        "v2",
        test_endpoint("mch_v2", 9102),
        ReplicaPhase::Healthy,
    );

    let slo_v1 = SloTracker::new(SloPolicy::default());
    let slo_v2 = SloTracker::new(SloPolicy::default());
    let gate = HoldGate::new(32, Duration::from_secs(1), None);

    let route = ServiceRoute {
        spec: test_spec(
            "api",
            MatchRule::HostAndPath {
                host: "api.sluice.local".to_owned(),
                prefix: "/v1".to_owned(),
            },
        ),
        pools: vec![
            RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 75,
                is_canary: false,
                replicas: vec![Arc::clone(&v1)],
                slo: slo_v1,
            },
            RevisionPool {
                revision_id: "v2".to_owned(),
                weight: 25,
                is_canary: true,
                replicas: vec![Arc::clone(&v2)],
                slo: slo_v2,
            },
        ],
        sticky: Some(StickyAffinity {
            header_name: "x-sluice-revision".to_owned(),
            mode: StickyMode::ExactRevision,
        }),
        hold_gate: gate,
    };

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![route],
    });

    let uri: Uri = "/v1/items".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, HeaderValue::from_static("api.sluice.local:8443"));

    // Weighted split check (400 requests -> exact 75%/25% = 300/100).
    let mut c_v1 = 0usize;
    let mut c_v2 = 0usize;
    for _ in 0..400 {
        match table.resolve(8080, &uri, &headers) {
            RouteResolution::Selected(dec) => {
                if dec.revision_id == "v1" {
                    c_v1 += 1;
                } else {
                    c_v2 += 1;
                }
            }
            other => panic!("unexpected route resolution: {other:?}"),
        }
    }
    assert_eq!(c_v1, 300);
    assert_eq!(c_v2, 100);
    assert_eq!(v1.in_flight(), 0);
    assert_eq!(v2.in_flight(), 0);

    // By default (fail-closed), an untrusted raw `x-sluice-revision: v2` header must NOT pin
    // 100% of traffic to the canary pool.
    headers.insert(
        HeaderName::from_static("x-sluice-revision"),
        HeaderValue::from_static("v2"),
    );
    let mut untrusted_v1 = 0usize;
    let mut untrusted_v2 = 0usize;
    for _ in 0..40 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected route");
        };
        if dec.revision_id == "v1" {
            untrusted_v1 += 1;
        } else {
            untrusted_v2 += 1;
        }
    }
    assert_eq!(untrusted_v1, 30);
    assert_eq!(untrusted_v2, 10);

    // With HMAC-SHA256 verification enabled, a signed token pins 100% to v2 while unsigned fails closed.
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    table.set_exact_revision_policy(ExactRevisionPolicy::hmac_sha256(secret.clone()).unwrap());
    let signed = sign_exact_revision_token(&secret, "api", "v2");
    headers.insert(
        HeaderName::from_static("x-sluice-revision"),
        HeaderValue::from_str(&signed).unwrap(),
    );
    for _ in 0..20 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected route");
        };
        assert_eq!(dec.revision_id, "v2");
    }

    // With TrustedInternal explicitly opted in, raw exact-revision header also pins 100% to v2.
    table.set_exact_revision_policy(ExactRevisionPolicy::TrustedInternal);
    headers.insert(
        HeaderName::from_static("x-sluice-revision"),
        HeaderValue::from_static("v2"),
    );
    for _ in 0..20 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected route");
        };
        assert_eq!(dec.revision_id, "v2");
    }

    // Sticky consistent hash pins same tenant consistently.
    table.update(|cur| {
        let mut next = cur.clone();
        next.services[0].sticky = Some(StickyAffinity {
            header_name: "x-tenant".to_owned(),
            mode: StickyMode::ConsistentHash,
        });
        next
    });
    headers.remove("x-sluice-revision");
    headers.insert(
        HeaderName::from_static("x-tenant"),
        HeaderValue::from_static("tenant-42"),
    );
    let first_rev = match table.resolve(8080, &uri, &headers) {
        RouteResolution::Selected(dec) => dec.revision_id,
        other => panic!("unexpected: {other:?}"),
    };
    for _ in 0..30 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected");
        };
        assert_eq!(dec.revision_id, first_rev);
    }

    // Atomic cutover flip <5ms and rollback drains canary.
    let t0 = Instant::now();
    let rollback = table
        .rollback_canary("api", "v2")
        .expect("canary rollback succeeds");
    assert!(
        t0.elapsed() < Duration::from_millis(5),
        "atomic swap must be <5ms"
    );
    assert_eq!(rollback.fallback_revision, "v1");
    assert_eq!(v2.phase(), ReplicaPhase::Draining);

    for _ in 0..20 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected v1 after rollback");
        };
        assert_eq!(dec.revision_id, "v1");
    }
}

#[tokio::test]
async fn hold_gate_coalesces_50_way_herd_and_fail_fasts_overflow() {
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_clone = Arc::clone(&wake_count);
    let gate = HoldGate::new(
        50,
        Duration::from_secs(2),
        Some(Arc::new(move || {
            wake_clone.fetch_add(1, Ordering::SeqCst);
        })),
    );

    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let g = Arc::clone(&gate);
        let r = Arc::clone(&ready);
        handles.push(tokio::spawn(async move {
            g.wait_until_ready(|| r.load(Ordering::Acquire)).await
        }));
    }

    // Wait until all 50 are held.
    tokio::time::timeout(Duration::from_secs(1), async {
        while gate.stats().held_count < 50 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all 50 requests should be held");

    // 51st request must fail-fast with Overflow!
    let overflow = gate
        .wait_until_ready(|| ready.load(Ordering::Acquire))
        .await;
    assert_eq!(overflow, Err(HoldError::Overflow));
    assert_eq!(gate.stats().wake_triggers, 1);
    assert_eq!(wake_count.load(Ordering::SeqCst), 1);
    assert_eq!(gate.stats().overflow_rejections, 1);

    // Flip ready and wake all 50 held requests.
    ready.store(true, Ordering::Release);
    gate.notify_ready();

    for handle in handles {
        assert_eq!(handle.await.unwrap(), Ok(()));
    }
    assert_eq!(gate.stats().held_count, 0);
}

#[tokio::test]
async fn hold_gate_releases_slot_on_cancel_and_timeout() {
    let gate = HoldGate::new(2, Duration::from_millis(40), None);
    let t1 = {
        let g = Arc::clone(&gate);
        tokio::spawn(async move { g.wait_until_ready(|| false).await })
    };
    tokio::time::timeout(Duration::from_millis(500), async {
        while gate.stats().held_count < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    t1.abort();
    let _ = t1.await;
    assert_eq!(gate.stats().held_count, 0);

    // Timeout returns HoldError::Timeout and leaves held_count == 0.
    let res = gate.wait_until_ready(|| false).await;
    assert_eq!(res, Err(HoldError::Timeout));
    assert_eq!(gate.stats().held_count, 0);
}

#[test]
fn slo_ring_buffer_rolls_over_10s_and_trips_on_5xx_grpc_and_p99() {
    let policy = SloPolicy {
        window_s: 10,
        min_samples: 20,
        max_5xx_ratio: 0.05,
        max_p99_ms: 500,
        auto_rollback: true,
    };
    let tracker = SloTracker::new(policy);

    // Below min_samples: even 100% errors must NOT trip.
    for _ in 0..19 {
        assert!(tracker.record_outcome_at(1, 500, None, 10_000, false).is_none());
    }
    assert!(!tracker.is_tripped());

    // Advance 11 seconds -> old bucket at t=1 aged completely out of 10s window!
    for _ in 0..20 {
        assert!(tracker.record_outcome_at(12, 200, Some(0), 2_000, false).is_none());
    }
    let snap = tracker.snapshot_at(12);
    assert_eq!(snap.total_samples, 20);
    assert_eq!(snap.ok, 20);
    assert_eq!(snap.err_5xx, 0);
    assert_eq!(snap.grpc_err, 0);

    // Inject gRPC errors (non-zero grpc-status) -> trips exactly once once >5%.
    let _ = tracker.record_outcome_at(13, 200, Some(14), 5_000, false);
    let tripped = tracker.record_outcome_at(13, 200, Some(13), 5_000, false);
    assert!(matches!(tripped, Some(SloTripReason::ErrorRatioExceeded { .. })));
    assert!(tracker.is_tripped());
    // Subsequent errors do not re-trip.
    assert!(tracker.record_outcome_at(13, 503, None, 5_000, false).is_none());

    // Separate tracker testing p99 latency trip.
    let lat_tracker = SloTracker::new(SloPolicy {
        window_s: 10,
        min_samples: 20,
        max_5xx_ratio: 0.50,
        max_p99_ms: 100,
        auto_rollback: true,
    });
    for _ in 0..19 {
        assert!(lat_tracker.record_outcome_at(1, 200, None, 10_000, false).is_none());
    }
    let lat_trip = lat_tracker.record_outcome_at(1, 200, None, 250_000, false);
    assert!(matches!(
        lat_trip,
        Some(SloTripReason::P99LatencyExceeded { .. })
    ));

    // When auto_rollback is disabled, metrics record accurately without tripping.
    let observe_only = SloTracker::new(SloPolicy {
        window_s: 10,
        min_samples: 5,
        max_5xx_ratio: 0.01,
        max_p99_ms: 10,
        auto_rollback: false,
    });
    for _ in 0..10 {
        assert!(
            observe_only
                .record_outcome_at(1, 503, None, 100_000, false)
                .is_none()
        );
    }
    assert!(!observe_only.is_tripped());
    assert_eq!(observe_only.snapshot_at(1).err_5xx, 10);
}

#[test]
fn routing_match_precedence_and_prefix_boundaries() {
    let mk_route = |name: &str, rule: MatchRule, port: u16| {
        let rep = ReplicaState::new(
            format!("mch_{name}"),
            name,
            test_endpoint(&format!("mch_{name}"), port),
            ReplicaPhase::Healthy,
        );
        ServiceRoute {
            spec: test_spec(name, rule),
            pools: vec![RevisionPool {
                revision_id: name.to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![rep],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(8, Duration::from_secs(1), None),
        }
    };

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![
            mk_route("fallback-port", MatchRule::ListenPort { port: 8080 }, 9201),
            mk_route(
                "short-prefix",
                MatchRule::PathPrefix {
                    prefix: "/api".to_owned(),
                },
                9202,
            ),
            mk_route(
                "long-prefix",
                MatchRule::PathPrefix {
                    prefix: "/api/v2".to_owned(),
                },
                9203,
            ),
            mk_route(
                "host-only",
                MatchRule::Host {
                    host: "app.sluice.local".to_owned(),
                },
                9204,
            ),
            mk_route(
                "host-and-path",
                MatchRule::HostAndPath {
                    host: "app.sluice.local".to_owned(),
                    prefix: "/api".to_owned(),
                },
                9205,
            ),
        ],
    });

    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, HeaderValue::from_static("APP.SLUICE.LOCAL"));

    // HostAndPath beats Host and PathPrefix.
    let RouteResolution::Selected(dec) =
        table.resolve(8080, &"/api/orders".parse().unwrap(), &headers)
    else {
        panic!("expected host-and-path match");
    };
    assert_eq!(dec.service_name, "host-and-path");

    // Prefix boundary: /apiv2 must NOT match /api, so Host wins.
    let RouteResolution::Selected(dec) =
        table.resolve(8080, &"/apiv2/orders".parse().unwrap(), &headers)
    else {
        panic!("expected host-only match");
    };
    assert_eq!(dec.service_name, "host-only");

    // Longest PathPrefix wins over shorter PathPrefix and ListenPort.
    let empty_headers = HeaderMap::new();
    let RouteResolution::Selected(dec) =
        table.resolve(8080, &"/api/v2/items".parse().unwrap(), &empty_headers)
    else {
        panic!("expected long-prefix match");
    };
    assert_eq!(dec.service_name, "long-prefix");

    // ListenPort catches unmatched paths on the same port.
    let RouteResolution::Selected(dec) =
        table.resolve(8080, &"/other".parse().unwrap(), &empty_headers)
    else {
        panic!("expected fallback-port match");
    };
    assert_eq!(dec.service_name, "fallback-port");

    // Unmatched port returns NotFound.
    assert!(matches!(
        table.resolve(9999, &"/other".parse().unwrap(), &empty_headers),
        RouteResolution::NotFound
    ));
}
