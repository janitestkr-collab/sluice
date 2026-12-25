use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use sluice_proto::pb::virtax::control::inside::inside_server::{Inside, InsideServer};
use sluice_proto::pb::virtax::control::inside::{Chunk, TunnelRequest, tunnel_request};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol, VirtaxClient,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, Notify, mpsc};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::codegen::BoxStream;
use tonic::transport::Server;

use sluice_proxy::{
    BackendConnector, BackendEndpoint, ConnectFuture, DirectOverlayConfig, DirectOverlayConnector,
    HoldError, HoldGate, InsideTunnelDialer, ProxyError, ReplicaState, RevisionPool,
    RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker, SluiceProxy, UpstreamBody,
    UpstreamPool, VirtaxInsideTunnelDialer, serve_tcp,
};

fn make_spec(name: &str, port: u16, protocol: UpstreamProtocol, slo: SloPolicy) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::ListenPort { port },
        protocol,
        app_port: 8080,
        network_id: "net_fault".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/healthz".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 250,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 2_000,
            h2_goaway_grace_ms: 40,
        },
        scale: ScalePolicy::default(),
        canary_slo: slo,
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

struct CountingDelayedConnector {
    connect_calls: Arc<AtomicUsize>,
    delay: Duration,
    on_connect_started: Option<Arc<Notify>>,
    release_connect: Option<Arc<Notify>>,
}

impl BackendConnector for CountingDelayedConnector {
    fn connect<'a>(&'a self, endpoint: &'a BackendEndpoint) -> ConnectFuture<'a> {
        let addr = endpoint.addr;
        let calls = Arc::clone(&self.connect_calls);
        let delay = self.delay;
        let started = self.on_connect_started.clone();
        let release = self.release_connect.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            if let Some(notify) = started {
                notify.notify_waiters();
            }
            if let Some(rel) = release {
                rel.notified().await;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let stream = TcpStream::connect(addr).await.map_err(ProxyError::Connect)?;
            let _ = stream.set_nodelay(true);
            Ok(Box::pin(stream) as sluice_proxy::BoxedIo)
        })
    }
}

async fn spawn_h2_echo_backend(
    gate: Option<Arc<Notify>>,
    accepted: Option<Arc<Notify>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let gate = gate.clone();
            let accepted = accepted.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let gate = gate.clone();
                    let accepted = accepted.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        if let Some(acc) = accepted {
                            acc.notify_one();
                        }
                        if let Some(g) = gate {
                            g.notified().await;
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!("h2:{path}"))))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

/// Fault Case 1: Client cancellation while wake is in flight must NEVER reset `wake_in_flight`;
/// only `notify_ready()` or `notify_wake_failed()` clears it.
#[tokio::test]
async fn fault_01_hold_gate_client_cancel_never_clears_wake_in_flight() {
    let wake_calls = Arc::new(AtomicUsize::new(0));
    let wake_clone = Arc::clone(&wake_calls);
    let gate = HoldGate::new(
        16,
        Duration::from_secs(2),
        Some(Arc::new(move || {
            wake_clone.fetch_add(1, Ordering::SeqCst);
        })),
    );

    // Caller #1 triggers the single-flight wake, then disconnects/cancels early.
    let c1 = {
        let g = Arc::clone(&gate);
        tokio::spawn(async move { g.wait_until_ready(|| false).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while gate.stats().held_count < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(wake_calls.load(Ordering::SeqCst), 1);
    assert!(gate.is_wake_in_flight());

    c1.abort();
    let _ = c1.await;
    assert_eq!(gate.stats().held_count, 0);
    assert!(
        gate.is_wake_in_flight(),
        "cancelling the sole held client must NOT clear wake_in_flight"
    );

    // Caller #2 arrives while wake #1 is still in flight -> must coalesce, NOT fire duplicate wake!
    let ready = Arc::new(AtomicBool::new(false));
    let c2 = {
        let g = Arc::clone(&gate);
        let r = Arc::clone(&ready);
        tokio::spawn(async move {
            g.wait_until_ready(|| r.load(Ordering::Acquire)).await
        })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while gate.stats().held_count < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        wake_calls.load(Ordering::SeqCst),
        1,
        "caller #2 must coalesce onto the in-flight wake"
    );
    assert_eq!(gate.stats().coalesced_requests, 1);

    // `notify_ready()` clears `wake_in_flight` and releases caller #2.
    ready.store(true, Ordering::Release);
    gate.notify_ready();
    assert_eq!(c2.await.unwrap(), Ok(()));
    assert!(!gate.is_wake_in_flight());

    // After wake completion, a subsequent wake failure also clears `wake_in_flight`.
    let c3 = {
        let g = Arc::clone(&gate);
        tokio::spawn(async move { g.wait_until_ready(|| false).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while gate.stats().held_count < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(wake_calls.load(Ordering::SeqCst), 2);
    gate.notify_wake_failed();
    assert_eq!(c3.await.unwrap(), Err(HoldError::WakeFailed));
    assert!(!gate.is_wake_in_flight());
}

/// Fault Case 2: Concurrent cold burst on `UpstreamPool::send_h2` coalesces onto a single dial.
#[tokio::test]
async fn fault_02_upstream_pool_h2_single_flight_dial_coalesces_burst() {
    let (be_addr, be_srv) = spawn_h2_echo_backend(None, None).await;
    let connect_calls = Arc::new(AtomicUsize::new(0));
    let connector = Arc::new(CountingDelayedConnector {
        connect_calls: Arc::clone(&connect_calls),
        delay: Duration::from_millis(40),
        on_connect_started: None,
        release_connect: None,
    });
    let pool = UpstreamPool::new(
        connector,
        Duration::from_secs(10),
        Duration::from_secs(20),
        true,
    );
    let replica = ReplicaState::new(
        "mch_h2_burst",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_h2_burst".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );

    const BURST: usize = 32;
    let barrier = Arc::new(Barrier::new(BURST));
    let mut tasks = Vec::with_capacity(BURST);
    for i in 0..BURST {
        let p = Arc::clone(&pool);
        let r = Arc::clone(&replica);
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let body: UpstreamBody =
                BoxBody::new(Empty::<Bytes>::new().map_err(|never| match never {}));
            let req = Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("http://127.0.0.1/item-{i}"))
                .body(body)
                .unwrap();
            let resp = p.send_h2(&r, req).await.expect("h2 request succeeds");
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes, format!("h2:/item-{i}"));
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }

    assert_eq!(
        connect_calls.load(Ordering::SeqCst),
        1,
        "all 32 concurrent H2 callers must coalesce onto exactly 1 TCP+H2 dial"
    );
    assert_eq!(pool.pooled_h2_count("mch_h2_burst"), 1);

    be_srv.abort();
}

/// Fault Case 3: `retire_replica()` racing with an in-flight H2 dial or H1 return handle
/// must never leave a draining replica cached in `h2_pool` or `h1_pool`.
#[tokio::test]
async fn fault_03_upstream_pool_retire_blocks_draining_reinsertion_for_h2_and_h1() {
    // 1) H2 dial in flight while replica transitions to Draining + retire_replica().
    let (h2_addr, h2_srv) = spawn_h2_echo_backend(None, None).await;
    let connect_started = Arc::new(Notify::new());
    let release_connect = Arc::new(Notify::new());
    let connector = Arc::new(CountingDelayedConnector {
        connect_calls: Arc::new(AtomicUsize::new(0)),
        delay: Duration::ZERO,
        on_connect_started: Some(Arc::clone(&connect_started)),
        release_connect: Some(Arc::clone(&release_connect)),
    });
    let pool = UpstreamPool::new(
        connector,
        Duration::from_secs(10),
        Duration::from_secs(20),
        true,
    );
    let h2_replica = ReplicaState::new(
        "mch_h2_drain",
        "v1",
        BackendEndpoint {
            addr: h2_addr,
            machine_id: "mch_h2_drain".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );

    let dial_task = {
        let p = Arc::clone(&pool);
        let r = Arc::clone(&h2_replica);
        tokio::spawn(async move {
            let body: UpstreamBody =
                BoxBody::new(Empty::<Bytes>::new().map_err(|never| match never {}));
            let req = Request::builder()
                .version(Version::HTTP_2)
                .uri("http://127.0.0.1/in-flight")
                .body(body)
                .unwrap();
            let resp = p.send_h2(&r, req).await.expect("in-flight H2 request succeeds");
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
        })
    };

    connect_started.notified().await;
    h2_replica.begin_drain();
    pool.retire_replica(&h2_replica.id);
    release_connect.notify_waiters();
    dial_task.await.unwrap();
    assert_eq!(
        pool.pooled_h2_count(&h2_replica.id),
        0,
        "draining H2 replica must never be re-inserted into h2_pool"
    );
    h2_srv.abort();

    // 2) H1 response finishes after replica began draining + retire_replica().
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_addr = h1_listener.local_addr().unwrap();
    let h1_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = h1_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let h1_pool = UpstreamPool::new(
        Arc::new(DirectOverlayConnector::default()),
        Duration::from_secs(10),
        Duration::from_secs(20),
        true,
    );
    let h1_replica = ReplicaState::new(
        "mch_h1_drain",
        "v1",
        BackendEndpoint {
            addr: h1_addr,
            machine_id: "mch_h1_drain".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let body: UpstreamBody = BoxBody::new(Empty::<Bytes>::new().map_err(|never| match never {}));
    let req = Request::builder()
        .uri("/ping")
        .header(http::header::HOST, "local")
        .body(body)
        .unwrap();
    let (resp, ret_handle) = h1_pool.send_h1(&h1_replica, req).await.unwrap();
    let _ = resp.into_body().collect().await.unwrap();

    h1_replica.begin_drain();
    h1_pool.retire_replica(&h1_replica.id);
    ret_handle.unwrap().return_if_healthy(true);
    assert_eq!(
        h1_pool.pooled_h1_count(&h1_replica.id),
        0,
        "draining H1 replica must never be returned into h1_pool"
    );
    h1_srv.abort();
}

/// Fault Case 4: Hung canary blackholing requests before headers arrive (client cancels/times out)
/// must still record SLO errors and trigger automatic canary rollback.
#[tokio::test]
async fn fault_04_hung_canary_pre_header_cancel_trips_slo_rollback() {
    // Healthy v1 backend.
    let v1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v1_addr = v1_listener.local_addr().unwrap();
    let v1_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v1_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"v1-ok")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Blackhole canary v2: accepts TCP connections and never writes response headers.
    let v2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v2_addr = v2_listener.local_addr().unwrap();
    let v2_srv = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = v2_listener.accept().await {
            held.push(stream);
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let slo = SloPolicy {
        window_s: 10,
        min_samples: 4,
        max_5xx_ratio: 0.10,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };
    let spec = make_spec("blackhole-svc", proxy_port, UpstreamProtocol::Http1, slo);
    let v1 = ReplicaState::new(
        "mch_v1",
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: "mch_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_v2_hung",
        "v2-canary",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_v2_hung".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 0,
                    is_canary: false,
                    replicas: vec![Arc::clone(&v1)],
                    slo: SloTracker::new(slo),
                },
                RevisionPool {
                    revision_id: "v2-canary".to_owned(),
                    weight: 100,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: SloTracker::new(slo),
                },
            ],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let mut slo_rx = proxy.subscribe_slo_events();
    let server = serve_tcp(proxy_listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    // Send 5 requests that clients time out & cancel after 35ms while canary hangs.
    for _ in 0..5 {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/hang")
            .header(http::header::HOST, "blackhole.local")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(35), sender.send_request(req)).await;
        drop(sender);
        conn_task.abort();
    }

    let trip = tokio::time::timeout(Duration::from_secs(2), slo_rx.recv())
        .await
        .expect("pre-header hung canary must trip SLO rollback")
        .unwrap();
    assert_eq!(trip.canary_revision, "v2-canary");
    assert_eq!(trip.fallback_revision, "v1");

    // Traffic now succeeds 100% against v1.
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/after-rollback")
        .header(http::header::HOST, "blackhole.local")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "v1-ok"
    );

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

/// Fault Case 5: Canary streaming 200 OK headers then stalling mid-body until client cancels
/// must count as SLO failures and roll back automatically.
#[tokio::test]
async fn fault_05_stalled_mid_body_canary_cancel_trips_slo_rollback() {
    let v1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v1_addr = v1_listener.local_addr().unwrap();
    let v1_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v1_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"v1-healthy")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Stalled body canary: sends 200 OK + 1 chunk, then hangs stream forever.
    let v2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v2_addr = v2_listener.local_addr().unwrap();
    let v2_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v2_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"partial")))).await;
                        std::future::pending::<()>().await;
                        drop(tx);
                    });
                    let body = BoxBody::new(StreamBody::new(ReceiverStream::new(rx)));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(body)
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let slo = SloPolicy {
        window_s: 10,
        min_samples: 4,
        max_5xx_ratio: 0.10,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };
    let spec = make_spec("stalled-body-svc", proxy_port, UpstreamProtocol::Http1, slo);
    let v1 = ReplicaState::new(
        "mch_body_v1",
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: "mch_body_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_body_v2",
        "v2-canary",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_body_v2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 0,
                    is_canary: false,
                    replicas: vec![Arc::clone(&v1)],
                    slo: SloTracker::new(slo),
                },
                RevisionPool {
                    revision_id: "v2-canary".to_owned(),
                    weight: 100,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: SloTracker::new(slo),
                },
            ],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let mut slo_rx = proxy.subscribe_slo_events();
    let server = serve_tcp(proxy_listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    for _ in 0..6 {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/stream")
            .header(http::header::HOST, "stalled.local")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let first = resp.frame().await.unwrap().unwrap().into_data().unwrap();
        if first == Bytes::from_static(b"v1-healthy") {
            drop(resp);
            drop(sender);
            conn_task.abort();
            break;
        }
        assert_eq!(first, Bytes::from_static(b"partial"));
        // Client aborts stalled body mid-stream!
        drop(resp);
        drop(sender);
        conn_task.abort();
    }

    let trip = tokio::time::timeout(Duration::from_secs(2), slo_rx.recv())
        .await
        .expect("mid-body cancelled canary must trip SLO rollback")
        .unwrap();
    assert_eq!(trip.canary_revision, "v2-canary");
    assert_eq!(trip.fallback_revision, "v1");

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

/// Fault Case 6: Non-101 5xx WebSocket upgrade rejections on a canary must be tracked in
/// `SloTracker` and trip automatic rollback.
#[tokio::test]
async fn fault_06_non_101_ws_upgrade_5xx_trips_canary_slo_rollback() {
    let v1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v1_addr = v1_listener.local_addr().unwrap();
    let v1_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v1_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"v1")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Bad canary rejects WebSocket upgrades with 503 Service Unavailable (non-101).
    let v2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v2_addr = v2_listener.local_addr().unwrap();
    let v2_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v2_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .body(Full::new(Bytes::from_static(b"ws broken")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let slo = SloPolicy {
        window_s: 10,
        min_samples: 4,
        max_5xx_ratio: 0.10,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };
    let spec = make_spec("ws-canary-svc", proxy_port, UpstreamProtocol::Http1, slo);
    let v1 = ReplicaState::new(
        "mch_ws_v1",
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: "mch_ws_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_ws_v2",
        "v2-canary",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_ws_v2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 0,
                    is_canary: false,
                    replicas: vec![Arc::clone(&v1)],
                    slo: SloTracker::new(slo),
                },
                RevisionPool {
                    revision_id: "v2-canary".to_owned(),
                    weight: 100,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: SloTracker::new(slo),
                },
            ],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let mut slo_rx = proxy.subscribe_slo_events();
    let server = serve_tcp(proxy_listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    for _ in 0..5 {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let req = Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "ws.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let _ = resp.into_body().collect().await.unwrap();
        if status == StatusCode::OK {
            break;
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    let trip = tokio::time::timeout(Duration::from_secs(2), slo_rx.recv())
        .await
        .expect("failed non-101 WS upgrades must trip SLO rollback")
        .unwrap();
    assert_eq!(trip.canary_revision, "v2-canary");
    assert_eq!(trip.fallback_revision, "v1");

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

/// Fault Case 7: Concurrent multi-threaded `SloBucket` rollover must never corrupt a fresh
/// epoch with stale errors from `epoch - 10`.
#[test]
fn fault_07_slo_bucket_concurrent_rollover_never_leaks_stale_errors() {
    let policy = SloPolicy {
        window_s: 10,
        min_samples: 100_000,
        max_5xx_ratio: 0.01,
        max_p99_ms: 500,
        auto_rollback: false,
    };
    let tracker = SloTracker::new(policy);

    for round in 0..40u64 {
        let old_epoch = round * 10 + 1;
        let new_epoch = old_epoch + 10; // collides on exact same bucket index!

        // Seed old epoch with errors.
        for _ in 0..10 {
            tracker.record_outcome_at(old_epoch, 500, None, 10_000, false);
        }

        let start = Arc::new(std::sync::Barrier::new(5));
        let mut threads = Vec::new();
        // 2 stale writers racing at `old_epoch` with 500 errors.
        for _ in 0..2 {
            let t = Arc::clone(&tracker);
            let b = Arc::clone(&start);
            threads.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..500 {
                    t.record_outcome_at(old_epoch, 503, None, 20_000, false);
                }
            }));
        }
        // 2 fresh writers rolling the bucket to `new_epoch` with 200 OKs.
        for _ in 0..2 {
            let t = Arc::clone(&tracker);
            let b = Arc::clone(&start);
            threads.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..500 {
                    t.record_outcome_at(new_epoch, 200, Some(0), 1_000, false);
                }
            }));
        }
        start.wait();
        for th in threads {
            th.join().unwrap();
        }

        let snap = tracker.snapshot_at(new_epoch);
        assert_eq!(
            snap.err_5xx, 0,
            "round {round}: stale 5xx from epoch {old_epoch} leaked into rolled epoch {new_epoch}"
        );
        assert_eq!(snap.ok, 1_000, "round {round}: lost OK samples during rollover");
    }
}

#[derive(Clone)]
struct MockInsideService {
    hang_on_connect: bool,
    inbound_dropped: Arc<Notify>,
}

#[tonic::async_trait]
impl Inside for MockInsideService {
    async fn tunnel(
        &self,
        request: tonic::Request<tonic::Streaming<TunnelRequest>>,
    ) -> Result<tonic::Response<BoxStream<Chunk>>, tonic::Status> {
        if self.hang_on_connect {
            std::future::pending::<()>().await;
        }
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel::<Result<Chunk, tonic::Status>>(16);
        let dropped = Arc::clone(&self.inbound_dropped);

        tokio::spawn(async move {
            while let Ok(Some(msg)) = inbound.message().await {
                match msg.request {
                    Some(tunnel_request::Request::Start(_)) => {}
                    Some(tunnel_request::Request::Chunk(chunk)) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    None => {}
                }
            }
            dropped.notify_waiters();
        });

        Ok(tonic::Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// Fault Case 8: `VirtaxInsideTunnelDialer` enforces connect timeout and reciprocally aborts
/// background bridge tasks when the caller drops the tunnel stream.
#[tokio::test]
async fn fault_08_inside_tunnel_connect_timeout_and_reciprocal_abort() {
    // 1) Hung server: connect timeout fires promptly.
    let hang_dropped = Arc::new(Notify::new());
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_addr = hang_listener.local_addr().unwrap();
    let hang_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(InsideServer::new(MockInsideService {
                hang_on_connect: true,
                inbound_dropped: hang_dropped,
            }))
            .serve_with_incoming(TcpListenerStream::new(hang_listener))
            .await;
    });

    let hang_client = VirtaxClient::connect_addresses(vec![hang_addr], None);
    let hang_dialer =
        VirtaxInsideTunnelDialer::new(hang_client).with_connect_timeout(Duration::from_millis(80));
    let err = hang_dialer
        .open_tunnel("mch_hang", 8080)
        .await
        .err()
        .expect("hung Inside.Tunnel must time out");
    assert!(
        matches!(err, ProxyError::Tunnel(ref msg) if msg.contains("timed out")),
        "expected tunnel timeout error, got: {err}"
    );
    hang_srv.abort();

    // 2) Live echo tunnel: bytes flow bidirectionally and dropping BoxedIo aborts bridge tasks.
    let inbound_dropped = Arc::new(Notify::new());
    let inbound_dropped_srv = Arc::clone(&inbound_dropped);
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(InsideServer::new(MockInsideService {
                hang_on_connect: false,
                inbound_dropped: inbound_dropped_srv,
            }))
            .serve_with_incoming(TcpListenerStream::new(echo_listener))
            .await;
    });

    let echo_client = VirtaxClient::connect_addresses(vec![echo_addr], None);
    let echo_dialer =
        VirtaxInsideTunnelDialer::new(echo_client).with_connect_timeout(Duration::from_secs(2));
    let mut io = echo_dialer
        .open_tunnel("mch_echo", 8080)
        .await
        .expect("open echo tunnel");
    io.write_all(b"hello-tunnel").await.unwrap();
    let mut buf = [0u8; 12];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-tunnel");

    // Dropping the local stream immediately tears down both bridge halves and closes the gRPC stream.
    let notified = inbound_dropped.notified();
    drop(io);
    tokio::time::timeout(Duration::from_secs(1), notified)
        .await
        .expect("dropping TunnelStream must reciprocally abort bridge and close gRPC stream");

    echo_srv.abort();
}

/// Fault Case 9: `server.rs` wired to `h2_drain.rs` completes in-flight H2 streams across
/// two-step `GOAWAY` AND reports exact live `remaining_in_flight` on shutdown timeout.
#[tokio::test]
async fn fault_09_server_h2_two_step_goaway_and_exact_timeout_counts() {
    let release = Arc::new(Notify::new());
    let accepted = Arc::new(Notify::new());
    let (be_addr, be_srv) =
        spawn_h2_echo_backend(Some(Arc::clone(&release)), Some(Arc::clone(&accepted))).await;

    let replica = ReplicaState::new(
        "mch_h2_srv",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_h2_srv".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );

    // Part A: Timeout with 2 stuck H2 streams reports real `remaining_in_flight: 2, remaining_ws: 0`.
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port1 = listener1.local_addr().unwrap().port();
    let spec1 = make_spec(
        "h2-timeout",
        port1,
        UpstreamProtocol::H2cGrpc,
        SloPolicy::default(),
    );
    let table1 = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec1,
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy1 = SluiceProxy::new(
        table1,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server1 = serve_tcp(listener1, proxy1).await.unwrap();

    let tcp1 = TcpStream::connect(server1.local_addr()).await.unwrap();
    let (mut h2_client1, h2_conn1) = h2::client::handshake(tcp1).await.unwrap();
    let h2_conn_task1 = tokio::spawn(async move {
        let _ = h2_conn1.await;
    });
    let r1 = Request::builder()
        .uri("http://localhost/stuck-1")
        .body(())
        .unwrap();
    let r2 = Request::builder()
        .uri("http://localhost/stuck-2")
        .body(())
        .unwrap();
    let (_fut1, _) = h2_client1.send_request(r1, true).unwrap();
    let (_fut2, _) = h2_client1.send_request(r2, true).unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.in_flight() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let err = server1
        .shutdown(DrainPolicy {
            drain_timeout_ms: 60,
            h2_goaway_grace_ms: 20,
        })
        .await
        .expect_err("stuck H2 streams must time out");
    assert!(
        matches!(
            err,
            ProxyError::DrainTimedOut {
                remaining_in_flight: 2,
                remaining_ws: 0,
            }
        ),
        "expected exact remaining_in_flight=2, remaining_ws=0; got {err:?}"
    );
    release.notify_waiters();
    drop(h2_client1);
    h2_conn_task1.abort();

    // Wait for prior aborted streams to clean up.
    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.in_flight() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Part B: Graceful two-step GOAWAY lets active H2 stream complete with 200 OK & 0 resets.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let spec2 = make_spec(
        "h2-graceful",
        port2,
        UpstreamProtocol::H2cGrpc,
        SloPolicy::default(),
    );
    let table2 = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec2,
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy2 = SluiceProxy::new(
        table2,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server2 = serve_tcp(listener2, proxy2).await.unwrap();

    let tcp2 = TcpStream::connect(server2.local_addr()).await.unwrap();
    let (mut h2_client2, h2_conn2) = h2::client::handshake(tcp2).await.unwrap();
    let h2_conn_task2 = tokio::spawn(async move {
        let _ = h2_conn2.await;
    });
    let req = Request::builder()
        .uri("http://localhost/graceful-ok")
        .body(())
        .unwrap();
    let (resp_fut, _) = h2_client2.send_request(req, true).unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.in_flight() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let shutdown_task = tokio::spawn(async move {
        server2
            .shutdown(DrainPolicy {
                drain_timeout_ms: 2_000,
                h2_goaway_grace_ms: 40,
            })
            .await
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    release.notify_waiters();

    let resp = resp_fut.await.expect("in-flight H2 stream must complete");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = body.data().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"h2:/graceful-ok");

    drop(h2_client2);
    shutdown_task
        .await
        .unwrap()
        .expect("server shutdown completes cleanly");
    let _ = h2_conn_task2.await;
    be_srv.abort();
}

/// Fault Case 10: Shutdown timeout with 2 active WebSocket tunnels and 0 HTTP streams reports
/// real `remaining_in_flight: 0, remaining_ws: 2`.
#[tokio::test]
async fn fault_10_server_shutdown_timeout_reports_real_remaining_ws_count() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 32];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                    });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .body(Empty::<Bytes>::new())
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_ws_timeout",
        "v1",
        BackendEndpoint {
            addr: ws_addr,
            machine_id: "mch_ws_timeout".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let spec = make_spec(
        "ws-timeout-svc",
        proxy_port,
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec,
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(proxy_listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    let mut open_ws = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let req = Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "ws-timeout.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let upgraded = hyper::upgrade::on(&mut resp).await.unwrap();
        open_ws.push(upgraded);
    }

    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.active_ws() < 2 || replica.in_flight() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let err = server
        .shutdown(DrainPolicy {
            drain_timeout_ms: 60,
            h2_goaway_grace_ms: 20,
        })
        .await
        .expect_err("open WebSocket tunnels must block shutdown and time out");
    assert!(
        matches!(
            err,
            ProxyError::DrainTimedOut {
                remaining_in_flight: 0,
                remaining_ws: 2,
            }
        ),
        "expected exact remaining_in_flight=0, remaining_ws=2; got {err:?}"
    );

    drop(open_ws);
    ws_srv.abort();
}
