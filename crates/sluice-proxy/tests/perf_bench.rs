#![forbid(unsafe_code)]

//! Sluice v1.1 deterministic hot-path latency, zero-allocation fast path, socket/H2 tuning,
//! and concurrent HTTP/1.1 + HTTP/2 RPS & tail-latency (`p50/p95/p99/p99.9`) benchmark proofs.

use std::borrow::Cow;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use tokio::net::{TcpListener, TcpStream};

use sluice_proxy::{
    BackendConnector, BackendEndpoint, BackendIo, BoxedIo, CompositeConnector, ConnectFuture,
    DEFAULT_H2_HANDSHAKE_TIMEOUT, DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE,
    DEFAULT_H2_INITIAL_WINDOW_SIZE, DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS,
    DEFAULT_H2_MAX_CONCURRENT_STREAMS, DEFAULT_H2_MAX_FRAME_SIZE, DEFAULT_H2_MAX_HEADER_LIST_SIZE,
    DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS, DEFAULT_H2_MAX_SEND_BUFFER_SIZE,
    DEFAULT_H2_RESET_STREAM_DURATION, DEFAULT_UPSTREAM_H2_INITIAL_CONNECTION_WINDOW_SIZE,
    DEFAULT_UPSTREAM_H2_INITIAL_WINDOW_SIZE, DEFAULT_UPSTREAM_H2_MAX_SEND_BUFFER_SIZE,
    DirectOverlayConfig, DirectOverlayConnector, H2ServerLimits, HoldGate, InsideTunnelDialer,
    ProxyError, ReplicaState, RevisionPool, RoutingSnapshot, RoutingTable, ServiceRoute,
    SloTracker, SluiceProxy, serve_tcp, validate_and_normalize_path,
};

/// Serializes the two heavy throughput benchmarks within the same test binary so they
/// measure uncontended RPS and tail latency rather than competing for CPU cores.
static BENCH_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn percentile_us(sorted_us: &[u64], pct: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let rank = ((sorted_us.len() as f64) * pct).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted_us.len() - 1);
    sorted_us[idx]
}

fn bench_spec(name: &str, rule: MatchRule, protocol: UpstreamProtocol) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: rule,
        protocol,
        app_port: 8080,
        network_id: "net_bench".to_owned(),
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
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

struct RawTcpTunnelDialer {
    target_addr: SocketAddr,
}

impl InsideTunnelDialer for RawTcpTunnelDialer {
    fn open_tunnel<'a>(&'a self, _machine_id: &'a str, _port: u16) -> ConnectFuture<'a> {
        let addr = self.target_addr;
        Box::pin(async move {
            // Deliberately do NOT call `set_nodelay(true)` here so we verify
            // `CompositeConnector` enforces `TCP_NODELAY` on InsideTunnel TCP streams.
            let stream = TcpStream::connect(addr).await.map_err(ProxyError::Connect)?;
            Ok(Box::pin(stream) as BoxedIo)
        })
    }
}

#[test]
fn v11_validate_and_normalize_path_zero_alloc_cow_borrowed_and_sec03_parity() {
    // Clean canonical paths MUST return `Cow::Borrowed` pointing to the exact input slice.
    for clean in [
        "/",
        "/healthz",
        "/api/v1/items",
        "/users/42/profile.json",
        "/.well-known/acme-challenge/token-123_~",
        "/files/a%20b.txt",
        "/files/a%3Ab%2Cc.txt",
        "/a..b/c.d/e~f",
    ] {
        let out = validate_and_normalize_path(clean)
            .unwrap_or_else(|e| panic!("expected clean path {clean:?} to pass: {e}"));
        match out {
            Cow::Borrowed(borrowed) => {
                assert_eq!(borrowed, clean);
                assert!(
                    std::ptr::eq(borrowed.as_ptr(), clean.as_ptr()),
                    "clean path {clean:?} must borrow input without allocating"
                );
            }
            Cow::Owned(owned) => {
                panic!("clean path {clean:?} unexpectedly allocated Cow::Owned({owned:?})")
            }
        }
    }

    // Paths requiring unreserved RFC 3986 decoding or hex uppercasing normalize to `Cow::Owned`.
    for (raw, expected) in [
        ("/%61dmin/panel", "/admin/panel"),
        ("/api/%761/items", "/api/v1/items"),
        ("/files/a%3ab.txt", "/files/a%3Ab.txt"),
        ("/%7euser/docs", "/~user/docs"),
    ] {
        let out = validate_and_normalize_path(raw)
            .unwrap_or_else(|e| panic!("expected normalizable path {raw:?} to pass: {e}"));
        assert!(
            matches!(out, Cow::Owned(_)),
            "mutated path {raw:?} should return Cow::Owned"
        );
        assert_eq!(out.as_ref(), expected);
    }

    // All SEC-03 path traversal, smuggling, control byte, and malformed encoding cases remain rejected.
    for bad in [
        "",
        "api/v1",
        "//",
        "//admin",
        "/public//admin",
        "/public/.",
        "/public/..",
        "/public/./admin",
        "/public/../admin",
        "/public/%2e/admin",
        "/public/%2e%2e/admin",
        "/public/%2E%2E/admin",
        "/public/.%2e/admin",
        "/public/%2fadmin",
        "/public/%2Fadmin",
        "/public\\admin",
        "/public/%5cadmin",
        "/public/%5Cadmin",
        "/public/..;/admin",
        "/public/.;/admin",
        "/public/%2e%2e;/admin",
        "/public/%00admin",
        "/public/%1fadmin",
        "/public/%7fadmin",
        "/public/%zz",
        "/public/%2",
        "/public/\x01",
        "/public/\x7f",
        "/public/caf\u{00e9}",
        "/a/%20/../b",
        "/a/%20//b",
        "/a/%20\\b",
    ] {
        assert!(
            matches!(validate_and_normalize_path(bad), Err(ProxyError::InvalidHttp(_))),
            "expected malicious/invalid path {bad:?} to be rejected"
        );
    }
}

#[tokio::test]
async fn v11_socket_nodelay_h2_windows_and_cache_line_padding_invariants() {
    // 1. Cache-line alignment on hot atomic replica state.
    assert!(
        std::mem::align_of::<ReplicaState>() >= 64,
        "ReplicaState must be >=64-byte aligned to avoid false sharing"
    );

    // 2. Tuned HTTP/2 flow-control windows & send buffer while preserving every SEC-01 cap.
    let h2 = H2ServerLimits::default();
    assert_eq!(h2.initial_window_size, DEFAULT_H2_INITIAL_WINDOW_SIZE);
    assert_eq!(h2.initial_window_size, 1024 * 1024);
    assert_eq!(
        h2.initial_connection_window_size,
        DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE
    );
    assert_eq!(h2.initial_connection_window_size, 4 * 1024 * 1024);
    assert_eq!(h2.max_send_buffer_size, DEFAULT_H2_MAX_SEND_BUFFER_SIZE);
    assert_eq!(h2.max_send_buffer_size, 512 * 1024);

    assert_eq!(DEFAULT_UPSTREAM_H2_INITIAL_WINDOW_SIZE, 1024 * 1024);
    assert_eq!(
        DEFAULT_UPSTREAM_H2_INITIAL_CONNECTION_WINDOW_SIZE,
        4 * 1024 * 1024
    );
    assert_eq!(DEFAULT_UPSTREAM_H2_MAX_SEND_BUFFER_SIZE, 512 * 1024);

    // SEC-01 baseline caps MUST remain completely intact.
    assert_eq!(h2.max_concurrent_streams, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
    assert_eq!(h2.max_concurrent_streams, 256);
    assert_eq!(h2.max_header_list_size, DEFAULT_H2_MAX_HEADER_LIST_SIZE);
    assert_eq!(h2.max_header_list_size, 64 * 1024);
    assert_eq!(h2.max_frame_size, DEFAULT_H2_MAX_FRAME_SIZE);
    assert_eq!(h2.max_frame_size, 16_384);
    assert_eq!(
        h2.max_concurrent_reset_streams,
        DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS
    );
    assert_eq!(h2.max_concurrent_reset_streams, 64);
    assert_eq!(h2.reset_stream_duration, DEFAULT_H2_RESET_STREAM_DURATION);
    assert_eq!(h2.reset_stream_duration, Duration::from_secs(10));
    assert_eq!(
        h2.max_pending_accept_reset_streams,
        DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS
    );
    assert_eq!(h2.max_pending_accept_reset_streams, 20);
    assert_eq!(h2.handshake_timeout, DEFAULT_H2_HANDSHAKE_TIMEOUT);

    // 3. Verify `TCP_NODELAY = true` on both `DirectOverlay` and `InsideTunnel` dialed TCP streams.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let mut accepted = Vec::new();
        for _ in 0..2 {
            if let Ok((sock, _)) = listener.accept().await {
                accepted.push(sock);
            }
        }
        accepted
    });

    let direct = DirectOverlayConnector::default();
    let composite = CompositeConnector::new(
        direct.clone(),
        Some(Arc::new(RawTcpTunnelDialer { target_addr })),
        false,
    );

    let direct_io = composite
        .connect(&BackendEndpoint {
            addr: target_addr,
            machine_id: "mch_direct_nd".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        })
        .await
        .unwrap();
    let direct_inner: &dyn BackendIo = &*direct_io;
    let direct_tcp = direct_inner
        .as_any()
        .downcast_ref::<TcpStream>()
        .expect("DirectOverlay returns TcpStream");
    assert!(
        direct_tcp.nodelay().unwrap(),
        "DirectOverlay upstream TCP stream must have TCP_NODELAY=true"
    );

    let tunnel_io = composite
        .connect(&BackendEndpoint {
            addr: target_addr,
            machine_id: "mch_tunnel_nd".to_owned(),
            transport: TransportMode::InsideTunnel,
            protocol: UpstreamProtocol::Http1,
        })
        .await
        .unwrap();
    let tunnel_inner: &dyn BackendIo = &*tunnel_io;
    let tunnel_tcp = tunnel_inner
        .as_any()
        .downcast_ref::<TcpStream>()
        .expect("RawTcpTunnelDialer returns TcpStream");
    assert!(
        tunnel_tcp.nodelay().unwrap(),
        "InsideTunnel TCP stream must have TCP_NODELAY=true enforced by CompositeConnector"
    );

    drop(direct_io);
    drop(tunnel_io);
    let _ = accept_task.await;
}

#[tokio::test]
async fn v11_case_insensitive_host_routing_and_hop_header_fast_paths() {
    let observed_headers = Arc::new(tokio::sync::Mutex::new(HeaderMap::new()));
    let obs_be = Arc::clone(&observed_headers);
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let _ = stream.set_nodelay(true);
            let obs = Arc::clone(&obs_be);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let obs = Arc::clone(&obs);
                    async move {
                        *obs.lock().await = req.headers().clone();
                        let path = req.uri().path().to_owned();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(path)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_host_ci",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_host_ci".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spec = bench_spec(
        "ci-host-svc",
        MatchRule::HostAndPath {
            host: "api.example.com".to_owned(),
            prefix: "/v1".to_owned(),
        },
        UpstreamProtocol::Http1,
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. No `Connection` header + mixed-case `Host` with port -> zero-alloc fast path matches.
    let req1 = Request::builder()
        .method(Method::GET)
        .uri("/v1/orders")
        .header(header::HOST, "API.Example.COM:8080")
        .header(header::AUTHORIZATION, "Bearer tok-1")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp1 = sender.send_request(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp1.into_body().collect().await.unwrap().to_bytes(), "/v1/orders");
    {
        let hdrs = observed_headers.lock().await;
        assert_eq!(hdrs.get(header::AUTHORIZATION).unwrap(), "Bearer tok-1");
        assert!(hdrs.get(header::CONNECTION).is_none());
    }

    // 2. Single-token `Connection: keep-alive` fast path strips Connection/Keep-Alive without losing auth.
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/v1/ping")
        .header(header::HOST, "api.EXAMPLE.com")
        .header(header::CONNECTION, "Keep-Alive")
        .header("keep-alive", "timeout=5")
        .header(header::AUTHORIZATION, "Bearer tok-2")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp2 = sender.send_request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    {
        let hdrs = observed_headers.lock().await;
        assert_eq!(hdrs.get(header::AUTHORIZATION).unwrap(), "Bearer tok-2");
        assert!(hdrs.get(header::CONNECTION).is_none());
        assert!(hdrs.get("keep-alive").is_none());
    }

    // 3. Dynamic `Connection: Authorization, X-Ephemeral` still preserves Authorization and strips X-Ephemeral.
    let req3 = Request::builder()
        .method(Method::GET)
        .uri("/v1/secure")
        .header(header::HOST, "api.example.com")
        .header(header::CONNECTION, "Authorization, X-Ephemeral")
        .header(header::AUTHORIZATION, "Bearer tok-3")
        .header("x-ephemeral", "drop-me")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp3 = sender.send_request(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    {
        let hdrs = observed_headers.lock().await;
        assert_eq!(hdrs.get(header::AUTHORIZATION).unwrap(), "Bearer tok-3");
        assert!(hdrs.get("x-ephemeral").is_none());
    }

    drop(sender);
    conn_task.abort();
    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v11_bench_http1_sustained_rps_and_tail_latency() {
    let _bench_guard = BENCH_SERIAL.lock().await;
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))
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

    let replica = ReplicaState::new(
        "mch_bench_h1",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_bench_h1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = bench_spec(
        "bench-h1",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(2), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    const WORKERS: usize = 16;
    const WARMUP_PER_WORKER: usize = 15;
    const REQS_PER_WORKER: usize = 250;
    const TOTAL_REQS: usize = WORKERS * REQS_PER_WORKER;

    // Warm up keep-alive connections and upstream pool.
    let mut warmup_tasks = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        warmup_tasks.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            for _ in 0..WARMUP_PER_WORKER {
                let req = Request::builder()
                    .uri("/api/v1/bench")
                    .header(header::HOST, "bench.local")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let _ = resp.into_body().collect().await.unwrap();
            }
            (sender, conn_task)
        }));
    }

    let mut ready_clients = Vec::with_capacity(WORKERS);
    for task in warmup_tasks {
        ready_clients.push(task.await.unwrap());
    }

    let errors = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let mut bench_tasks = Vec::with_capacity(WORKERS);
    for (mut sender, conn_task) in ready_clients {
        let errors = Arc::clone(&errors);
        bench_tasks.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(REQS_PER_WORKER);
            for _ in 0..REQS_PER_WORKER {
                let t0 = Instant::now();
                let req = Request::builder()
                    .uri("/api/v1/bench")
                    .header(header::HOST, "bench.local")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                match sender.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if resp.into_body().collect().await.is_ok() {
                            lats.push(t0.elapsed().as_micros() as u64);
                        } else {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            drop(sender);
            conn_task.abort();
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(TOTAL_REQS);
    for task in bench_tasks {
        all_lats.extend(task.await.unwrap());
    }
    let elapsed = started.elapsed();
    let err_count = errors.load(Ordering::Relaxed);

    all_lats.sort_unstable();
    let rps = (all_lats.len() as f64) / elapsed.as_secs_f64().max(1e-9);
    let p50_ms = percentile_us(&all_lats, 0.50) as f64 / 1000.0;
    let p95_ms = percentile_us(&all_lats, 0.95) as f64 / 1000.0;
    let p99_ms = percentile_us(&all_lats, 0.99) as f64 / 1000.0;
    let p999_ms = percentile_us(&all_lats, 0.999) as f64 / 1000.0;

    println!(
        "[PERF HTTP/1.1] reqs={} concurrency={} elapsed={:.3}s rps={:.1} p50={:.3}ms p95={:.3}ms p99={:.3}ms p99.9={:.3}ms errors={}",
        all_lats.len(),
        WORKERS,
        elapsed.as_secs_f64(),
        rps,
        p50_ms,
        p95_ms,
        p99_ms,
        p999_ms,
        err_count
    );

    assert_eq!(err_count, 0, "HTTP/1.1 sustained benchmark must have 0 errors");
    assert_eq!(all_lats.len(), TOTAL_REQS);
    assert!(
        p99_ms < 50.0,
        "HTTP/1.1 p99 latency {p99_ms:.3}ms exceeded 50ms budget"
    );
    assert_eq!(replica.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v11_bench_http2_sustained_rps_and_tail_latency() {
    let _bench_guard = BENCH_SERIAL.lock().await;
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    )
                });
                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                builder
                    .initial_stream_window_size(Some(1024 * 1024))
                    .initial_connection_window_size(Some(4 * 1024 * 1024));
                let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_bench_h2",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_bench_h2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = bench_spec(
        "bench-h2",
        MatchRule::ListenPort { port },
        UpstreamProtocol::H2cGrpc,
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(SloPolicy::default()),
            }],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(2), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    const CONNS: usize = 4;
    const STREAMS_PER_CONN: usize = 16;
    const TOTAL_WORKERS: usize = CONNS * STREAMS_PER_CONN;
    const REQS_PER_WORKER: usize = 64;
    const TOTAL_REQS: usize = TOTAL_WORKERS * REQS_PER_WORKER;

    let mut senders = Vec::with_capacity(CONNS);
    let mut conn_tasks = Vec::with_capacity(CONNS);
    for _ in 0..CONNS {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        client_builder
            .initial_stream_window_size(Some(1024 * 1024))
            .initial_connection_window_size(Some(4 * 1024 * 1024));
        let (sender, conn) = client_builder.handshake(TokioIo::new(tcp)).await.unwrap();
        let ct = tokio::spawn(async move {
            let _ = conn.await;
        });
        senders.push(sender);
        conn_tasks.push(ct);
    }

    // Warm up multiplexed H2 connections and upstream H2 pool.
    for sender in &senders {
        for _ in 0..32 {
            let mut s = sender.clone();
            let req = Request::builder()
                .version(Version::HTTP_2)
                .uri("http://bench.local/api/v1/bench")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
        }
    }

    let errors = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let mut bench_tasks = Vec::with_capacity(TOTAL_WORKERS);
    for sender in &senders {
        for _ in 0..STREAMS_PER_CONN {
            let mut s = sender.clone();
            let errors = Arc::clone(&errors);
            bench_tasks.push(tokio::spawn(async move {
                let mut lats = Vec::with_capacity(REQS_PER_WORKER);
                for _ in 0..REQS_PER_WORKER {
                    let t0 = Instant::now();
                    let req = Request::builder()
                        .version(Version::HTTP_2)
                        .uri("http://bench.local/api/v1/bench")
                        .body(Empty::<Bytes>::new())
                        .unwrap();
                    match s.send_request(req).await {
                        Ok(resp) if resp.status() == StatusCode::OK => {
                            if resp.into_body().collect().await.is_ok() {
                                lats.push(t0.elapsed().as_micros() as u64);
                            } else {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                lats
            }));
        }
    }

    let mut all_lats = Vec::with_capacity(TOTAL_REQS);
    for task in bench_tasks {
        all_lats.extend(task.await.unwrap());
    }
    let elapsed = started.elapsed();
    let err_count = errors.load(Ordering::Relaxed);

    all_lats.sort_unstable();
    let rps = (all_lats.len() as f64) / elapsed.as_secs_f64().max(1e-9);
    let p50_ms = percentile_us(&all_lats, 0.50) as f64 / 1000.0;
    let p95_ms = percentile_us(&all_lats, 0.95) as f64 / 1000.0;
    let p99_ms = percentile_us(&all_lats, 0.99) as f64 / 1000.0;
    let p999_ms = percentile_us(&all_lats, 0.999) as f64 / 1000.0;

    println!(
        "[PERF HTTP/2]   reqs={} concurrency={} elapsed={:.3}s rps={:.1} p50={:.3}ms p95={:.3}ms p99={:.3}ms p99.9={:.3}ms errors={}",
        all_lats.len(),
        TOTAL_WORKERS,
        elapsed.as_secs_f64(),
        rps,
        p50_ms,
        p95_ms,
        p99_ms,
        p999_ms,
        err_count
    );

    drop(senders);
    for ct in conn_tasks {
        ct.abort();
    }

    assert_eq!(err_count, 0, "HTTP/2 sustained benchmark must have 0 errors");
    assert_eq!(all_lats.len(), TOTAL_REQS);
    assert!(
        p99_ms < 100.0,
        "HTTP/2 p99 latency {p99_ms:.3}ms exceeded 100ms budget"
    );
    assert_eq!(replica.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}
