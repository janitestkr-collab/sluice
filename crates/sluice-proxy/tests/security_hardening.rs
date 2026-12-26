#![forbid(unsafe_code)]

//! Focused security regression tests for `sluice-proxy` covering SEC-01, SEC-02, SEC-03, and SEC-04.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use sluice_proxy::{
    BackendEndpoint, DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS, DEFAULT_H2_MAX_CONCURRENT_STREAMS,
    DEFAULT_H2_MAX_FRAME_SIZE, DEFAULT_H2_MAX_HEADER_LIST_SIZE,
    DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS, DEFAULT_H2_RESET_STREAM_DURATION,
    DEFAULT_H2C_PREFACE_TIMEOUT, DEFAULT_HTTP1_HEADER_READ_TIMEOUT, DEFAULT_HTTP1_MAX_HEADERS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_TLS_HANDSHAKE_TIMEOUT, DirectOverlayConfig,
    DirectOverlayConnector, ExactRevisionPolicy, H2ServerLimits, HoldGate, ProxyConfig,
    ProxyServerConfig, ReplicaState, RevisionPool, RouteResolution, RoutingSnapshot, RoutingTable,
    ServiceRoute, SloTracker, SluiceProxy, StickyAffinity, StickyMode, build_tls_acceptor,
    serve_tcp, serve_tcp_with_config, serve_tls_with_config, sign_exact_revision_token,
    validate_and_normalize_path, verify_exact_revision_token,
};

const RFC6455_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC6455_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn make_spec(name: &str, rule: MatchRule, protocol: UpstreamProtocol, slo: SloPolicy) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: rule,
        protocol,
        app_port: 8080,
        network_id: "net_sec".to_owned(),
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

async fn spawn_tagged_h1_backend(
    tag: &'static str,
    hits: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("x-backend", tag)
                                .body(Full::new(Bytes::from(format!("{tag}:{path}"))))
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
    (addr, handle)
}

async fn send_h1_get(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(http::header::HOST, host)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[test]
fn sec01_default_hardening_constants_match_security_baseline() {
    let cfg = ProxyServerConfig::default();
    assert_eq!(cfg.max_connections, DEFAULT_MAX_CONNECTIONS);
    assert_eq!(cfg.max_connections, 4096);
    assert_eq!(cfg.h2c_preface_timeout, DEFAULT_H2C_PREFACE_TIMEOUT);
    assert_eq!(cfg.h2c_preface_timeout, Duration::from_secs(5));
    assert_eq!(cfg.tls_handshake_timeout, DEFAULT_TLS_HANDSHAKE_TIMEOUT);
    assert_eq!(cfg.tls_handshake_timeout, Duration::from_secs(10));
    assert_eq!(
        cfg.http1_header_read_timeout,
        DEFAULT_HTTP1_HEADER_READ_TIMEOUT
    );
    assert_eq!(cfg.http1_header_read_timeout, Duration::from_secs(10));
    assert_eq!(cfg.http1_max_headers, DEFAULT_HTTP1_MAX_HEADERS);
    assert_eq!(cfg.http1_max_headers, 100);

    let h2 = cfg.h2_limits;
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
}

#[tokio::test]
async fn sec01_connection_semaphore_caps_concurrency_and_recovers_cleanly() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (be_addr, be_srv) = spawn_tagged_h1_backend("ok", Arc::clone(&hits)).await;
    let replica = ReplicaState::new(
        "mch_cap",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_cap".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "cap-svc",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![replica],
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
    let server = serve_tcp_with_config(
        listener,
        proxy,
        ProxyServerConfig {
            max_connections: 2,
            h2c_preface_timeout: Duration::from_secs(2),
            http1_header_read_timeout: Duration::from_secs(2),
            ..ProxyServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    // Saturate both connection permits with silent sockets.
    let s1 = TcpStream::connect(addr).await.unwrap();
    let s2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 3rd connection must be rejected immediately (closed by server) without hanging.
    let mut s3 = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_millis(500), s3.read(&mut buf))
        .await
        .expect("excess connection must be closed promptly");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF/reset for rejected connection, got {read_res:?}"
    );

    // Releasing one connection frees a permit; subsequent request succeeds.
    drop(s1);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let (status, body) = send_h1_get(addr, "cap.local", "/ping").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok:/ping");

    drop(s2);
    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec01_slowloris_preface_http1_header_timeout_and_max_headers() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (be_addr, be_srv) = spawn_tagged_h1_backend("ok", Arc::clone(&hits)).await;
    let replica = ReplicaState::new(
        "mch_slow",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_slow".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "slow-svc",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![replica],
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
    let server = serve_tcp_with_config(
        listener,
        proxy,
        ProxyServerConfig {
            h2c_preface_timeout: Duration::from_millis(80),
            http1_header_read_timeout: Duration::from_millis(80),
            http1_max_headers: 8,
            ..ProxyServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    // 1) 0-byte stall hits h2c preface sniff timeout and closes.
    let mut zero_byte = TcpStream::connect(addr).await.unwrap();
    let mut b = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_millis(500), zero_byte.read(&mut b))
        .await
        .expect("0-byte Slowloris must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // 2) Partial h2c preface ("PRI * ") stalls and times out.
    let mut partial_preface = TcpStream::connect(addr).await.unwrap();
    partial_preface.write_all(b"PRI * ").await.unwrap();
    let n = tokio::time::timeout(Duration::from_millis(500), partial_preface.read(&mut b))
        .await
        .expect("partial h2c preface must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // 3) Slowloris incomplete HTTP/1.1 headers hit header_read_timeout and close.
    let mut slow_h1 = TcpStream::connect(addr).await.unwrap();
    slow_h1
        .write_all(b"GET /slow HTTP/1.1\r\nHost: slow.local\r\n")
        .await
        .unwrap();
    let res = tokio::time::timeout(Duration::from_millis(500), slow_h1.read(&mut b))
        .await
        .expect("incomplete HTTP/1.1 headers must time out");
    assert!(matches!(res, Ok(0) | Err(_)));

    // 4) Exceeding http1_max_headers (8) is rejected with 431/400 and never reaches backend.
    let mut many_hdrs = TcpStream::connect(addr).await.unwrap();
    let mut raw_req = String::from("GET /flood HTTP/1.1\r\nHost: slow.local\r\n");
    for i in 0..16 {
        raw_req.push_str(&format!("X-Extra-{i}: value-{i}\r\n"));
    }
    raw_req.push_str("\r\n");
    many_hdrs.write_all(raw_req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 256];
    let read_n = tokio::time::timeout(Duration::from_millis(500), many_hdrs.read(&mut resp_buf))
        .await
        .expect("excess header request must terminate")
        .unwrap_or(0);
    let resp_str = String::from_utf8_lossy(&resp_buf[..read_n]);
    assert!(
        read_n == 0 || resp_str.starts_with("HTTP/1.1 4"),
        "expected rejection for >max_headers, got: {resp_str:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 5) Legitimate request still succeeds.
    let (status, body) = send_h1_get(addr, "slow.local", "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok:/ok");

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec01_tls_handshake_timeout_reaps_stalled_client() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (be_addr, be_srv) = spawn_tagged_h1_backend("tls", Arc::clone(&hits)).await;
    let replica = ReplicaState::new(
        "mch_tls_to",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_tls_to".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let acceptor = build_tls_acceptor(vec![cert_der.clone()], key_der).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "tls-to",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![replica],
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
    let server = serve_tls_with_config(
        listener,
        acceptor,
        proxy,
        ProxyServerConfig {
            max_connections: 2,
            tls_handshake_timeout: Duration::from_millis(80),
            ..ProxyServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    // Stalled plaintext socket on TLS listener times out promptly and releases its slot.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_millis(500), stalled.read(&mut buf))
        .await
        .expect("stalled TLS handshake must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // Valid TLS client succeeds immediately afterwards.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client_cfg =
        rustls::ClientConfig::builder_with_provider(sluice_proxy::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_stream = TlsConnector::from(Arc::new(client_cfg))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/hello")
        .header(http::header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec01_h2_limits_enforce_max_concurrent_streams_and_header_list_size() {
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let rel_rx = release_rx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let mut rel_rx = rel_rx.clone();
                    async move {
                        if req.uri().path() == "/hold" {
                            let _ = rel_rx.wait_for(|&open| open).await;
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_h2_lim",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_h2_lim".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "h2-lim",
        MatchRule::ListenPort { port },
        UpstreamProtocol::H2cGrpc,
        SloPolicy::default(),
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
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp_with_config(
        listener,
        proxy,
        ProxyServerConfig {
            h2_limits: H2ServerLimits {
                max_concurrent_streams: 2,
                max_header_list_size: 4096,
                ..H2ServerLimits::default()
            },
            ..ProxyServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    // 1) Hold 2 streams open -> client advertises peer max_concurrent_streams == 2 (3rd stream blocks or resets).
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(tcp).await.unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Wait briefly so initial server SETTINGS frame arrives on client.
    tokio::time::timeout(Duration::from_secs(1), async {
        while h2_client.current_max_send_streams() != 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("server must advertise max_concurrent_streams=2");

    let r1 = Request::builder().uri("http://h2.local/hold").body(()).unwrap();
    let r2 = Request::builder().uri("http://h2.local/hold").body(()).unwrap();
    let r3 = Request::builder().uri("http://h2.local/hold").body(()).unwrap();
    let (f1, _) = h2_client.send_request(r1, true).unwrap();
    let (f2, _) = h2_client.send_request(r2, true).unwrap();
    let (f3, _) = h2_client.send_request(r3, true).unwrap();

    // Wait until the 2 allowed streams reach the upstream replica; the 3rd stream must stay
    // gated by `max_concurrent_streams = 2` and NEVER enter the backend concurrently.
    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.in_flight() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        replica.in_flight(),
        2,
        "3rd concurrent H2 stream must not bypass max_concurrent_streams=2"
    );

    let _ = release_tx.send(true);
    assert_eq!(f1.await.unwrap().status(), StatusCode::OK);
    assert_eq!(f2.await.unwrap().status(), StatusCode::OK);
    assert_eq!(f3.await.unwrap().status(), StatusCode::OK);

    // 2) Oversized header block (> 4096 bytes) must be rejected by server max_header_list_size.
    let mut big_req = Request::builder().uri("http://h2.local/big");
    let big_val = "a".repeat(2048);
    big_req = big_req
        .header("x-pad-1", &big_val)
        .header("x-pad-2", &big_val)
        .header("x-pad-3", &big_val);
    let (big_fut, _) = h2_client.send_request(big_req.body(()).unwrap(), true).unwrap();
    let big_res = big_fut.await;
    assert!(
        big_res.is_err()
            || matches!(
                big_res,
                Ok(ref resp) if resp.status() == StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            ),
        "oversized H2 header block must be rejected with 431 or reset, got {big_res:?}"
    );

    drop(h2_client);
    h2_task.abort();
    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec01_upstream_response_header_timeout_returns_504_for_h1_and_h2() {
    // Blackhole backend accepts TCP and never writes any HTTP/1.1 or HTTP/2 response headers.
    let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    let blackhole_srv = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = blackhole.accept().await {
            held.push(stream);
        }
    });

    for proto in [UpstreamProtocol::Http1, UpstreamProtocol::H2cGrpc] {
        let replica = ReplicaState::new(
            format!("mch_bh_{proto:?}"),
            "v1",
            BackendEndpoint {
                addr: blackhole_addr,
                machine_id: format!("mch_bh_{proto:?}"),
                transport: TransportMode::DirectOverlay,
                protocol: proto,
            },
            ReplicaPhase::Healthy,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let spec = make_spec(
            "bh-504",
            MatchRule::ListenPort { port },
            proto,
            SloPolicy::default(),
        );
        let table = RoutingTable::new(RoutingSnapshot {
            generation: 1,
            services: vec![ServiceRoute {
                spec: spec.clone(),
                pools: vec![RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 100,
                    is_canary: false,
                    replicas: vec![replica],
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
        )
        .with_upstream_response_header_timeout(Duration::from_millis(60));
        let server = serve_tcp(listener, proxy).await.unwrap();
        let (status, _) = send_h1_get(server.local_addr(), "bh.local", "/hang").await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "protocol {proto:?} must return 504");
        server.shutdown(spec.drain).await.unwrap();
    }

    blackhole_srv.abort();
}

#[tokio::test]
async fn sec01_ws_active_cap_and_idle_timeout_enforce_bounds() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let on_up = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_up.await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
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
                            .header("sec-websocket-accept", RFC6455_ACCEPT)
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
        "mch_ws_cap",
        "v1",
        BackendEndpoint {
            addr: ws_addr,
            machine_id: "mch_ws_cap".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "ws-cap",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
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
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::with_config(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
        ProxyConfig {
            max_active_ws: 1,
            ws_idle_timeout: Duration::from_millis(120),
            ..ProxyConfig::default()
        },
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    let open_ws = || async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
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
            .header("sec-websocket-key", RFC6455_KEY)
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        sender.send_request(req).await.unwrap()
    };

    // 1st WS succeeds.
    let mut r1 = open_ws().await;
    assert_eq!(r1.status(), StatusCode::SWITCHING_PROTOCOLS);
    let up1 = hyper::upgrade::on(&mut r1).await.unwrap();
    let mut ws1 = TokioIo::new(up1);

    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.active_ws() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // 2nd concurrent WS must be rejected with 503 Retry-After: 1 because max_active_ws=1.
    let r2 = open_ws().await;
    assert_eq!(r2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r2.headers().get(http::header::RETRY_AFTER).unwrap(), "1");

    // Stay silent on ws1 -> idle timeout (120ms) reaps tunnel and releases active_ws + permit!
    let mut buf = [0u8; 16];
    let eof = tokio::time::timeout(Duration::from_millis(600), ws1.read(&mut buf))
        .await
        .expect("idle WS tunnel must close after ws_idle_timeout");
    assert!(matches!(eof, Ok(0) | Err(_)));
    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.active_ws() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // 3rd WS succeeds now that idle tunnel #1 was reaped, and stays alive while active.
    let mut r3 = open_ws().await;
    assert_eq!(r3.status(), StatusCode::SWITCHING_PROTOCOLS);
    let up3 = hyper::upgrade::on(&mut r3).await.unwrap();
    let mut ws3 = TokioIo::new(up3);
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(45)).await;
        ws3.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        ws3.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
    }
    drop(ws3);

    server.shutdown(spec.drain).await.unwrap();
    ws_srv.abort();
}

#[tokio::test]
async fn sec02_client_aborted_streams_never_sabotage_healthy_canary() {
    // Healthy v1 primary and healthy (slightly slow / streaming) v2 canary.
    let v1_hits = Arc::new(AtomicUsize::new(0));
    let (v1_addr, v1_srv) = spawn_tagged_h1_backend("v1", v1_hits).await;

    let v2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v2_addr = v2_listener.local_addr().unwrap();
    let v2_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = v2_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    if req.uri().path() == "/slow-headers" {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(BoxBody::new(
                                    Full::new(Bytes::from_static(b"v2-ok"))
                                        .map_err(|n| match n {}),
                                ))
                                .unwrap(),
                        );
                    }
                    if req.uri().path() == "/stream" {
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                        tokio::spawn(async move {
                            for i in 0..5 {
                                if tx
                                    .send(Ok(Frame::data(Bytes::from(format!("chunk-{i}")))))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        });
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(BoxBody::new(StreamBody::new(ReceiverStream::new(rx))))
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(BoxBody::new(
                            Full::new(Bytes::from_static(b"v2-fast")).map_err(|n| match n {}),
                        ))
                        .unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy_listener.local_addr().unwrap().port();
    let slo = SloPolicy {
        window_s: 10,
        min_samples: 4,
        max_5xx_ratio: 0.02,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };
    let spec = make_spec(
        "canary-sabotage",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        slo,
    );
    let canary_slo = SloTracker::new(slo);
    let v1 = ReplicaState::new(
        "mch_s_v1",
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: "mch_s_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_s_v2",
        "v2-canary",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_s_v2".to_owned(),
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
                    replicas: vec![v1],
                    slo: SloTracker::new(slo),
                },
                RevisionPool {
                    revision_id: "v2-canary".to_owned(),
                    weight: 100,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: Arc::clone(&canary_slo),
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
    let addr = server.local_addr();

    // Attack 1: 12 client-aborted pre-header requests over HTTP/1.1.
    for _ in 0..12 {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/slow-headers")
            .header(http::header::HOST, "canary.local")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(20), sender.send_request(req)).await;
        drop(sender);
        conn_task.abort();
    }

    // Attack 2: 12 client-aborted mid-body requests on streaming 200 OK responses.
    for _ in 0..12 {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/stream")
            .header(http::header::HOST, "canary.local")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.frame().await;
        drop(resp);
        drop(sender);
        conn_task.abort();
    }

    // Attack 3: 10 HTTP/2 RST_STREAM pre-header resets.
    let h2_tcp = TcpStream::connect(addr).await.unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(h2_tcp).await.unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    for _ in 0..10 {
        let req = Request::builder()
            .uri("http://canary.local/slow-headers")
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = h2_client.send_request(req, false).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        send_stream.send_reset(h2::Reason::CANCEL);
        drop(resp_fut);
    }
    drop(h2_client);
    h2_task.abort();

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Zero SLO errors recorded, zero canary rollback triggered!
    assert_eq!(canary_slo.snapshot().err_5xx, 0);
    assert!(!canary_slo.is_tripped());
    assert!(slo_rx.try_recv().is_err());
    assert_eq!(v2.phase(), ReplicaPhase::Healthy);

    let (status, body) = send_h1_get(addr, "canary.local", "/ok").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "v2-fast");

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

#[test]
fn sec02_exact_revision_gating_rejects_untrusted_forged_and_cross_service_tokens() {
    let ep = |id: &str, port: u16| BackendEndpoint {
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        machine_id: id.to_owned(),
        transport: TransportMode::DirectOverlay,
        protocol: UpstreamProtocol::Http1,
    };
    let v1 = ReplicaState::new("mch_1", "v1", ep("mch_1", 9501), ReplicaPhase::Healthy);
    let v2 = ReplicaState::new("mch_2", "v2-canary", ep("mch_2", 9502), ReplicaPhase::Healthy);
    let spec = make_spec(
        "payments",
        MatchRule::PathPrefix {
            prefix: "/".to_owned(),
        },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec,
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 90,
                    is_canary: false,
                    replicas: vec![v1],
                    slo: SloTracker::new(SloPolicy::default()),
                },
                RevisionPool {
                    revision_id: "v2-canary".to_owned(),
                    weight: 10,
                    is_canary: true,
                    replicas: vec![v2],
                    slo: SloTracker::new(SloPolicy::default()),
                },
            ],
            sticky: Some(StickyAffinity {
                header_name: "x-sluice-revision".to_owned(),
                mode: StickyMode::ExactRevision,
            }),
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });

    // Reject weak (<32 byte) HMAC secrets.
    assert!(ExactRevisionPolicy::hmac_sha256(b"too-short".to_vec()).is_err());

    let uri: Uri = "/pay".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-sluice-revision"),
        HeaderValue::from_static("v2-canary"),
    );

    // 1) Default Disabled policy ignores raw untrusted header (cannot pin 100% to canary).
    let mut canary_hits = 0usize;
    for _ in 0..100 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected");
        };
        if dec.revision_id == "v2-canary" {
            canary_hits += 1;
        }
    }
    assert_eq!(canary_hits, 10, "raw header must not bypass 90/10 split");

    // 2) HMAC-SHA256 policy rejects unsigned, forged, tampered, and cross-service tokens.
    let secret = b"super-secret-32-byte-hmac-key!!!".to_vec();
    table.set_exact_revision_policy(ExactRevisionPolicy::hmac_sha256(secret.clone()).unwrap());
    assert!(format!("{:?}", table.exact_revision_policy()).contains("REDACTED"));

    let valid_token = sign_exact_revision_token(&secret, "payments", "v2-canary");
    let other_service_token = sign_exact_revision_token(&secret, "other-svc", "v2-canary");
    let mut tampered = valid_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });

    assert_eq!(
        verify_exact_revision_token(&secret, "payments", &valid_token),
        Some("v2-canary")
    );
    assert_eq!(verify_exact_revision_token(&secret, "payments", &other_service_token), None);
    assert_eq!(verify_exact_revision_token(&secret, "payments", &tampered), None);
    assert_eq!(verify_exact_revision_token(&secret, "payments", "v2-canary"), None);

    for bad in ["v2-canary", &other_service_token, &tampered] {
        headers.insert(
            HeaderName::from_static("x-sluice-revision"),
            HeaderValue::from_str(bad).unwrap(),
        );
        let mut hits = 0usize;
        for _ in 0..50 {
            let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
                panic!("expected selected");
            };
            if dec.revision_id == "v2-canary" {
                hits += 1;
            }
        }
        assert!(hits < 50, "forged/cross-service token {bad} must not pin 100%");
    }

    // 3) Valid signed token pins 100% to v2-canary.
    headers.insert(
        HeaderName::from_static("x-sluice-revision"),
        HeaderValue::from_str(&valid_token).unwrap(),
    );
    for _ in 0..25 {
        let RouteResolution::Selected(dec) = table.resolve(8080, &uri, &headers) else {
            panic!("expected selected");
        };
        assert_eq!(dec.revision_id, "v2-canary");
    }
}

#[tokio::test]
async fn sec03_path_traversal_rejected_and_unreserved_encoding_normalized_before_routing() {
    // Unit-level verification of validate_and_normalize_path.
    assert_eq!(validate_and_normalize_path("/api/v1/items").unwrap(), "/api/v1/items");
    assert_eq!(validate_and_normalize_path("/%61dmin/panel").unwrap(), "/admin/panel");
    assert_eq!(validate_and_normalize_path("/files/a%20b.txt").unwrap(), "/files/a%20b.txt");
    for bad in [
        "/public/../admin",
        "/public/%2e%2e/admin",
        "/public/%2E%2E/admin",
        "/public/.%2e/admin",
        "/public/%2e/admin",
        "/public/./admin",
        "/public/%2fadmin",
        "/public/%2Fadmin",
        "//admin",
        "/public//admin",
        "/public\\admin",
        "/public/%5cadmin",
        "/public/..;/admin",
        "/public/%00admin",
        "/public/%zz",
    ] {
        assert!(
            validate_and_normalize_path(bad).is_err(),
            "expected traversal/smuggling path {bad:?} to be rejected"
        );
    }

    let admin_hits = Arc::new(AtomicUsize::new(0));
    let public_hits = Arc::new(AtomicUsize::new(0));
    let (admin_addr, admin_srv) = spawn_tagged_h1_backend("admin", Arc::clone(&admin_hits)).await;
    let (public_addr, public_srv) = spawn_tagged_h1_backend("public", Arc::clone(&public_hits)).await;

    let admin_rep = ReplicaState::new(
        "mch_admin",
        "v1",
        BackendEndpoint {
            addr: admin_addr,
            machine_id: "mch_admin".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let public_rep = ReplicaState::new(
        "mch_public",
        "v1",
        BackendEndpoint {
            addr: public_addr,
            machine_id: "mch_public".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_spec = make_spec(
        "admin-svc",
        MatchRule::PathPrefix {
            prefix: "/admin".to_owned(),
        },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let public_spec = make_spec(
        "public-svc",
        MatchRule::PathPrefix {
            prefix: "/".to_owned(),
        },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![
            ServiceRoute {
                spec: admin_spec.clone(),
                pools: vec![RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 100,
                    is_canary: false,
                    replicas: vec![admin_rep],
                    slo: SloTracker::new(SloPolicy::default()),
                }],
                sticky: None,
                hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
            },
            ServiceRoute {
                spec: public_spec,
                pools: vec![RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 100,
                    is_canary: false,
                    replicas: vec![public_rep],
                    slo: SloTracker::new(SloPolicy::default()),
                }],
                sticky: None,
                hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
            },
        ],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    // Traversal attempts must return 400 Bad Request and NEVER hit either backend.
    for path in [
        "/public/../admin",
        "/public/%2e%2e/admin",
        "/public/%2fadmin",
        "//admin",
        "/public//admin",
        "/public/..;/admin",
    ] {
        let (status, _) = send_h1_get(addr, "app.local", path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "path {path} must return 400");
    }
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);
    assert_eq!(public_hits.load(Ordering::SeqCst), 0);

    // Percent-encoded unreserved path `/%61dmin/keys` normalizes to `/admin/keys` BEFORE routing
    // AND forwarding, hitting the `admin` service rather than falling through to `/`!
    let (status, body) = send_h1_get(addr, "app.local", "/%61dmin/keys").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin:/admin/keys");
    assert_eq!(admin_hits.load(Ordering::SeqCst), 1);
    assert_eq!(public_hits.load(Ordering::SeqCst), 0);

    server.shutdown(admin_spec.drain).await.unwrap();
    admin_srv.abort();
    public_srv.abort();
}

#[tokio::test]
async fn sec03_h2_authority_and_host_mismatch_rejected_with_400() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (be_addr, be_srv) = spawn_tagged_h1_backend("api", Arc::clone(&hits)).await;
    let replica = ReplicaState::new(
        "mch_h2_host",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_h2_host".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spec = make_spec(
        "api-svc",
        MatchRule::Host {
            host: "api.local".to_owned(),
        },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![replica],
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
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(tcp).await.unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 1) Conflicting :authority and Host -> 400 Bad Request, zero backend hits.
    let mismatch_req = Request::builder()
        .version(Version::HTTP_2)
        .uri("http://api.local/data")
        .header(http::header::HOST, "evil.local")
        .body(())
        .unwrap();
    let (fut, _) = h2_client.send_request(mismatch_req, true).unwrap();
    let resp = fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2) Path traversal over HTTP/2 -> 400 Bad Request.
    let trav_req = Request::builder()
        .version(Version::HTTP_2)
        .uri("http://api.local/public/%2e%2e/admin")
        .body(())
        .unwrap();
    let (fut_t, _) = h2_client.send_request(trav_req, true).unwrap();
    assert_eq!(fut_t.await.unwrap().status(), StatusCode::BAD_REQUEST);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3) Matching :authority and Host (case-insensitive) -> 200 OK.
    let ok_req = Request::builder()
        .version(Version::HTTP_2)
        .uri("http://api.local/data")
        .header(http::header::HOST, "API.LOCAL")
        .body(())
        .unwrap();
    let (fut_ok, _) = h2_client.send_request(ok_req, true).unwrap();
    assert_eq!(fut_ok.await.unwrap().status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    drop(h2_client);
    h2_task.abort();
    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec03_dynamic_connection_header_cannot_strip_protected_end_to_end_headers() {
    let observed_headers = Arc::new(tokio::sync::Mutex::new(HeaderMap::new()));
    let obs_be = Arc::clone(&observed_headers);
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let obs = Arc::clone(&obs_be);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let obs = Arc::clone(&obs);
                    async move {
                        *obs.lock().await = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(body))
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
        "mch_hdrs",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_hdrs".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "hdr-svc",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
    );
    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![replica],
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
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/echo")
        .header(http::header::HOST, "hdr.local")
        .header(
            http::header::CONNECTION,
            "Authorization, Cookie, Host, Content-Length, X-Forwarded-For, X-Auth-User, X-Custom-Hop",
        )
        .header(http::header::AUTHORIZATION, "Bearer secret-token")
        .header(http::header::COOKIE, "sid=abc123")
        .header("x-forwarded-for", "203.0.113.10")
        .header("x-auth-user", "alice")
        .header("x-custom-hop", "should-be-stripped")
        .body(Full::new(Bytes::from_static(b"hello")))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "hello");

    let got = observed_headers.lock().await;
    assert_eq!(got.get(http::header::HOST).unwrap(), "hdr.local");
    assert_eq!(
        got.get(http::header::AUTHORIZATION).unwrap(),
        "Bearer secret-token"
    );
    assert_eq!(got.get(http::header::COOKIE).unwrap(), "sid=abc123");
    assert_eq!(got.get(http::header::CONTENT_LENGTH).unwrap(), "5");
    assert_eq!(got.get("x-forwarded-for").unwrap(), "203.0.113.10");
    assert_eq!(got.get("x-auth-user").unwrap(), "alice");
    assert!(
        got.get("x-custom-hop").is_none(),
        "non-protected hop header nominated in Connection must still be stripped"
    );
    assert!(got.get(http::header::CONNECTION).is_none());

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn sec03_upgrade_restricted_strictly_to_validated_rfc6455_websocket() {
    let backend_hits = Arc::new(AtomicUsize::new(0));
    let hits_be = Arc::clone(&backend_hits);
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = be_listener.accept().await {
            let hits = Arc::clone(&hits_be);
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if req.uri().path() == "/bad-accept" {
                            // Upstream returns 101 with wrong Sec-WebSocket-Accept!
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header(http::header::CONNECTION, "Upgrade")
                                    .header(http::header::UPGRADE, "websocket")
                                    .header("sec-websocket-accept", "INVALID_ACCEPT==")
                                    .body(Empty::<Bytes>::new())
                                    .unwrap(),
                            );
                        }
                        if req.uri().path() == "/missing-accept" {
                            return Ok(Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(http::header::CONNECTION, "Upgrade")
                                .header(http::header::UPGRADE, "websocket")
                                .body(Empty::<Bytes>::new())
                                .unwrap());
                        }
                        let on_up = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            if let Ok(upgraded) = on_up.await {
                                let mut io = TokioIo::new(upgraded);
                                let mut buf = [0u8; 32];
                                while let Ok(n) = io.read(&mut buf).await {
                                    if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                        Ok(Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .header("sec-websocket-accept", RFC6455_ACCEPT)
                            .body(Empty::<Bytes>::new())
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_up",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_up".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = make_spec(
        "up-svc",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
        SloPolicy::default(),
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
            hold_gate: HoldGate::new(16, Duration::from_secs(1), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let addr = server.local_addr();

    let send_raw = |req: Request<Empty<Bytes>>| async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        sender.send_request(req).await.unwrap()
    };

    // 1) Non-websocket protocols (h2c, custom TCP) must be rejected with 400 before hitting backend.
    for proto in ["h2c", "raw-tcp", "websocket, h2c"] {
        let req = Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, proto)
            .header("sec-websocket-key", RFC6455_KEY)
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(send_raw(req).await.status(), StatusCode::BAD_REQUEST);
    }

    // 2) Missing/invalid Sec-WebSocket-Key, wrong version, or non-GET method -> 400.
    let bad_reqs = vec![
        Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap(),
        Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", "not-16-bytes")
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap(),
        Request::builder()
            .uri("/ws")
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", RFC6455_KEY)
            .header("sec-websocket-version", "12")
            .body(Empty::<Bytes>::new())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/ws")
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", RFC6455_KEY)
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    ];
    for req in bad_reqs {
        assert_eq!(send_raw(req).await.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        backend_hits.load(Ordering::SeqCst),
        0,
        "invalid upgrade attempts must never reach backend"
    );

    // 3) Upstream 101 with missing or mismatched Sec-WebSocket-Accept -> 502 Bad Gateway, 0 active_ws.
    for path in ["/bad-accept", "/missing-accept"] {
        let req = Request::builder()
            .uri(path)
            .header(http::header::HOST, "up.local")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-key", RFC6455_KEY)
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(send_raw(req).await.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(replica.active_ws(), 0);
    }

    // 4) Valid RFC 6455 WebSocket upgrade succeeds with 101 and echoes bytes.
    let valid_req = Request::builder()
        .uri("/ws")
        .header(http::header::HOST, "up.local")
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-key", RFC6455_KEY)
        .header("sec-websocket-version", "13")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let mut ok_resp = send_raw(valid_req).await;
    assert_eq!(ok_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        ok_resp.headers().get("sec-websocket-accept").unwrap(),
        RFC6455_ACCEPT
    );
    let up = hyper::upgrade::on(&mut ok_resp).await.unwrap();
    let mut io = TokioIo::new(up);
    io.write_all(b"rfc6455").await.unwrap();
    let mut buf = [0u8; 7];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"rfc6455");
    drop(io);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}
