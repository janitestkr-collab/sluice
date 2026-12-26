use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version};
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
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use sluice_proxy::{
    BackendConnector, BackendEndpoint, CompositeConnector, ConnectFuture, DirectOverlayConfig,
    DirectOverlayConnector, DrainOutcome, HoldGate, InsideTunnelDialer, ProxyError, ReplicaState,
    RevisionPool, RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker, SluiceProxy,
    build_tls_acceptor, serve_h2_with_two_step_goaway, serve_tcp, serve_tls,
};

fn base_spec(name: &str, rule: MatchRule, protocol: UpstreamProtocol) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: rule,
        protocol,
        app_port: 8080,
        network_id: "net_local".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/healthz".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 250,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 3_000,
            h2_goaway_grace_ms: 50,
        },
        scale: ScalePolicy::default(),
        canary_slo: SloPolicy {
            window_s: 10,
            min_samples: 10,
            max_5xx_ratio: 0.10,
            max_p99_ms: 2_000,
            auto_rollback: true,
        },
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

struct MockTunnelDialer {
    target_addr: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl InsideTunnelDialer for MockTunnelDialer {
    fn open_tunnel<'a>(&'a self, _machine_id: &'a str, _port: u16) -> ConnectFuture<'a> {
        let addr = self.target_addr;
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let stream = TcpStream::connect(addr).await.map_err(ProxyError::Connect)?;
            Ok(Box::pin(stream) as sluice_proxy::BoxedIo)
        })
    }
}

#[tokio::test]
async fn direct_overlay_binds_source_ip_and_composite_routes_inside_tunnel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut peer_ips = Vec::new();
        for _ in 0..3 {
            let (mut sock, peer) = listener.accept().await.unwrap();
            peer_ips.push(peer.ip());
            sock.write_all(b"pong").await.unwrap();
        }
        peer_ips
    });

    // 1) DirectOverlayConnector with explicit source_ip = 127.0.0.1 and default 10s H2 keepalive.
    let default_cfg = DirectOverlayConfig::default();
    assert_eq!(default_cfg.h2_keepalive_interval, Duration::from_secs(10));
    assert!(default_cfg.h2_keepalive_while_idle);
    let direct = DirectOverlayConnector::new(DirectOverlayConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ..default_cfg
    });
    let ep_direct = BackendEndpoint {
        addr: target_addr,
        machine_id: "mch_direct".to_owned(),
        transport: TransportMode::DirectOverlay,
        protocol: UpstreamProtocol::Http1,
    };
    let mut io = direct.connect(&ep_direct).await.unwrap();
    let mut buf = [0u8; 4];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");

    // 2) CompositeConnector dispatches TransportMode::InsideTunnel to hook.
    let tunnel_calls = Arc::new(AtomicUsize::new(0));
    let composite = CompositeConnector::new(
        direct.clone(),
        Some(Arc::new(MockTunnelDialer {
            target_addr,
            calls: Arc::clone(&tunnel_calls),
        })),
        true,
    );
    let ep_tunnel = BackendEndpoint {
        addr: target_addr,
        machine_id: "mch_tunnel".to_owned(),
        transport: TransportMode::InsideTunnel,
        protocol: UpstreamProtocol::Http1,
    };
    let mut io2 = composite.connect(&ep_tunnel).await.unwrap();
    io2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    assert_eq!(tunnel_calls.load(Ordering::SeqCst), 1);

    // 3) CompositeConnector falls back to InsideTunnel if DirectOverlay fails.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let ep_fallback = BackendEndpoint {
        addr: dead_addr,
        machine_id: "mch_fallback".to_owned(),
        transport: TransportMode::DirectOverlay,
        protocol: UpstreamProtocol::Http1,
    };
    let mut io3 = composite.connect(&ep_fallback).await.unwrap();
    io3.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    assert_eq!(tunnel_calls.load(Ordering::SeqCst), 2);

    let peers = server_task.await.unwrap();
    assert!(peers.iter().all(|ip| *ip == IpAddr::V4(Ipv4Addr::LOCALHOST)));
}

#[tokio::test]
async fn h2_two_step_goaway_completes_inflight_stream_with_zero_resets() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let release = Arc::new(Notify::new());
    let release_srv = Arc::clone(&release);
    let accepted = Arc::new(Notify::new());
    let accepted_srv = Arc::clone(&accepted);

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        serve_h2_with_two_step_goaway(
            tcp,
            DrainPolicy {
                drain_timeout_ms: 3_000,
                h2_goaway_grace_ms: 40,
            },
            shutdown_rx,
            move |_req, mut respond| {
                let rel = Arc::clone(&release_srv);
                let acc = Arc::clone(&accepted_srv);
                async move {
                    acc.notify_one();
                    rel.notified().await;
                    let resp = Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from_static(b"drained-ok"), true)
                        .unwrap();
                }
            },
        )
        .await
        .unwrap()
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, h2_conn) = h2::client::handshake(tcp).await.unwrap();
    let conn_task = tokio::spawn(h2_conn);

    let req = Request::builder()
        .uri("http://localhost/slow")
        .body(())
        .unwrap();
    let (resp_fut, _) = client.send_request(req, true).unwrap();

    // Wait until server accepted the stream, then trigger RFC 9113 §6.8 two-step GOAWAY.
    tokio::time::timeout(Duration::from_secs(2), accepted.notified())
        .await
        .expect("server must accept stream");
    shutdown_tx.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Release the slow stream; it must complete with 200 OK and intact body.
    release.notify_one();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let chunk = body.data().await.unwrap().unwrap();
    assert_eq!(chunk, Bytes::from_static(b"drained-ok"));

    drop(client);
    let report = srv.await.unwrap();
    assert_eq!(report.accepted_streams, 1);
    assert!(report.graceful_triggered);
    assert!(!report.timed_out);
    let _ = conn_task.await.unwrap();
}

async fn spawn_http1_backend(
    tag: &'static str,
    delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/slow" {
                        tokio::time::sleep(delay).await;
                    }
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("x-backend", tag)
                            .body(Full::new(Bytes::from(format!("hello-{tag}"))))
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

#[tokio::test]
async fn end_to_end_http1_hitless_cutover_drains_v1_with_zero_drops() {
    let (v1_addr, v1_srv) = spawn_http1_backend("v1", Duration::from_millis(120)).await;
    let (v2_addr, v2_srv) = spawn_http1_backend("v2", Duration::from_millis(5)).await;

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
        "mch_v2",
        "v2",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_v2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let spec = base_spec(
        "web",
        MatchRule::ListenPort { port: proxy_port },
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
                replicas: vec![Arc::clone(&v1)],
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(2), None),
        }],
    });

    let proxy = SluiceProxy::new(
        Arc::clone(&table),
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy.clone()).await.unwrap();
    let proxy_addr = server.local_addr();

    // Start 4 slow requests against v1.
    let mut slow_tasks = Vec::new();
    for _ in 0..4 {
        slow_tasks.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .uri("/slow")
                .header(http::header::HOST, "web.local")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, body)
        }));
    }

    // Wait until slow requests are actively in flight on v1.
    tokio::time::timeout(Duration::from_secs(1), async {
        while v1.in_flight() < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Execute hitless cutover to v2 while v1 requests are mid-flight.
    let cutover = tokio::spawn({
        let p = proxy.clone();
        let v2_clone = Arc::clone(&v2);
        async move {
            p.cutover_service("web", "v2".to_owned(), vec![v2_clone], spec.drain)
                .await
                .unwrap()
        }
    });

    // Immediately fire new requests -> must land on v2!
    tokio::time::sleep(Duration::from_millis(15)).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/fast")
        .header(http::header::HOST, "web.local")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "hello-v2");

    // All 4 slow v1 requests must finish cleanly with 200 OK.
    for task in slow_tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "hello-v1");
    }

    // Cutover report confirms v1 drained cleanly to Quiesced with 0 leaks.
    let report = cutover.await.unwrap();
    assert_eq!(report.new_revision, "v2");
    assert!(report.swap_elapsed < Duration::from_millis(5));
    assert!(matches!(
        report.drained_replicas.as_slice(),
        [(id, DrainOutcome::Drained { .. })] if id == "mch_v1"
    ));
    assert_eq!(v1.phase(), ReplicaPhase::Quiesced);
    assert_eq!(v1.in_flight(), 0);
    assert_eq!(v2.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

async fn spawn_grpc_h2c_backend(
    tag: &'static str,
    fault_mode: Arc<AtomicBool>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let fault = Arc::clone(&fault_mode);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let fault = Arc::clone(&fault);
                    async move {
                        let req_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let fail = fault.load(Ordering::Acquire);
                        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                        tokio::spawn(async move {
                            let payload = format!("{tag}:{}", String::from_utf8_lossy(&req_bytes));
                            let _ = tx.send(Ok(Frame::data(Bytes::from(payload)))).await;
                            let mut trailers = HeaderMap::new();
                            if fail {
                                trailers.insert("grpc-status", HeaderValue::from_static("13"));
                                trailers.insert("grpc-message", HeaderValue::from_static("injected"));
                            } else {
                                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                                trailers.insert("x-trailer-tag", HeaderValue::from_static(tag));
                            }
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        let body = BoxBody::new(StreamBody::new(ReceiverStream::new(rx)));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(body)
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

#[tokio::test]
async fn end_to_end_grpc_h2c_preserves_trailers_and_auto_rollbacks_canary_on_slo_trip() {
    let v1_fault = Arc::new(AtomicBool::new(false));
    let v2_fault = Arc::new(AtomicBool::new(true)); // canary emits grpc-status: 13
    let (v1_addr, v1_srv) = spawn_grpc_h2c_backend("v1", v1_fault).await;
    let (v2_addr, v2_srv) = spawn_grpc_h2c_backend("v2", v2_fault).await;

    let v1 = ReplicaState::new(
        "mch_grpc_v1",
        "v1",
        BackendEndpoint {
            addr: v1_addr,
            machine_id: "mch_grpc_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        "mch_grpc_v2",
        "v2",
        BackendEndpoint {
            addr: v2_addr,
            machine_id: "mch_grpc_v2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::H2cGrpc,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let mut spec = base_spec(
        "grpc-svc",
        MatchRule::ListenPort { port: proxy_port },
        UpstreamProtocol::H2cGrpc,
    );
    spec.canary_slo = SloPolicy {
        window_s: 10,
        min_samples: 6,
        max_5xx_ratio: 0.10,
        max_p99_ms: 5_000,
        auto_rollback: true,
    };

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 50,
                    is_canary: false,
                    replicas: vec![Arc::clone(&v1)],
                    slo: SloTracker::new(spec.canary_slo),
                },
                RevisionPool {
                    revision_id: "v2".to_owned(),
                    weight: 50,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: SloTracker::new(spec.canary_slo),
                },
            ],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(2), None),
        }],
    });

    let proxy = SluiceProxy::new(
        Arc::clone(&table),
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let mut slo_rx = proxy.subscribe_slo_events();
    let server = serve_tcp(listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut h2_sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send 16 gRPC calls (8 hit v1 OK, 8 hit faulty v2 -> trips at 6 samples on v2!).
    let mut saw_v1_trailer = false;
    let mut saw_v2_grpc_err = false;
    for i in 0..16 {
        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.local/sluice.probe.Probe/Status")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(Bytes::from(format!("req-{i}"))))
            .unwrap();
        let resp = h2_sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let collected = resp.into_body().collect().await.unwrap();
        let trailers = collected.trailers().expect("gRPC trailers must be preserved");
        let status = trailers.get("grpc-status").unwrap().to_str().unwrap();
        if status == "0" {
            assert_eq!(trailers.get("x-trailer-tag").unwrap(), "v1");
            saw_v1_trailer = true;
        } else {
            assert_eq!(status, "13");
            saw_v2_grpc_err = true;
        }
    }
    assert!(saw_v1_trailer);
    assert!(saw_v2_grpc_err);

    // SLO trip event must fire and roll canary v2 back to v1!
    let trip = tokio::time::timeout(Duration::from_secs(2), slo_rx.recv())
        .await
        .expect("SLO rollback event must be emitted")
        .unwrap();
    assert_eq!(trip.service, "grpc-svc");
    assert_eq!(trip.canary_revision, "v2");
    assert_eq!(trip.fallback_revision, "v1");

    // Subsequent gRPC calls go 100% to healthy v1!
    for i in 0..8 {
        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("http://grpc.local/sluice.probe.Probe/Status")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(Bytes::from(format!("post-{i}"))))
            .unwrap();
        let resp = h2_sender.send_request(req).await.unwrap();
        let collected = resp.into_body().collect().await.unwrap();
        let trailers = collected.trailers().unwrap();
        assert_eq!(trailers.get("grpc-status").unwrap(), "0");
        assert_eq!(trailers.get("x-trailer-tag").unwrap(), "v1");
    }

    // Canary v2 drains cleanly with 0 leaked StreamGuards.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !v2.is_drained() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(v1.in_flight(), 0);
    assert_eq!(v2.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    v1_srv.abort();
    v2_srv.abort();
}

#[tokio::test]
async fn end_to_end_tls_alpn_h2_and_http1_proxying() {
    let (be_addr, be_srv) = spawn_http1_backend("tls-be", Duration::ZERO).await;
    let replica = ReplicaState::new(
        "mch_tls",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_tls".to_owned(),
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
    let spec = base_spec(
        "tls-svc",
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
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(2), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tls(listener, acceptor, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client_cfg =
        rustls::ClientConfig::builder_with_provider(sluice_proxy::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls_connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls_stream = tls_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut h2_sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://localhost/hello")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = h2_sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "hello-tls-be"
    );
    assert_eq!(replica.in_flight(), 0);

    // Also verify ALPN http/1.1 negotiation on the same TLS listener.
    let mut h1_roots = rustls::RootCertStore::empty();
    h1_roots.add(cert.cert.der().clone()).unwrap();
    let mut h1_cfg =
        rustls::ClientConfig::builder_with_provider(sluice_proxy::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(h1_roots)
            .with_no_client_auth();
    h1_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_tls = TlsConnector::from(Arc::new(h1_cfg))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(proxy_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h1_tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let (mut h1_sender, h1_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(h1_tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let h1_req = Request::builder()
        .uri("/hello-h1")
        .header(http::header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let h1_resp = h1_sender.send_request(h1_req).await.unwrap();
    assert_eq!(h1_resp.status(), StatusCode::OK);
    assert_eq!(
        h1_resp.into_body().collect().await.unwrap().to_bytes(),
        "hello-tls-be"
    );
    assert_eq!(replica.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn end_to_end_sse_and_websocket_upgrade_guard_lifecycle() {
    // Backend supporting both `/sse` and `/ws` HTTP 101 upgrades.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = listener.local_addr().unwrap();
    let be_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    if req.uri().path() == "/sse" {
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            for n in 0..20 {
                                if tx
                                    .send(Ok(Frame::data(Bytes::from(format!("data: ev-{n}\n\n")))))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        });
                        let body = BoxBody::new(StreamBody::new(ReceiverStream::new(rx)));
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .header("cache-control", "no-cache")
                                .body(body)
                                .unwrap(),
                        );
                    }

                    if req.uri().path() == "/ws" {
                        let on_upgrade = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            if let Ok(upgraded) = on_upgrade.await {
                                let mut io = TokioIo::new(upgraded);
                                let mut buf = [0u8; 64];
                                while let Ok(n) = io.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    if io.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                        return Ok(Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                            .body(BoxBody::new(Empty::<Bytes>::new().map_err(|n| match n {})))
                            .unwrap());
                    }

                    Ok(Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(BoxBody::new(Empty::<Bytes>::new().map_err(|n| match n {})))
                        .unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let replica = ReplicaState::new(
        "mch_stream",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_stream".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let spec = base_spec(
        "stream-svc",
        MatchRule::ListenPort { port: proxy_port },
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
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: HoldGate::new(32, Duration::from_secs(2), None),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(proxy_listener, proxy.clone()).await.unwrap();
    let proxy_addr = server.local_addr();

    // 1) SSE stream: read 2 events, then abruptly drop client -> in_flight returns to 0!
    {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let conn_handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/sse")
            .header(http::header::HOST, "stream.local")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("content-type").unwrap(), "text/event-stream");
        let ev1 = resp.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(String::from_utf8_lossy(&ev1).contains("data: ev-0"));
        assert_eq!(replica.in_flight(), 1);
        drop(resp);
        drop(sender);
        conn_handle.abort();
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.in_flight() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SSE abrupt client cancel must release StreamGuard");

    // 2) WebSocket 101 upgrade: bidirectional tunnel holds active_ws == 1 and blocks drain!
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let req = Request::builder()
        .uri("/ws")
        .header(http::header::HOST, "stream.local")
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let mut resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(&mut resp).await.unwrap();
    let mut ws_io = TokioIo::new(upgraded);

    tokio::time::timeout(Duration::from_secs(1), async {
        while replica.active_ws() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Begin draining while WS is open: drain must stay blocked while WS echoes frames!
    let drain_task = tokio::spawn({
        let p = proxy.clone();
        let r = Arc::clone(&replica);
        async move { p.drain_replica(&r, spec.drain).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(replica.phase(), ReplicaPhase::Draining);
    assert!(!drain_task.is_finished());

    ws_io.write_all(b"ws-frame-1").await.unwrap();
    let mut echo = [0u8; 10];
    ws_io.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ws-frame-1");

    // Close WS -> active_ws drops to 0 -> drain finishes to Quiesced!
    ws_io.shutdown().await.unwrap();
    drop(ws_io);
    let outcome = drain_task.await.unwrap();
    assert!(matches!(outcome, DrainOutcome::Drained { .. }));
    assert_eq!(replica.active_ws(), 0);
    assert_eq!(replica.in_flight(), 0);
    assert_eq!(replica.phase(), ReplicaPhase::Quiesced);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}

#[tokio::test]
async fn end_to_end_hold_gate_coalesces_cold_requests_and_returns_503_retry_after_on_overflow() {
    let (be_addr, be_srv) = spawn_http1_backend("woken", Duration::ZERO).await;
    let replica = ReplicaState::new(
        "mch_cold",
        "v1",
        BackendEndpoint {
            addr: be_addr,
            machine_id: "mch_cold".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Hibernated,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let spec = base_spec(
        "cold-svc",
        MatchRule::ListenPort { port },
        UpstreamProtocol::Http1,
    );

    let wake_triggers = Arc::new(AtomicUsize::new(0));
    let gate_holder = Arc::new(std::sync::OnceLock::<Arc<HoldGate>>::new());
    let wake_counter = Arc::clone(&wake_triggers);
    let wake_replica = Arc::clone(&replica);
    let wake_gate = Arc::clone(&gate_holder);

    let hold_gate = HoldGate::new(
        10,
        Duration::from_secs(2),
        Some(Arc::new(move || {
            wake_counter.fetch_add(1, Ordering::SeqCst);
            let r = Arc::clone(&wake_replica);
            let g = Arc::clone(&wake_gate);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                r.set_phase(ReplicaPhase::Healthy);
                if let Some(gate) = g.get() {
                    gate.notify_ready();
                }
            });
        })),
    );
    gate_holder.set(Arc::clone(&hold_gate)).unwrap();

    let table = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: Arc::clone(&hold_gate),
        }],
    });
    let proxy = SluiceProxy::new(
        table,
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy).await.unwrap();
    let proxy_addr = server.local_addr();

    // Launch 15 concurrent requests against max_held_requests = 10.
    let mut tasks = Vec::new();
    for _ in 0..15 {
        tasks.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .uri("/wake")
                .header(http::header::HOST, "cold.local")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, retry_after, body)
        }));
    }

    let mut ok_count = 0usize;
    let mut overflow_503_count = 0usize;
    for t in tasks {
        let (status, retry_after, body) = t.await.unwrap();
        if status == StatusCode::OK {
            assert_eq!(body, "hello-woken");
            ok_count += 1;
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(retry_after.as_deref(), Some("1"));
            overflow_503_count += 1;
        }
    }

    assert_eq!(wake_triggers.load(Ordering::SeqCst), 1);
    assert_eq!(hold_gate.stats().wake_triggers, 1);
    assert!(ok_count >= 10, "expected >=10 woken 200 OK, got {ok_count}");
    assert!(
        overflow_503_count >= 1,
        "expected overflow 503 Retry-After: 1 responses, got {overflow_503_count}"
    );
    assert_eq!(ok_count + overflow_503_count, 15);
    assert_eq!(hold_gate.stats().held_count, 0);
    assert_eq!(replica.in_flight(), 0);

    server.shutdown(spec.drain).await.unwrap();
    be_srv.abort();
}
