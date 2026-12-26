use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request as AxumRequest, StatusCode, header};
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sluice_ctrl::{
    BurstRequest, CanaryRequest, CtrlError, CutoverBatchItem, CutoverBatchRequest, CutoverRequest,
    DeployRequest, InMemoryTelemetryProvider, InMemoryVirtaxBackend, LiveL7DrillProbe,
    MAX_BATCH_CUTOVER_ITEMS, MAX_CUTOVER_BATCH_BODY_BYTES, MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS,
    MAX_IN_FLIGHT_METRICS_REQUESTS, MAX_PROBE_RESPONSE_BODY_BYTES, MetricsRegistry, Orchestrator,
    OrchestratorConfig, OtlpAttrValue, OtlpConfig, OtlpExporter, OtlpSpan, OtlpSpanStatus,
    StateStore, TelemetryProvider, build_router, execute_l7_health_probe, now_unix_nanos,
    redact_url_for_log,
};
use sluice_demo_app::pb::echo::EchoMessage;
use sluice_demo_app::pb::echo::echo_client::EchoClient;
use sluice_demo_app::{DemoAppConfig, start_demo_app};
use sluice_proto::{
    CowSnapshot, DrainPolicy, DropsSnapshot, EgressPolicy, MatchRule, ProbeKind, ProbeSpec,
    ReceiptEventKind, ReplicaPhase, ScalePolicy, ServiceSpec, SloPolicy, TransportMode,
    UpstreamProtocol, VIRTAX_DROPS_SLOTS,
};
use sluice_proxy::{BackendEndpoint, ReplicaState, serve_tcp};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt as _;

fn http_spec(name: &str, host: &str, port: u16) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::Host {
            host: host.to_owned(),
        },
        protocol: UpstreamProtocol::Http1,
        app_port: port,
        network_id: "net_v08".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/health".to_owned(),
            },
            interval_ms: 100,
            timeout_ms: 1_000,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 5_000,
            h2_goaway_grace_ms: 150,
        },
        scale: ScalePolicy {
            min_replicas: 1,
            max_replicas: 6,
            target_concurrency: 8,
            disk_bank_size: 2,
            idle_hibernate_after_s: 300,
            max_held_requests: 1,
            hold_timeout_ms: 1_500,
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

fn grpc_spec(name: &str, host: &str, port: u16, health_service: &str) -> ServiceSpec {
    let mut spec = http_spec(name, host, port);
    spec.protocol = UpstreamProtocol::H2cGrpc;
    spec.health_probe = ProbeSpec {
        probe: ProbeKind::Grpc {
            service: health_service.to_owned(),
        },
        interval_ms: 50,
        timeout_ms: 1_000,
    };
    spec
}

async fn scrape_router_text(
    router: &axum::Router,
    uri: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = AxumRequest::builder().method(Method::GET).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(acc) = accept {
        builder = builder.header(header::ACCEPT, acc);
    }
    let req = builder.body(Body::empty()).unwrap();
    let res = router.clone().oneshot(req).await.expect("router oneshot");
    let status = res.status();
    let headers = res.headers().clone();
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&raw).into_owned())
}

async fn post_router_json(
    router: &axum::Router,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = AxumRequest::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = router.clone().oneshot(req).await.expect("router oneshot");
    let status = res.status();
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, parsed)
}

async fn spawn_http_status_backend(
    status: StatusCode,
    body_text: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from_static(body_text.as_bytes())))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn send_http_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> Result<(StatusCode, Option<String>, String), String> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("h1 handshake: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", host)
        .header("connection", "close")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let res = sender
        .send_request(req)
        .await
        .map_err(|e| format!("send: {e}"))?;
    let status = res.status();
    let rev = res
        .headers()
        .get("x-sluice-revision")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = res
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("body: {e}"))?
        .to_bytes();
    conn_task.abort();
    Ok((status, rev, String::from_utf8_lossy(&body).into_owned()))
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    frame
}

async fn read_ws_server_frame<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await.expect("ws frame header");
    let opcode = hdr[0] & 0x0f;
    let len_code = hdr[1] & 0x7f;
    let len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await.expect("ws len16");
            usize::from(u16::from_be_bytes(ext))
        }
        _ => panic!("unexpected 64-bit ws frame in test"),
    };
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .expect("ws frame payload");
    (opcode, payload)
}

async fn spawn_mock_otlp_collector() -> (
    SocketAddr,
    Arc<Mutex<Vec<(String, Value)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let received_srv = Arc::clone(&received);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let received_conn = Arc::clone(&received_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let received_req = Arc::clone(&received_conn);
                    async move {
                        let path = req.uri().path().to_owned();
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        if let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) {
                            received_req.lock().unwrap().push((path, parsed));
                        }
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{}"#)))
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

    (addr, received, handle)
}

#[tokio::test]
async fn prometheus_metrics_endpoint_exposes_all_live_counters_gauges_histograms_and_auth() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let mut slots = [0u64; VIRTAX_DROPS_SLOTS];
    slots[9] = 11; // egress
    slots[4] = 3; // spoofed
    let telemetry = Arc::new(InMemoryTelemetryProvider::new(
        Some(CowSnapshot {
            abi_version: 2,
            captured_at_ms: 1_798_200_000_000,
            in_memory_bytes: 256 * 1024 * 1024,
            put_away_bytes: 0,
            room_bytes: 4 * 1024 * 1024 * 1024,
            layers: 4,
            regions_total: 1,
            regions: vec![],
        }),
        Some(DropsSnapshot {
            captured_at_ms: 1_798_200_000_000,
            num_possible_cpus: 4,
            map_ids: vec![7],
            slots,
            by_reason: BTreeMap::from([("egress".to_owned(), 11), ("spoofed".to_owned(), 3)]),
        }),
    ));
    let orch = Orchestrator::new(
        backend.clone(),
        store,
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            ..OrchestratorConfig::default()
        },
    );

    let (ok_addr, ok_task) = spawn_http_status_backend(StatusCode::OK, "ok").await;
    let (err_addr, err_task) = spawn_http_status_backend(StatusCode::INTERNAL_SERVER_ERROR, "boom").await;

    let mut spec = http_spec("billing", "billing.internal", ok_addr.port());
    spec.scale.max_held_requests = 1;
    orch.upsert_service(spec).unwrap();

    // Deploy v1 with golden point capture + cutover, then burst 2 forks.
    let dep = orch
        .deploy_revision(
            "billing",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy billing v1");
    let primary_id = dep.machines[0].clone();

    orch.burst_scale_out(
        "billing",
        BurstRequest {
            count: Some(2),
            wait_ready_ms: None,
        },
    )
    .await
    .expect("burst billing");

    // Hold real in-flight stream & active WS guards on the primary replica so gauges are > 0.
    let primary_rep = orch.get_replica_state("billing", &primary_id).unwrap();
    let _stream_guard = primary_rep.try_acquire_stream().expect("acquire stream");
    let _ws_guard = primary_rep.try_acquire_ws().expect("acquire ws");

    // Register a hibernated service with HoldGate max_held_requests=1 to trigger real 503 overflow.
    let mut cold_spec = http_spec("cold-svc", "cold.internal", 8080);
    cold_spec.scale.max_held_requests = 1;
    cold_spec.scale.hold_timeout_ms = 200;
    orch.upsert_service(cold_spec).unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = serve_tcp(proxy_listener, orch.proxy().clone())
        .await
        .unwrap();
    let proxy_addr = proxy.local_addr();

    // Send 3 concurrent requests to cold-svc (no healthy replicas -> 1 held, 2 overflow 503).
    let (r1, r2, r3) = tokio::join!(
        send_http_get(proxy_addr, "cold.internal", "/a"),
        send_http_get(proxy_addr, "cold.internal", "/b"),
        send_http_get(proxy_addr, "cold.internal", "/c"),
    );
    assert!(
        [r1, r2, r3]
            .into_iter()
            .filter_map(Result::ok)
            .any(|(code, _, _)| code == StatusCode::SERVICE_UNAVAILABLE)
    );

    // Trip a real SLO auto-rollback on a canary service so sluice_slo_rollbacks_total == 1.
    let mut slo_spec = http_spec("slo-svc", "slo.internal", ok_addr.port());
    slo_spec.canary_slo.min_samples = 5;
    slo_spec.canary_slo.max_5xx_ratio = 0.20;
    orch.upsert_service(slo_spec).unwrap();
    let ok_rep = ReplicaState::new(
        "mch_slo_v1",
        "v1",
        BackendEndpoint {
            addr: ok_addr,
            machine_id: "mch_slo_v1".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    orch.attach_replica("slo-svc", "v1", "primary", ok_rep, None, None)
        .unwrap();
    let bad_rep = ReplicaState::new(
        "mch_slo_v2",
        "v2",
        BackendEndpoint {
            addr: err_addr,
            machine_id: "mch_slo_v2".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    orch.attach_replica("slo-svc", "v2", "canary", bad_rep, None, None)
        .unwrap();
    orch.set_canary(
        "slo-svc",
        CanaryRequest {
            revision: "v2".to_owned(),
            weight: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    for _ in 0..8 {
        let _ = send_http_get(proxy_addr, "slo.internal", "/work").await;
    }
    // Await background SLO rollback handler completion.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if orch.service_status("slo-svc").unwrap().canary_weight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("SLO auto-rollback must complete");

    let token = "metrics-secret";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    // Missing auth rejected with 401.
    let (unauth, _, _) = scrape_router_text(&router, "/metrics", None, None).await;
    assert_eq!(unauth, StatusCode::UNAUTHORIZED);

    // Valid Bearer auth returns Prometheus 0.0.4 exposition with every live metric.
    let (status, headers, body) = scrape_router_text(&router, "/metrics", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/plain"))
    );

    assert!(body.contains("sluice_cutovers_total 1\n"), "body:\n{body}");
    assert!(
        body.contains("sluice_cutover_dropped_streams_total 0\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_cutover_duration_seconds_count 1\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains(&format!(
            "sluice_in_flight_requests{{service=\"billing\",replica=\"{primary_id}\",revision=\"v1\"}} 1\n"
        )),
        "body:\n{body}"
    );
    assert!(
        body.contains(&format!(
            "sluice_active_ws{{service=\"billing\",replica=\"{primary_id}\"}} 1\n"
        )),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_hold_gate_queued{service=\"billing\"} 0\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_hold_gate_rejected_503_total{service=\"cold-svc\"} "),
        "body:\n{body}"
    );
    let cold_503: u64 = body
        .lines()
        .find_map(|l| l.strip_prefix("sluice_hold_gate_rejected_503_total{service=\"cold-svc\"} "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    assert!(cold_503 >= 1, "expected HoldGate overflow 503 >= 1, got {cold_503}");
    assert!(
        body.contains("sluice_slo_rollbacks_total{service=\"slo-svc\"} 1\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_burst_forks_total{service=\"billing\"} 2\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_cow_in_memory_bytes 268435456\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_virtax_drops_total{reason=\"egress\"} 11\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_virtax_drops_total{reason=\"spoofed\"} 3\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("sluice_points_retained{service=\"billing\"} 1\n"),
        "body:\n{body}"
    );

    // OpenMetrics 1.0 content negotiation strips `_total` from counter `# HELP`/`# TYPE` headers,
    // preserves `_total` on samples, and terminates with `# EOF`.
    let (om_status, om_headers, om_body) = scrape_router_text(
        &router,
        "/metrics",
        Some(token),
        Some("application/openmetrics-text; version=1.0.0"),
    )
    .await;
    assert_eq!(om_status, StatusCode::OK);
    assert!(
        om_headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/openmetrics-text"))
    );
    assert!(om_body.ends_with("# EOF\n"));
    assert!(
        om_body.contains("# HELP sluice_cutovers Total completed rolling service cutovers.\n# TYPE sluice_cutovers counter\nsluice_cutovers_total 1\n"),
        "OpenMetrics 1.0 counter header contract violated:\n{om_body}"
    );
    assert!(
        om_body.contains("# TYPE sluice_otlp_export_errors counter\nsluice_otlp_export_errors_total 0\n"),
        "OpenMetrics 1.0 OTLP export errors header missing:\n{om_body}"
    );
    assert!(
        body.contains("# TYPE sluice_cutovers_total counter\nsluice_cutovers_total 1\n"),
        "Prometheus 0.0.4 counter header missing:\n{body}"
    );
    assert!(
        body.contains("# TYPE sluice_otlp_export_errors_total counter\nsluice_otlp_export_errors_total 0\n"),
        "Prometheus 0.0.4 OTLP export errors counter missing:\n{body}"
    );
    assert!(!body.ends_with("# EOF\n"));
    let mut om_counter_bases = Vec::new();
    for line in om_body.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().unwrap_or("");
            let kind = parts.next().unwrap_or("");
            if kind == "counter" {
                assert!(
                    !name.ends_with("_total"),
                    "OpenMetrics 1.0 # TYPE counter must not end with _total: {line}"
                );
                om_counter_bases.push(name.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split_whitespace().next().unwrap_or("");
            assert!(
                !name.ends_with("_total"),
                "OpenMetrics 1.0 # HELP must not end with _total: {line}"
            );
        }
    }
    assert_eq!(
        om_counter_bases.len(),
        10,
        "expected all 10 counter families in OpenMetrics output: {om_counter_bases:?}"
    );

    // Verify stock Grafana dashboard JSON parses cleanly and references all core metrics.
    let dashboard_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/grafana-sluice-dashboard.json");
    let raw_dash = std::fs::read_to_string(&dashboard_path).expect("read grafana dashboard JSON");
    let dash: Value = serde_json::from_str(&raw_dash).expect("parse grafana dashboard JSON");
    assert_eq!(dash["uid"], json!("sluice-virtax-overview"));
    for metric in [
        "sluice_cutovers_total",
        "sluice_cutover_dropped_streams_total",
        "sluice_in_flight_requests",
        "sluice_active_ws",
        "sluice_hold_gate_queued",
        "sluice_hold_gate_rejected_503_total",
        "sluice_slo_rollbacks_total",
        "sluice_burst_forks_total",
        "sluice_cow_in_memory_bytes",
        "sluice_virtax_drops_total",
        "sluice_points_retained",
    ] {
        assert!(
            raw_dash.contains(metric),
            "Grafana dashboard missing metric {metric}"
        );
    }

    drop(_stream_guard);
    drop(_ws_guard);
    let _ = proxy.shutdown(DrainPolicy::default()).await;
    ok_task.abort();
    err_task.abort();
}

#[tokio::test]
async fn otlp_exporter_emits_v1_traces_spans_for_cutover_drill_burst_and_slo_rollback_non_blocking() {
    let (collector_addr, received, collector_task) = spawn_mock_otlp_collector().await;
    let collector_url = format!("http://{collector_addr}");

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(
        backend,
        store,
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            otlp_endpoint: Some(collector_url.clone()),
            otlp_flush_interval: Duration::from_millis(20),
            ..OrchestratorConfig::default()
        },
    );

    let (ok_addr, ok_task) = spawn_http_status_backend(StatusCode::OK, "ok").await;
    let (err_addr, err_task) =
        spawn_http_status_backend(StatusCode::INTERNAL_SERVER_ERROR, "err").await;

    let mut spec = http_spec("orders", "orders.internal", ok_addr.port());
    spec.canary_slo.min_samples = 5;
    spec.canary_slo.max_5xx_ratio = 0.20;
    orch.upsert_service(spec).unwrap();

    // 1. Deploy + capture golden Point (emits restore_drill + cutover spans).
    orch.deploy_revision(
        "orders",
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

    // 2. Burst fork (emits burst_fork span).
    orch.burst_scale_out(
        "orders",
        BurstRequest {
            count: Some(1),
            wait_ready_ms: None,
        },
    )
    .await
    .expect("burst");

    // 3. Trip SLO auto-rollback (emits slo_rollback span).
    let ok_rep = ReplicaState::new(
        "mch_orders_stable",
        "v1",
        BackendEndpoint {
            addr: ok_addr,
            machine_id: "mch_orders_stable".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    orch.attach_replica("orders", "v1", "primary", ok_rep, None, None)
        .unwrap();
    let bad_rep = ReplicaState::new(
        "mch_orders_canary",
        "v2-bad",
        BackendEndpoint {
            addr: err_addr,
            machine_id: "mch_orders_canary".to_owned(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Healthy,
    );
    orch.attach_replica("orders", "v2-bad", "canary", bad_rep, None, None)
        .unwrap();
    orch.set_canary(
        "orders",
        CanaryRequest {
            revision: "v2-bad".to_owned(),
            weight: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = serve_tcp(proxy_listener, orch.proxy().clone())
        .await
        .unwrap();
    for _ in 0..8 {
        let _ = send_http_get(proxy.local_addr(), "orders.internal", "/work").await;
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if orch.service_status("orders").unwrap().canary_weight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("SLO rollback completes");

    // Flush OTLP exporter and also exercise v1/metrics snapshot export.
    orch.flush_otlp().await;
    let metrics_input = orch.collect_metrics_input();
    orch.otlp_exporter()
        .expect("otlp exporter active")
        .export_metrics_snapshot(&metrics_input)
        .await
        .expect("OTLP v1/metrics export ok");

    // Collect all span names received at /v1/traces.
    let payloads = received.lock().unwrap().clone();
    let mut span_names = Vec::new();
    let mut saw_metrics_post = false;
    for (path, payload) in &payloads {
        if path == "/v1/metrics" {
            assert!(payload["resourceMetrics"].is_array());
            saw_metrics_post = true;
            continue;
        }
        assert_eq!(path, "/v1/traces");
        let rs = payload["resourceSpans"]
            .as_array()
            .expect("resourceSpans array");
        assert!(!rs.is_empty());
        let attrs = rs[0]["resource"]["attributes"].as_array().unwrap();
        assert!(attrs.iter().any(|a| {
            a["key"] == "service.name" && a["value"]["stringValue"] == "sluiced"
        }));
        for ss in rs[0]["scopeSpans"].as_array().unwrap() {
            for span in ss["spans"].as_array().unwrap() {
                let trace_id = span["traceId"].as_str().unwrap();
                let span_id = span["spanId"].as_str().unwrap();
                assert_eq!(trace_id.len(), 32);
                assert_eq!(span_id.len(), 16);
                assert!(span["startTimeUnixNano"].as_str().unwrap().parse::<u64>().is_ok());
                assert!(span["endTimeUnixNano"].as_str().unwrap().parse::<u64>().is_ok());
                span_names.push(span["name"].as_str().unwrap().to_owned());
            }
        }
    }

    for expected in ["restore_drill", "cutover", "burst_fork", "slo_rollback"] {
        assert!(
            span_names.iter().any(|n| n == expected),
            "expected OTLP span {expected:?}, got {span_names:?}"
        );
    }
    assert!(saw_metrics_post, "expected OTLP /v1/metrics payload");
    assert!(orch.metrics().otlp_exported_spans_total() >= 4);

    // Bounded queue non-blocking saturation test: even when collector stalls, emit_span never blocks.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((stream, _)) = slow_listener.accept().await {
            sockets.push(stream);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let sat_metrics = Arc::new(MetricsRegistry::new());
    let mut sat_cfg = OtlpConfig::new(format!("http://{slow_addr}"));
    sat_cfg.queue_capacity = 2;
    sat_cfg.max_batch_size = 1;
    sat_cfg.flush_interval = Duration::from_millis(200);
    sat_cfg.http_timeout = Duration::from_secs(2);
    let sat_exporter = OtlpExporter::start(sat_cfg, Arc::clone(&sat_metrics));

    let t0 = std::time::Instant::now();
    let mut dropped = 0usize;
    for i in 0..32 {
        let now = now_unix_nanos();
        let accepted = sat_exporter.emit_span(OtlpSpan::finished(
            "cutover",
            now,
            now,
            vec![("seq".to_owned(), OtlpAttrValue::Int(i))],
            OtlpSpanStatus::Ok,
        ));
        if !accepted {
            dropped += 1;
        }
    }
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "emit_span must never block hot path ({:?})",
        t0.elapsed()
    );
    assert!(dropped > 0, "bounded queue must drop excess spans when saturated");
    assert_eq!(sat_metrics.otlp_dropped_spans_total(), dropped as u64);

    drop(sat_exporter);
    slow_task.abort();
    let _ = proxy.shutdown(DrainPolicy::default()).await;
    ok_task.abort();
    err_task.abort();
    collector_task.abort();
}

#[tokio::test]
async fn live_l7_drill_probe_verifies_real_grpc_health_v1_serving_and_rejects_not_serving_in_restore_drill() {
    let dir = tempfile::tempdir().unwrap();
    let demo_app = start_demo_app(DemoAppConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        cow_mib: 0,
        revision: "v1".to_owned(),
        machine_id: "mch_grpc_drill".to_owned(),
        restored_path: dir.path().join("restored"),
    })
    .await
    .expect("start demo app");
    let app_addr = demo_app.local_addr();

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
            auto_promote_on_running: true,
            drill_probe: Arc::new(LiveL7DrillProbe {
                overall_timeout: Duration::from_millis(800),
            }),
            ..OrchestratorConfig::default()
        },
    );

    let spec = grpc_spec(
        "payments-grpc",
        "payments.internal",
        app_addr.port(),
        "sluice.echo.Echo",
    );
    orch.upsert_service(spec).unwrap();

    // 1. SERVING -> real h2c grpc.health.v1.Health/Check drill PASSES and promotes golden Point.
    let dep = orch
        .deploy_revision(
            "payments-grpc",
            DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .expect("deploy with real grpc.health.v1 SERVING drill must pass");
    let first_golden = dep.golden_point_id.clone().expect("golden point promoted");
    assert!(dep.restore_drill.as_ref().is_some_and(|d| d.passed));

    // Also test empty service name ("") directly via execute_l7_health_probe -> SERVING PASS.
    let overall_probe = ProbeSpec {
        probe: ProbeKind::Grpc {
            service: String::new(),
        },
        interval_ms: 50,
        timeout_ms: 1_000,
    };
    execute_l7_health_probe(
        app_addr,
        &overall_probe,
        TransportMode::DirectOverlay,
        None,
        "mch_grpc_drill",
    )
    .await
    .expect("empty grpc.health.v1 service check must pass when SERVING");

    // 2. NOT_SERVING -> #2058 dry-boot restore drill FAILS, aborts promotion, preserves v1 golden Point.
    demo_app.set_serving(false);
    let machines_before = backend.machine_count();
    let points_before = backend.point_count();

    let err = orch
        .capture_golden_point("payments-grpc", &dep.machines[0], "v2-unhealthy")
        .await
        .expect_err("NOT_SERVING must fail grpc.health.v1 dry-boot restore drill");
    match err {
        CtrlError::RestoreDrillFailed { ref reason, .. } => {
            assert!(
                reason.contains("NOT_SERVING"),
                "expected NOT_SERVING in drill error, got: {reason}"
            );
        }
        other => panic!("expected RestoreDrillFailed, got {other:?}"),
    }
    assert_eq!(
        orch.service_status("payments-grpc")
            .unwrap()
            .golden_point_id
            .as_deref(),
        Some(first_golden.as_str())
    );
    assert_eq!(
        backend.machine_count(),
        machines_before,
        "throwaway drill VM must be cleaned up"
    );
    assert_eq!(
        backend.point_count(),
        points_before,
        "failed candidate Point must be removed"
    );
    let events = orch.list_events(None, Some("payments-grpc"), 50).unwrap();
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

    // 3. Unknown gRPC service name returns NOT_FOUND (grpc-status=5) -> probe FAILS.
    demo_app.set_serving(true);
    let unknown_probe = ProbeSpec {
        probe: ProbeKind::Grpc {
            service: "nonexistent.Service".to_owned(),
        },
        interval_ms: 50,
        timeout_ms: 1_000,
    };
    let unknown_err = execute_l7_health_probe(
        app_addr,
        &unknown_probe,
        TransportMode::DirectOverlay,
        None,
        "mch_grpc_drill",
    )
    .await
    .expect_err("unknown service must fail grpc.health.v1 probe");
    assert!(
        unknown_err.contains("grpc-status=5"),
        "expected grpc-status=5 NOT_FOUND, got {unknown_err}"
    );

    demo_app.shutdown();
}

#[tokio::test]
async fn concurrent_three_service_heterogeneous_batch_cutover_zero_drops_and_isolation() {
    let dir = tempfile::tempdir().unwrap();

    // Launch 6 real sluice-demo-app servers: v1 & v2 for HTTP/1.1, h2c gRPC, and WebSocket services.
    let spawn_app = |rev: &str, name: &str| {
        let restored = dir.path().join(format!("{name}-{rev}-restored"));
        start_demo_app(DemoAppConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            cow_mib: 0,
            revision: rev.to_owned(),
            machine_id: format!("mch_{name}_{rev}"),
            restored_path: restored,
        })
    };

    let http_v1 = spawn_app("v1", "http").await.unwrap();
    let http_v2 = spawn_app("v2", "http").await.unwrap();
    let grpc_v1 = spawn_app("v1", "grpc").await.unwrap();
    let grpc_v2 = spawn_app("v2", "grpc").await.unwrap();
    let ws_v1 = spawn_app("v1", "ws").await.unwrap();
    let ws_v2 = spawn_app("v2", "ws").await.unwrap();

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
    let orch = Orchestrator::new(
        backend,
        store,
        telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            ..OrchestratorConfig::default()
        },
    );

    let s_http = http_spec("web-http", "web.internal", http_v1.local_addr().port());
    let s_grpc = grpc_spec(
        "payments-grpc",
        "grpc.internal",
        grpc_v1.local_addr().port(),
        "sluice.echo.Echo",
    );
    let s_ws = http_spec("chat-ws", "ws.internal", ws_v1.local_addr().port());

    orch.upsert_service(s_http).unwrap();
    orch.upsert_service(s_grpc).unwrap();
    orch.upsert_service(s_ws).unwrap();

    let attach = |svc: &str, rev: &str, id: &str, addr: SocketAddr, proto: UpstreamProtocol| {
        let rep = ReplicaState::new(
            id,
            rev,
            BackendEndpoint {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
                machine_id: id.to_owned(),
                transport: TransportMode::DirectOverlay,
                protocol: proto,
            },
            ReplicaPhase::Healthy,
        );
        orch.attach_replica(svc, rev, "primary", rep, None, None)
            .unwrap();
    };

    // Attach active v1 replicas and stage ready v2 replicas for all 3 heterogeneous services.
    attach("web-http", "v1", "mch_http_v1", http_v1.local_addr(), UpstreamProtocol::Http1);
    attach("web-http", "v2", "mch_http_v2", http_v2.local_addr(), UpstreamProtocol::Http1);
    attach("payments-grpc", "v1", "mch_grpc_v1", grpc_v1.local_addr(), UpstreamProtocol::H2cGrpc);
    attach("payments-grpc", "v2", "mch_grpc_v2", grpc_v2.local_addr(), UpstreamProtocol::H2cGrpc);
    attach("chat-ws", "v1", "mch_ws_v1", ws_v1.local_addr(), UpstreamProtocol::Http1);
    attach("chat-ws", "v2", "mch_ws_v2", ws_v2.local_addr(), UpstreamProtocol::Http1);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = serve_tcp(proxy_listener, orch.proxy().clone())
        .await
        .unwrap();
    let proxy_addr = proxy.local_addr();

    // 1. Start concurrent HTTP/1.1 load spanning the cutover.
    let stop_http = Arc::new(AtomicBool::new(false));
    let http_ok = Arc::new(AtomicUsize::new(0));
    let http_err = Arc::new(AtomicUsize::new(0));
    let stop_http_w = Arc::clone(&stop_http);
    let http_ok_w = Arc::clone(&http_ok);
    let http_err_w = Arc::clone(&http_err);
    let http_driver = tokio::spawn(async move {
        while !stop_http_w.load(Ordering::Acquire) {
            match send_http_get(proxy_addr, "web.internal", "/slow?delay_ms=20").await {
                Ok((StatusCode::OK, _, _)) => {
                    http_ok_w.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    http_err_w.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // 2. Start an active h2c gRPC bidirectional stream spanning the cutover.
    let grpc_driver = tokio::spawn(async move {
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{proxy_addr}"))
            .expect("valid proxy endpoint")
            .origin("http://grpc.internal".parse().expect("valid gRPC origin"))
            .connect()
            .await
            .expect("connect h2c proxy for grpc");
        let mut client = EchoClient::new(channel);
        let outbound = tokio_stream::iter((1u64..=6).map(|seq| EchoMessage {
            seq,
            payload: format!("grpc-frame-{seq}"),
            delay_ms: 25,
        }));
        let req = tonic::Request::new(outbound);
        let mut stream = client
            .bidi_echo(req)
            .await
            .expect("start BidiEcho across proxy")
            .into_inner();
        let mut received_seqs = Vec::new();
        while let Some(msg) = stream.message().await.expect("BidiEcho frame must not reset") {
            received_seqs.push(msg.seq);
        }
        received_seqs
    });

    // 3. Open an upgraded RFC 6455 WebSocket connection spanning the cutover.
    let ws_ready = Arc::new(tokio::sync::Notify::new());
    let ws_ready_w = Arc::clone(&ws_ready);
    let ws_driver = tokio::spawn(async move {
        let raw = TcpStream::connect(proxy_addr).await.expect("ws connect");
        let (r_half, mut w_half) = raw.into_split();
        let mut reader = BufReader::new(r_half);
        let req = "GET /ws HTTP/1.1\r\nHost: ws.internal\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        w_half.write_all(req.as_bytes()).await.unwrap();
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(status_line.contains("101"), "expected 101, got {status_line:?}");
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        ws_ready_w.notify_one();

        // Exchange frames across the cutover drain window.
        for idx in 1..=5 {
            let msg = format!("ws-msg-{idx}");
            w_half
                .write_all(&encode_ws_client_frame(0x1, msg.as_bytes()))
                .await
                .unwrap();
            let (op, echoed) = read_ws_server_frame(&mut reader).await;
            assert_eq!(op, 0x1);
            assert_eq!(echoed, msg.as_bytes());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        w_half
            .write_all(&encode_ws_client_frame(0x8, &[]))
            .await
            .unwrap();
        let _ = read_ws_server_frame(&mut reader).await;
        5usize
    });

    // Wait until WS + HTTP + gRPC traffic is actively flowing on v1.
    ws_ready.notified().await;
    tokio::time::sleep(Duration::from_millis(35)).await;

    // Fire POST /v1/cutover-batch concurrently across all 3 heterogeneous services!
    let router = build_router(Arc::clone(&orch), None);
    let (batch_status, batch_json) = post_router_json(
        &router,
        "/v1/cutover-batch",
        None,
        json!({
            "max_concurrency": 3,
            "items": [
                { "service": "web-http", "to_revision": "v2", "stop_old": false },
                { "service": "payments-grpc", "to_revision": "v2", "stop_old": false },
                { "service": "chat-ws", "to_revision": "v2", "stop_old": false }
            ]
        }),
    )
    .await;

    assert_eq!(batch_status, StatusCode::OK, "batch response: {batch_json}");
    assert_eq!(batch_json["total_services"], json!(3));
    assert_eq!(batch_json["succeeded"], json!(3));
    assert_eq!(batch_json["failed"], json!(0));
    assert_eq!(batch_json["total_dropped_streams"], json!(0));
    assert!(batch_json["peak_concurrency"].as_u64().unwrap() <= 3);

    // Wait for active gRPC bidi stream and WS connection to finish cleanly.
    let grpc_seqs = grpc_driver.await.expect("grpc driver ok");
    assert_eq!(grpc_seqs, vec![1, 2, 3, 4, 5, 6]);
    let ws_msgs = ws_driver.await.expect("ws driver ok");
    assert_eq!(ws_msgs, 5);
    stop_http.store(true, Ordering::Release);
    http_driver.await.expect("http driver ok");
    assert!(http_ok.load(Ordering::Relaxed) >= 2);
    assert_eq!(
        http_err.load(Ordering::Relaxed),
        0,
        "HTTP/1.1 requests must experience 0 drops across batch cutover"
    );

    // Post-cutover traffic on all 3 services lands strictly on v2!
    let (code_h, rev_h, _) = send_http_get(proxy_addr, "web.internal", "/health")
        .await
        .unwrap();
    assert_eq!(code_h, StatusCode::OK);
    assert_eq!(rev_h.as_deref(), Some("v2"));
    let (code_w, rev_w, _) = send_http_get(proxy_addr, "ws.internal", "/health")
        .await
        .unwrap();
    assert_eq!(code_w, StatusCode::OK);
    assert_eq!(rev_w.as_deref(), Some("v2"));
    assert_eq!(
        orch.service_status("payments-grpc").unwrap().active_revision,
        "v2"
    );

    // Verify /metrics recorded 3 cutovers and 0 dropped streams.
    let (m_status, _, m_body) = scrape_router_text(&router, "/metrics", None, None).await;
    assert_eq!(m_status, StatusCode::OK);
    assert!(m_body.contains("sluice_cutovers_total 3\n"), "{m_body}");
    assert!(
        m_body.contains("sluice_cutover_dropped_streams_total 0\n"),
        "{m_body}"
    );

    // Per-service isolation: 1 missing service fails without blocking the 2 valid services.
    let partial = orch
        .cutover_batch(CutoverBatchRequest {
            max_concurrency: Some(2),
            items: vec![
                CutoverBatchItem {
                    service: "web-http".to_owned(),
                    request: CutoverRequest {
                        to_revision: "v3".to_owned(),
                        stop_old: false,
                        ..Default::default()
                    },
                },
                CutoverBatchItem {
                    service: "ghost-svc".to_owned(),
                    request: CutoverRequest {
                        to_revision: "v3".to_owned(),
                        stop_old: false,
                        ..Default::default()
                    },
                },
                CutoverBatchItem {
                    service: "chat-ws".to_owned(),
                    request: CutoverRequest {
                        to_revision: "v3".to_owned(),
                        stop_old: false,
                        ..Default::default()
                    },
                },
            ],
        })
        .await
        .expect("partial batch returns aggregate receipt");
    assert_eq!(partial.total_services, 3);
    assert_eq!(partial.succeeded, 2);
    assert_eq!(partial.failed, 1);
    assert!(partial.results[0].ok);
    assert!(!partial.results[1].ok);
    assert!(
        partial.results[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("not found"))
    );
    assert!(partial.results[2].ok);

    // Validation errors return 400 Bad Request.
    let (empty_status, _) =
        post_router_json(&router, "/v1/cutover-batch", None, json!({ "items": [] })).await;
    assert_eq!(empty_status, StatusCode::BAD_REQUEST);
    let (dup_status, _) = post_router_json(
        &router,
        "/v1/cutover-batch",
        None,
        json!({
            "items": [
                { "service": "web-http", "to_revision": "v4" },
                { "service": "web-http", "to_revision": "v4" }
            ]
        }),
    )
    .await;
    assert_eq!(dup_status, StatusCode::BAD_REQUEST);

    let _ = proxy.shutdown(DrainPolicy::default()).await;
    http_v1.shutdown();
    http_v2.shutdown();
    grpc_v1.shutdown();
    grpc_v2.shutdown();
    ws_v1.shutdown();
    ws_v2.shutdown();
}

#[derive(Debug)]
struct BlockingTelemetryProvider {
    entered: Arc<AtomicUsize>,
    all_entered: Arc<tokio::sync::Notify>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    target_waiters: usize,
}

impl TelemetryProvider for BlockingTelemetryProvider {
    fn read_cow(&self) -> Result<CowSnapshot, CtrlError> {
        let count = self.entered.fetch_add(1, Ordering::AcqRel) + 1;
        if count >= self.target_waiters {
            self.all_entered.notify_waiters();
        }
        let (lock, cvar) = &*self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
        Ok(CowSnapshot {
            abi_version: 2,
            captured_at_ms: 1_798_200_000_000,
            in_memory_bytes: 4096,
            put_away_bytes: 0,
            room_bytes: 8192,
            layers: 1,
            regions_total: 0,
            regions: vec![],
        })
    }

    fn read_drops(&self) -> Result<DropsSnapshot, CtrlError> {
        Ok(DropsSnapshot {
            captured_at_ms: 1_798_200_000_000,
            num_possible_cpus: 2,
            map_ids: vec![],
            slots: [0u64; VIRTAX_DROPS_SLOTS],
            by_reason: BTreeMap::new(),
        })
    }
}

#[tokio::test]
async fn api_cutover_batch_and_metrics_enforce_auth_413_item_cap_lock_hygiene_and_concurrency_limits() {
    let entered = Arc::new(AtomicUsize::new(0));
    let all_entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let blocking_telemetry = Arc::new(BlockingTelemetryProvider {
        entered: Arc::clone(&entered),
        all_entered: Arc::clone(&all_entered),
        release: Arc::clone(&release),
        target_waiters: MAX_IN_FLIGHT_METRICS_REQUESTS,
    });

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let orch = Orchestrator::new(
        backend,
        store,
        blocking_telemetry,
        OrchestratorConfig {
            settle_delay: Duration::from_millis(1),
            auto_promote_on_running: true,
            ..OrchestratorConfig::default()
        },
    );

    // Register services for concurrency-limit testing.
    let mut guards = Vec::new();
    for idx in 0..MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS {
        let svc_name = format!("svc-lim-{idx}");
        let mut spec = http_spec(&svc_name, &format!("{svc_name}.internal"), 8080);
        spec.drain.drain_timeout_ms = 5_000;
        orch.upsert_service(spec).unwrap();
        for rev in ["v1", "v2"] {
            let id = format!("mch_{svc_name}_{rev}");
            let rep = ReplicaState::new(
                id.clone(),
                rev,
                BackendEndpoint {
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                    machine_id: id,
                    transport: TransportMode::DirectOverlay,
                    protocol: UpstreamProtocol::Http1,
                },
                ReplicaPhase::Healthy,
            );
            orch.attach_replica(&svc_name, rev, "primary", rep, None, None)
                .unwrap();
        }
        let v1_rep = orch
            .get_replica_state(&svc_name, &format!("mch_{svc_name}_v1"))
            .unwrap();
        guards.push(v1_rep.try_acquire_stream().expect("hold v1 stream"));
    }

    let token = "batch-guard-secret";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    // 1. /v1/cutover-batch rejects missing and invalid Bearer tokens with 401 Unauthorized.
    let (unauth_json, _) = post_router_json(
        &router,
        "/v1/cutover-batch",
        None,
        json!({ "items": [{ "service": "svc-lim-0", "to_revision": "v2" }] }),
    )
    .await;
    assert_eq!(unauth_json, StatusCode::UNAUTHORIZED);

    let (wrong_auth, _) = post_router_json(
        &router,
        "/v1/cutover-batch",
        Some("wrong-token"),
        json!({ "items": [{ "service": "svc-lim-0", "to_revision": "v2" }] }),
    )
    .await;
    assert_eq!(wrong_auth, StatusCode::UNAUTHORIZED);

    let unauth_empty = router
        .clone()
        .oneshot(
            AxumRequest::builder()
                .method(Method::POST)
                .uri("/v1/cutover-batch")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_empty.status(), StatusCode::UNAUTHORIZED);

    // 2. /v1/cutover-batch enforces DefaultBodyLimit::max(256 KiB) -> 413 Payload Too Large.
    let oversized_pad = "x".repeat(MAX_CUTOVER_BATCH_BODY_BYTES + 1024);
    let oversized_body = serde_json::to_vec(&json!({
        "items": [{ "service": "svc-lim-0", "to_revision": oversized_pad }]
    }))
    .unwrap();
    assert!(oversized_body.len() > MAX_CUTOVER_BATCH_BODY_BYTES);
    let oversized_res = router
        .clone()
        .oneshot(
            AxumRequest::builder()
                .method(Method::POST)
                .uri("/v1/cutover-batch")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(oversized_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized_res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. MAX_BATCH_CUTOVER_ITEMS (64) cap rejects 65-item batches with 400 Bad Request.
    let too_many_items: Vec<Value> = (0..=MAX_BATCH_CUTOVER_ITEMS)
        .map(|i| json!({ "service": format!("svc-{i}"), "to_revision": "v2" }))
        .collect();
    let (cap_status, cap_json) = post_router_json(
        &router,
        "/v1/cutover-batch",
        Some(token),
        json!({ "items": too_many_items }),
    )
    .await;
    assert_eq!(cap_status, StatusCode::BAD_REQUEST);
    assert!(
        cap_json["error"]
            .as_str()
            .is_some_and(|e| e.contains("exceeds maximum")),
        "unexpected cap error: {cap_json}"
    );

    // 4. Unknown services in cutover_batch must NEVER leak entries into Orchestrator.service_locks.
    let locks_before = orch.service_lock_count();
    let (unknown_status, unknown_json) = post_router_json(
        &router,
        "/v1/cutover-batch",
        Some(token),
        json!({
            "items": [
                { "service": "nonexistent-alpha", "to_revision": "v2" },
                { "service": "nonexistent-beta", "to_revision": "v2" }
            ]
        }),
    )
    .await;
    assert_eq!(unknown_status, StatusCode::OK);
    assert_eq!(unknown_json["failed"], json!(2));
    assert_eq!(
        orch.service_lock_count(),
        locks_before,
        "unknown services must not leak into Orchestrator.service_locks"
    );

    // 5. /metrics runs off Tokio workers via spawn_blocking, releases self.services lock before
    //    SQLite/telemetry, and returns 429 Too Many Requests when MAX_IN_FLIGHT_METRICS_REQUESTS is saturated.
    let mut metrics_tasks = Vec::with_capacity(MAX_IN_FLIGHT_METRICS_REQUESTS);
    for _ in 0..MAX_IN_FLIGHT_METRICS_REQUESTS {
        let r = router.clone();
        metrics_tasks.push(tokio::spawn(async move {
            scrape_router_text(&r, "/metrics", Some(token), None).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while entered.load(Ordering::Acquire) < MAX_IN_FLIGHT_METRICS_REQUESTS {
            all_entered.notified().await;
        }
    })
    .await
    .expect("all in-flight /metrics scrapes should enter blocking telemetry concurrently");

    // While all 8 /metrics scrapes are blocked inside telemetry, self.services mutex MUST be free!
    assert_eq!(
        orch.service_status("svc-lim-0").unwrap().active_revision,
        "v1"
    );

    // A 9th concurrent /metrics scrape must fail fast with 429 Too Many Requests.
    let (overflow_metrics_status, overflow_headers, _) =
        scrape_router_text(&router, "/metrics", Some(token), None).await;
    assert_eq!(overflow_metrics_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        overflow_headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // Unblock the 8 in-flight scrapes and verify all return 200 OK.
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    for task in metrics_tasks {
        let (status, _, body) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("sluice_cow_in_memory_bytes 4096\n"));
    }

    // 6. /v1/cutover-batch returns 429 Too Many Requests when MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS is saturated.
    let mut batch_tasks = Vec::with_capacity(MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS);
    for idx in 0..MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS {
        let r = router.clone();
        let svc_name = format!("svc-lim-{idx}");
        batch_tasks.push(tokio::spawn(async move {
            post_router_json(
                &r,
                "/v1/cutover-batch",
                Some(token),
                json!({
                    "items": [{ "service": svc_name, "to_revision": "v2", "stop_old": false }]
                }),
            )
            .await
        }));
    }

    // Wait until all 4 batch cutovers have moved their v1 replicas into Draining.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let all_draining = (0..MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS).all(|idx| {
                let svc_name = format!("svc-lim-{idx}");
                orch.get_replica_state(&svc_name, &format!("mch_{svc_name}_v1"))
                    .is_some_and(|r| r.phase() == ReplicaPhase::Draining)
            });
            if all_draining {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all 4 batch cutovers should enter draining");

    // 5th concurrent /v1/cutover-batch request must fail fast with 429 Too Many Requests.
    let (overflow_batch_status, _) = post_router_json(
        &router,
        "/v1/cutover-batch",
        Some(token),
        json!({ "items": [{ "service": "svc-lim-0", "to_revision": "v2" }] }),
    )
    .await;
    assert_eq!(overflow_batch_status, StatusCode::TOO_MANY_REQUESTS);

    // Release active stream guards so the 4 in-flight batch cutovers finish cleanly.
    drop(guards);
    for task in batch_tasks {
        let (status, payload) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK, "batch result: {payload}");
        assert_eq!(payload["succeeded"], json!(1));
        assert_eq!(payload["total_dropped_streams"], json!(0));
    }
}

#[tokio::test]
async fn otlp_export_errors_counter_and_url_redaction_protect_credentials() {
    // 1. Direct URL redaction unit checks.
    assert_eq!(
        redact_url_for_log("https://user:secret@otlp.example.com:4318/v1/traces?api_key=abc&k=v#frag"),
        "https://otlp.example.com:4318/v1/traces"
    );
    assert_eq!(
        redact_url_for_log("https://user:p@ss@otlp.example.com/v1/traces?token=xyz"),
        "https://otlp.example.com/v1/traces"
    );
    assert_eq!(
        redact_url_for_log("https://user:secret@bad host/v1/traces?token=xyz"),
        "https://bad host/v1/traces"
    );

    // 2. Failing HTTP 500 collector increments sluice_otlp_export_errors_total and exposes it on /metrics.
    let (err_addr, err_task) = spawn_http_status_backend(StatusCode::INTERNAL_SERVER_ERROR, "fail").await;
    let secret_url = format!("http://alice:supersecret@{err_addr}/v1/traces?api_key=topsecret");
    let metrics = Arc::new(MetricsRegistry::new());
    let mut cfg = OtlpConfig::new(secret_url);
    cfg.flush_interval = Duration::from_millis(15);
    cfg.http_timeout = Duration::from_millis(500);
    let exporter = OtlpExporter::start(cfg, Arc::clone(&metrics));

    let now = now_unix_nanos();
    assert!(exporter.emit_span(OtlpSpan::finished(
        "cutover",
        now,
        now,
        vec![],
        OtlpSpanStatus::Ok,
    )));
    exporter.flush().await;

    assert!(
        metrics.otlp_export_errors_total() >= 1,
        "expected otlp_export_errors_total >= 1"
    );
    let prom_text = metrics.render_prometheus(&Default::default(), false);
    assert!(prom_text.contains("sluice_otlp_export_errors_total 1\n"), "{prom_text}");
    let om_text = metrics.render_prometheus(&Default::default(), true);
    assert!(
        om_text.contains("# TYPE sluice_otlp_export_errors counter\nsluice_otlp_export_errors_total 1\n"),
        "{om_text}"
    );

    // 3. Stalled/timed-out OTLP export error string must never leak embedded userinfo or query tokens.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = stall_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let mut timeout_cfg = OtlpConfig::new(format!(
        "http://bob:my-password@{stall_addr}/v1/metrics?api_key=leak-me-not"
    ));
    timeout_cfg.http_timeout = Duration::from_millis(150);
    let timeout_exporter = OtlpExporter::start(timeout_cfg, Arc::new(MetricsRegistry::new()));
    let err_msg = timeout_exporter
        .export_metrics_snapshot(&Default::default())
        .await
        .expect_err("stalled collector must time out");
    assert!(
        !err_msg.contains("my-password")
            && !err_msg.contains("bob")
            && !err_msg.contains("leak-me-not"),
        "OTLP timeout error leaked credentials: {err_msg}"
    );
    assert!(
        format!("{timeout_exporter:?}").contains("OtlpExporter")
            && !format!("{timeout_exporter:?}").contains("my-password")
            && !format!("{timeout_exporter:?}").contains("leak-me-not"),
        "OtlpExporter Debug leaked credentials: {timeout_exporter:?}"
    );

    drop(exporter);
    drop(timeout_exporter);
    err_task.abort();
    stall_task.abort();
}

async fn spawn_mock_h2c_grpc_server(
    content_type: Option<&'static str>,
    grpc_status: Option<&'static str>,
    body: Bytes,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let body = body.clone();
                    async move {
                        let mut builder = Response::builder().status(StatusCode::OK);
                        if let Some(ct) = content_type {
                            builder = builder.header("content-type", ct);
                        }
                        if let Some(gs) = grpc_status {
                            builder = builder.header("grpc-status", gs);
                        }
                        Ok::<_, std::convert::Infallible>(
                            builder.body(Full::new(body)).unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn grpc_and_http_l7_probes_reject_malformed_frames_bad_content_type_unknown_status_and_oversized_bodies() {
    let grpc_probe = ProbeSpec {
        probe: ProbeKind::Grpc {
            service: "grpc.health.v1.Health/Check".to_owned(),
        },
        interval_ms: 50,
        timeout_ms: 1_000,
    };

    // Valid SERVING frame: flag=0, len=2, field1=1 (0x08, 0x01)
    let valid_serving = Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]);
    let (ok_addr, ok_task) =
        spawn_mock_h2c_grpc_server(Some("application/grpc+proto"), Some("0"), valid_serving).await;
    execute_l7_health_probe(
        ok_addr,
        &grpc_probe,
        TransportMode::DirectOverlay,
        None,
        "mch_mock_ok",
    )
    .await
    .expect("valid application/grpc+proto SERVING frame must pass");
    ok_task.abort();

    struct GrpcNegativeCase {
        label: &'static str,
        content_type: Option<&'static str>,
        grpc_status: Option<&'static str>,
        body: Bytes,
        expected_substr: &'static str,
    }

    // Negative gRPC cases: truncated, short payload, compressed flag, trailing garbage,
    // missing grpc-status, wrong content-type, UNKNOWN (0), and oversized >64 KiB body.
    let oversized_grpc = Bytes::from(vec![0u8; MAX_PROBE_RESPONSE_BODY_BYTES + 1024]);
    let cases = [
        GrpcNegativeCase {
            label: "truncated header",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[0, 0, 0]),
            expected_substr: "truncated",
        },
        GrpcNegativeCase {
            label: "short frame payload",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[0, 0, 0, 0, 5, 0x08, 0x01]),
            expected_substr: "mismatch",
        },
        GrpcNegativeCase {
            label: "compressed flag 1",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[1, 0, 0, 0, 2, 0x08, 0x01]),
            expected_substr: "compressed",
        },
        GrpcNegativeCase {
            label: "trailing garbage bytes",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01, 0xFF]),
            expected_substr: "mismatch",
        },
        GrpcNegativeCase {
            label: "missing grpc-status",
            content_type: Some("application/grpc"),
            grpc_status: None,
            body: Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]),
            expected_substr: "missing grpc-status",
        },
        GrpcNegativeCase {
            label: "invalid content-type",
            content_type: Some("text/plain"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]),
            expected_substr: "content-type",
        },
        GrpcNegativeCase {
            label: "UNKNOWN (0) serving status",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x00]),
            expected_substr: "UNKNOWN",
        },
        GrpcNegativeCase {
            label: "oversized >64 KiB gRPC body",
            content_type: Some("application/grpc"),
            grpc_status: Some("0"),
            body: oversized_grpc,
            expected_substr: "limit",
        },
    ];

    for case in cases {
        let (addr, task) =
            spawn_mock_h2c_grpc_server(case.content_type, case.grpc_status, case.body).await;
        let err = execute_l7_health_probe(
            addr,
            &grpc_probe,
            TransportMode::DirectOverlay,
            None,
            "mch_mock_neg",
        )
        .await
        .expect_err(&format!("expected gRPC probe rejection for {}", case.label));
        assert!(
            err.to_ascii_lowercase()
                .contains(&case.expected_substr.to_ascii_lowercase()),
            "case {}: expected error containing {:?}, got: {err}",
            case.label,
            case.expected_substr
        );
        task.abort();
    }

    // Oversized >64 KiB HTTP probe response must also be rejected by Limited(64 KiB).
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        if let Ok((stream, _)) = http_listener.accept().await {
            let svc = service_fn(|_req: Request<Incoming>| async {
                let big = Bytes::from(vec![b'A'; MAX_PROBE_RESPONSE_BODY_BYTES + 2048]);
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(big))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    });
    let http_probe = ProbeSpec {
        probe: ProbeKind::Http {
            path: "/health".to_owned(),
        },
        interval_ms: 50,
        timeout_ms: 1_000,
    };
    let http_err = execute_l7_health_probe(
        http_addr,
        &http_probe,
        TransportMode::DirectOverlay,
        None,
        "mch_mock_http_big",
    )
    .await
    .expect_err("oversized HTTP probe body must be rejected");
    assert!(
        http_err.contains("limit"),
        "expected Limited error on oversized HTTP probe, got: {http_err}"
    );
    http_task.abort();
}

#[test]
fn otlp_config_appends_signal_paths_before_query_string_and_strips_fragment() {
    let cases = [
        (
            "http://127.0.0.1:4318",
            "http://127.0.0.1:4318/v1/traces",
            "http://127.0.0.1:4318/v1/metrics",
        ),
        (
            "http://127.0.0.1:4318/",
            "http://127.0.0.1:4318/v1/traces",
            "http://127.0.0.1:4318/v1/metrics",
        ),
        (
            "http://127.0.0.1:4318?api_key=secret&env=prod",
            "http://127.0.0.1:4318/v1/traces?api_key=secret&env=prod",
            "http://127.0.0.1:4318/v1/metrics?api_key=secret&env=prod",
        ),
        (
            "http://127.0.0.1:4318/otlp/?api_key=secret#section",
            "http://127.0.0.1:4318/otlp/v1/traces?api_key=secret",
            "http://127.0.0.1:4318/otlp/v1/metrics?api_key=secret",
        ),
        (
            "https://collector.example.com/v1/traces?tenant=ops#frag",
            "https://collector.example.com/v1/traces?tenant=ops",
            "https://collector.example.com/v1/metrics?tenant=ops",
        ),
        (
            "https://collector.example.com/v1/metrics/?tenant=ops#frag",
            "https://collector.example.com/v1/traces?tenant=ops",
            "https://collector.example.com/v1/metrics?tenant=ops",
        ),
        (
            "http://127.0.0.1:4318#only-fragment",
            "http://127.0.0.1:4318/v1/traces",
            "http://127.0.0.1:4318/v1/metrics",
        ),
    ];

    for (endpoint, expected_traces, expected_metrics) in cases {
        let cfg = OtlpConfig::new(endpoint);
        let traces = cfg.traces_url();
        let metrics = cfg.metrics_url();
        assert_eq!(traces, expected_traces, "traces_url for {endpoint:?}");
        assert_eq!(metrics, expected_metrics, "metrics_url for {endpoint:?}");
        traces
            .parse::<http::Uri>()
            .unwrap_or_else(|e| panic!("traces_url {traces:?} must be valid http::Uri: {e}"));
        metrics
            .parse::<http::Uri>()
            .unwrap_or_else(|e| panic!("metrics_url {metrics:?} must be valid http::Uri: {e}"));
    }
}

#[tokio::test]
async fn otlp_exporter_preserves_query_string_on_wire_for_traces_and_metrics() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let targets_srv = Arc::clone(&targets);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let targets_conn = Arc::clone(&targets_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let targets_req = Arc::clone(&targets_conn);
                    async move {
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map(|v| v.as_str().to_owned())
                            .unwrap_or_default();
                        targets_req.lock().unwrap().push(pq);
                        let _ = req.into_body().collect().await;
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{}"#)))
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

    let metrics = Arc::new(MetricsRegistry::new());
    let mut cfg = OtlpConfig::new(format!("http://{addr}/ingest/?api_key=demo&tenant=ops#frag"));
    cfg.flush_interval = Duration::from_millis(10);
    let exporter = OtlpExporter::start(cfg, Arc::clone(&metrics));

    let now = now_unix_nanos();
    assert!(exporter.emit_span(OtlpSpan::finished(
        "cutover",
        now,
        now,
        Vec::new(),
        OtlpSpanStatus::Ok,
    )));
    exporter.flush().await;
    exporter
        .export_metrics_snapshot(&sluice_ctrl::MetricsRenderInput::default())
        .await
        .expect("metrics export with query string must succeed");

    let recorded = targets.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|t| t == "/ingest/v1/traces?api_key=demo&tenant=ops"),
        "expected traces target with query string, got {recorded:?}"
    );
    assert!(
        recorded.iter().any(|t| t == "/ingest/v1/metrics?api_key=demo&tenant=ops"),
        "expected metrics target with query string, got {recorded:?}"
    );

    drop(exporter);
    srv.abort();
}

#[test]
fn example_batch_cutover_json_deserializes_into_cutover_batch_request() {
    let batch_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/batch-cutover.json");
    let raw = std::fs::read_to_string(&batch_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", batch_path.display()));
    assert!(
        raw.len() <= MAX_CUTOVER_BATCH_BODY_BYTES,
        "examples/batch-cutover.json exceeds MAX_CUTOVER_BATCH_BODY_BYTES"
    );

    let batch: CutoverBatchRequest = serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "failed to parse {} as sluice_ctrl::CutoverBatchRequest: {e}",
            batch_path.display()
        )
    });

    assert_eq!(batch.max_concurrency, Some(2));
    assert_eq!(batch.items.len(), 3);
    assert!(batch.items.len() <= MAX_BATCH_CUTOVER_ITEMS);

    let by_service: BTreeMap<&str, &CutoverBatchItem> = batch
        .items
        .iter()
        .map(|item| (item.service.as_str(), item))
        .collect();
    assert_eq!(
        by_service.len(),
        batch.items.len(),
        "examples/batch-cutover.json must not contain duplicate services"
    );

    let payments = by_service
        .get("payments-grpc")
        .expect("payments-grpc item in batch-cutover.json");
    assert_eq!(payments.request.to_revision, "v2");
    assert_eq!(payments.request.replicas, Some(2));
    assert_eq!(
        payments.request.image.as_deref(),
        Some("127.0.0.1:5000/payments:v2")
    );
    assert!(payments.request.stop_old);

    let nginx = by_service
        .get("nginx-blue-green")
        .expect("nginx-blue-green item in batch-cutover.json");
    assert_eq!(nginx.request.to_revision, "green");
    assert_eq!(nginx.request.replicas, Some(2));
    assert_eq!(nginx.request.image.as_deref(), Some("nginx:alpine"));
    assert!(!nginx.request.stop_old);

    let zero_egress = by_service
        .get("zero-egress-api")
        .expect("zero-egress-api item in batch-cutover.json");
    assert_eq!(zero_egress.request.to_revision, "v2");
    assert_eq!(zero_egress.request.replicas, Some(1));
    assert_eq!(
        zero_egress.request.image.as_deref(),
        Some("127.0.0.1:5000/api:v2")
    );
    assert!(zero_egress.request.stop_old);
}
