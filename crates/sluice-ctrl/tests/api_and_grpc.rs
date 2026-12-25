use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sluice_ctrl::{
    CtrlError, FS_WRITE_CHUNK_BYTES, GrpcVirtaxBackend, InMemoryTelemetryProvider,
    InMemoryVirtaxBackend, Orchestrator, OrchestratorConfig, StateStore, VirtaxControlBackend,
    build_router, start_api_server,
};
use sluice_proto::pb::virtax::cluster::{Control, Placed, Wanted};
use sluice_proto::pb::virtax::control::cluster::cluster_server::{Cluster, ClusterServer};
use sluice_proto::pb::virtax::control::cluster::{
    Event, EventsRequest, LeadershipAnswer, LeadershipRequest, MachineCreated, PoolAnswer,
    PoolRequest, PoolVolumeSeen, VersionAnswer, VersionRequest, event,
};
use sluice_proto::pb::virtax::control::disk::disk_server::{Disk as DiskRpc, DiskServer};
use sluice_proto::pb::virtax::control::disk::{
    CopyRequest as DiskCopyRequest, ReadyRequest as DiskReadyRequest,
    RemoveAnswer as DiskRemoveAnswer, RemoveRequest as DiskRemoveRequest,
};
use sluice_proto::pb::virtax::control::fs::fs_server::{Fs, FsServer};
use sluice_proto::pb::virtax::control::fs::{Entry, WriteRequest, write_request};
use sluice_proto::pb::virtax::control::machine::machine_server::{Machine as MachineRpc, MachineServer};
use sluice_proto::pb::virtax::control::machine::{
    CaptureRequest as MachineCaptureRequest, GetRequest as MachineGetRequest, HibernateRequest,
    RemoveAnswer as MachineRemoveAnswer, RemoveRequest as MachineRemoveRequest, ResizeRequest,
    StartRequest, StopRequest, WakeRequest,
};
use sluice_proto::pb::virtax::control::point::point_server::{Point as PointRpc, PointServer};
use sluice_proto::pb::virtax::control::point::{
    GetRequest as PointGetRequest, PinRequest, ReadyRequest as PointReadyRequest,
    RemoveAnswer as PointRemoveAnswer, RemoveRequest as PointRemoveRequest, UnpinRequest,
};
use sluice_proto::pb::virtax::machine::{Disk as MachineDisk, Point as MachinePoint};
use sluice_proto::{
    AuthProof, CowRegionEntry, CowSnapshot, DrainPolicy, DropsSnapshot, EgressPolicy, MatchRule,
    ProbeKind, ProbeSpec, ReceiptEvent, ReceiptEventKind, ScalePolicy, ServiceSpec, SloPolicy,
    TransportMode, UpstreamProtocol, VIRTAX_DROPS_SLOTS, VirtaxClient,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::BoxStream;
use tonic::transport::Server;
use tonic::{Request as TonicRequest, Response as TonicResponse, Status, Streaming};
use tower::ServiceExt as _;

fn test_spec(name: &str) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::HostAndPath {
            host: "payments.internal".to_owned(),
            prefix: "/payments.v1".to_owned(),
        },
        protocol: UpstreamProtocol::H2cGrpc,
        app_port: 8080,
        network_id: "net_payments".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Grpc {
                service: "sluice.probe.Probe".to_owned(),
            },
            interval_ms: 1_000,
            timeout_ms: 500,
        },
        drain: DrainPolicy::default(),
        scale: ScalePolicy::default(),
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

fn sample_cow_snapshot() -> CowSnapshot {
    CowSnapshot {
        abi_version: 2,
        captured_at_ms: 1_798_185_601_000,
        in_memory_bytes: 128 * 1024 * 1024,
        put_away_bytes: 0,
        room_bytes: 4 * 1024 * 1024 * 1024,
        layers: 4,
        regions_total: 1,
        regions: vec![CowRegionEntry {
            region: "reg_1".to_owned(),
            own_layer: "lyr_1".to_owned(),
            memory: "virtax-mch_0001".to_owned(),
            machine_id: Some("mch_0001".to_owned()),
            size_bytes: 64 * 1024 * 1024,
            held_bytes: 8 * 1024 * 1024,
            away_bytes: 0,
            taken: true,
            mapped: true,
        }],
    }
}

fn sample_drops_snapshot() -> DropsSnapshot {
    let mut slots = [0u64; VIRTAX_DROPS_SLOTS];
    slots[9] = 4;
    DropsSnapshot {
        captured_at_ms: 1_798_185_602_000,
        num_possible_cpus: 4,
        map_ids: vec![7],
        slots,
        by_reason: BTreeMap::from([("egress".to_owned(), 4)]),
    }
}

async fn send_router_json_with_origin(
    router: &axum::Router,
    method: Method,
    uri: &str,
    origin: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ORIGIN, origin)
        .header(header::ACCEPT, "application/json");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&val).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let res = router.clone().oneshot(req).await.expect("router oneshot");
    let status = res.status();
    let headers = res.headers().clone();
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    (status, headers, parsed)
}

async fn send_router_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    send_router_json_with_origin(
        router,
        method,
        uri,
        "http://127.0.0.1:5173",
        token,
        body,
    )
    .await
}

#[tokio::test]
async fn rest_api_matches_sluiced_client_contract_cors_auth_and_all_routes() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::new(
        Some(sample_cow_snapshot()),
        Some(sample_drops_snapshot()),
    ));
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
    let token = "test-operator-token";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    // 1. Auth enforcement: missing token rejected with 401.
    let (status, _, _) = send_router_json(&router, Method::GET, "/v1/health", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. GET /v1/health returns fields consumed by web/src/lib/sluicedClient.ts + loopback CORS header.
    let (status, headers, health) =
        send_router_json(&router, Method::GET, "/v1/health", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "http://127.0.0.1:5173"
    );
    assert_eq!(health["ok"], json!(true));
    assert!(health["virtax_version"].is_string());
    assert!(health["services"].is_array());

    // 2b. Non-loopback browser origins must NOT receive Access-Control-Allow-Origin.
    let (status, evil_headers, _) = send_router_json_with_origin(
        &router,
        Method::GET,
        "/v1/health",
        "https://evil.example.com",
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        evil_headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "non-loopback origin must not be echoed by CORS"
    );

    // 2c. SSE /v1/stream rejects query-string ?token= and requires Authorization: Bearer header.
    let (status, _, _) = send_router_json(
        &router,
        Method::GET,
        &format!("/v1/stream?token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. PUT /v1/services/{name} rejects unknown 'mirror' field cleanly.
    let mut bad_spec = serde_json::to_value(test_spec("payments-grpc")).unwrap();
    bad_spec
        .as_object_mut()
        .unwrap()
        .insert("mirror".to_owned(), json!({ "percent": 10 }));
    let (status, _, _) = send_router_json(
        &router,
        Method::PUT,
        "/v1/services/payments-grpc",
        Some(token),
        Some(bad_spec),
    )
    .await;
    assert!(status.is_client_error(), "mirror field must be rejected");

    // 4. PUT /v1/services/{name} registers valid ServiceSpec.
    let spec = test_spec("payments-grpc");
    let (status, _, svc_body) = send_router_json(
        &router,
        Method::PUT,
        "/v1/services/payments-grpc",
        Some(token),
        Some(serde_json::to_value(&spec).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(svc_body["name"], json!("payments-grpc"));

    // 5. GET /v1/services lists the registered service.
    let (status, _, list_body) =
        send_router_json(&router, Method::GET, "/v1/services", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_body["services"].as_array().unwrap().len(), 1);

    // 6. Deploy with golden Point capture + dry-boot drill.
    let (status, _, deploy_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/deploy",
        Some(token),
        Some(json!({
            "revision": "rev_v1",
            "image": "demo:v1",
            "capture_point": true,
            "cutover": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(deploy_body["golden_point_id"].is_string());

    // 7. POST /v1/services/{name}/verify-point
    let (status, _, verify_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/verify-point",
        Some(token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verify_body["passed"], json!(true));

    // 8. POST /v1/services/{name}/burst
    let (status, _, burst_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/burst",
        Some(token),
        Some(json!({ "count": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(burst_body["forks"].as_array().unwrap().len(), 2);

    // 9. POST /v1/services/{name}/canary & rollback
    let (status, _, canary_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/canary",
        Some(token),
        Some(json!({ "revision": "rev_v2", "weight": 20 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(canary_body["canary_weight"], json!(20));

    let (status, _, rb_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/rollback",
        Some(token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rb_body["active_revision"], json!("rev_v1"));

    // 10. POST /v1/services/{name}/cutover
    let (status, _, cutover_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/cutover",
        Some(token),
        Some(json!({ "to_revision": "rev_v2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cutover_body["new_revision"], json!("rev_v2"));

    // 11. POST /v1/services/{name}/hibernate
    let (status, _, hib_body) = send_router_json(
        &router,
        Method::POST,
        "/v1/services/payments-grpc/hibernate",
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!hib_body["hibernated_machines"].as_array().unwrap().is_empty());

    // 12. GET /v1/telemetry/cow & /v1/telemetry/drops
    let (status, _, cow_body) = send_router_json(
        &router,
        Method::GET,
        "/v1/telemetry/cow",
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cow_body["abi_version"], json!(2));

    let (status, _, drops_body) = send_router_json(
        &router,
        Method::GET,
        "/v1/telemetry/drops",
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(drops_body["slots"][9], json!(4));

    // 13. GET /v1/events
    let (status, _, events_body) = send_router_json(
        &router,
        Method::GET,
        "/v1/events?limit=50",
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!events_body["events"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn sse_stream_emits_live_receipt_events_compatible_with_event_source() {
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
    orch.upsert_service(test_spec("stream-svc")).unwrap();

    let server = start_api_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&orch), None)
        .await
        .expect("start api server");
    let addr = server.local_addr();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/stream HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    // Emit a live event shortly after connecting to /v1/stream.
    let orch_emit = Arc::clone(&orch);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = orch_emit.events().emit(
            "stream-svc",
            ReceiptEventKind::CutoverDrained,
            Some("mch_live_1".to_owned()),
            Some("rev_v2".to_owned()),
            json!({ "swap_elapsed_ms": 2 }),
        );
    });

    let mut reader = BufReader::new(stream);
    let mut header_block = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("SSE header timeout")
            .unwrap();
        assert!(n > 0);
        header_block.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    assert!(header_block.contains("200 OK"));
    assert!(header_block.to_ascii_lowercase().contains("text/event-stream"));

    // Read SSE lines until we receive a `data: {...}` frame and confirm no custom `event:` breaks EventSource.onmessage.
    let mut saw_custom_event = false;
    let parsed: ReceiptEvent = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim();
            if trimmed.starts_with("event:") {
                saw_custom_event = true;
            }
            if let Some(json_str) = trimmed.strip_prefix("data:") {
                let candidate = json_str.trim();
                if let Ok(ev) = serde_json::from_str::<ReceiptEvent>(candidate) {
                    return ev;
                }
            }
        }
    })
    .await
    .expect("live SSE ReceiptEvent timeout");

    assert!(!saw_custom_event, "SSE frames must use default message event for EventSource.onmessage");
    assert_eq!(parsed.service, "stream-svc");
    assert_eq!(parsed.kind, ReceiptEventKind::CutoverDrained);
    assert!(parsed.seq >= 1);

    server.shutdown();
}

#[derive(Clone)]
struct MockVirtaxGrpc {
    leader: Control,
    seen_chunks: Arc<Mutex<Vec<usize>>>,
}

#[tonic::async_trait]
impl Cluster for MockVirtaxGrpc {
    async fn leadership(
        &self,
        _request: TonicRequest<LeadershipRequest>,
    ) -> Result<TonicResponse<BoxStream<LeadershipAnswer>>, Status> {
        use tokio_stream::StreamExt as _;
        let leader = self.leader.clone();
        let initial = tokio_stream::iter(vec![Ok(LeadershipAnswer {
            leader: Some(leader),
        })]);
        let keep_open = tokio_stream::pending();
        Ok(TonicResponse::new(Box::pin(initial.chain(keep_open))))
    }

    async fn version(
        &self,
        _request: TonicRequest<VersionRequest>,
    ) -> Result<TonicResponse<VersionAnswer>, Status> {
        Ok(TonicResponse::new(VersionAnswer {
            build: "v0.1.20".to_owned(),
            differing: vec![],
            rules: 10,
            raise: None,
        }))
    }

    async fn pool(
        &self,
        _request: TonicRequest<PoolRequest>,
    ) -> Result<TonicResponse<PoolAnswer>, Status> {
        Ok(TonicResponse::new(PoolAnswer {
            volumes: vec![PoolVolumeSeen {
                volume: "vol-0".to_owned(),
                size: 64 * 1024 * 1024 * 1024,
                used: 12 * 1024 * 1024 * 1024,
                handed: 12 * 1024 * 1024 * 1024,
                by: vec![],
            }],
            reserve: 4 * 1024 * 1024 * 1024,
        }))
    }

    async fn events(
        &self,
        _request: TonicRequest<EventsRequest>,
    ) -> Result<TonicResponse<BoxStream<Event>>, Status> {
        let ev = Event {
            at: 42,
            time: None,
            what: Some(event::What::MachineCreated(MachineCreated {
                machine: "mch_grpc_42".to_owned(),
            })),
        };
        Ok(TonicResponse::new(Box::pin(tokio_stream::iter(vec![Ok(
            ev,
        )]))))
    }
}

#[tonic::async_trait]
impl Fs for MockVirtaxGrpc {
    async fn write(
        &self,
        request: TonicRequest<Streaming<WriteRequest>>,
    ) -> Result<TonicResponse<Entry>, Status> {
        let mut stream = request.into_inner();
        let mut total = 0u64;
        while let Some(msg) = stream.message().await? {
            if let Some(write_request::Request::Chunk(chunk)) = msg.request {
                total += chunk.bytes.len() as u64;
                self.seen_chunks.lock().unwrap().push(chunk.bytes.len());
            }
        }
        Ok(TonicResponse::new(Entry {
            size: total,
            ..Default::default()
        }))
    }
}

#[tokio::test]
async fn grpc_virtax_backend_speaks_cluster_version_pool_events_and_chunked_fs_write() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let seen_chunks = Arc::new(Mutex::new(Vec::new()));

    let mock = MockVirtaxGrpc {
        leader: Control {
            name: "ctl-0".to_owned(),
            at: "127.0.0.1".to_owned(),
            ..Default::default()
        },
        seen_chunks: Arc::clone(&seen_chunks),
    };

    let srv_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(ClusterServer::new(mock.clone()))
            .add_service(FsServer::new(mock))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });

    let proof: AuthProof = "grpc-test-token".parse().unwrap();
    let client = VirtaxClient::connect_addresses_with_port(vec![addr], Some(proof), addr.port());
    assert!(client.wait_for_leader(Duration::from_secs(3)).await.is_some());

    let backend = GrpcVirtaxBackend::new(client);

    let ver = backend.cluster_version().await.expect("Cluster.Version");
    assert_eq!(ver.build, "v0.1.20");
    assert_eq!(ver.rules, 10);

    let pool = backend.cluster_pool().await.expect("Cluster.Pool");
    assert_eq!(pool.usable_bytes(), 60 * 1024 * 1024 * 1024);
    assert!((pool.utilization() - 0.2).abs() < 1e-6);

    let mut ev_rx = backend.subscribe_events(None).await.expect("Cluster.Events");
    let first_ev = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .expect("event timeout")
        .expect("event received");
    assert_eq!(
        first_ev,
        sluice_ctrl::ClusterEvent::MachineCreated {
            at: 42,
            machine: "mch_grpc_42".to_owned(),
        }
    );

    let data = vec![0xABu8; FS_WRITE_CHUNK_BYTES * 2 + 123];
    let write_report = backend
        .write_file_chunked("mch_grpc_42", "/tmp/blob.bin", &data, Some(0o600))
        .await
        .expect("Fs.Write chunked");
    assert_eq!(write_report.chunk_count, 3);
    assert_eq!(write_report.max_chunk_bytes, FS_WRITE_CHUNK_BYTES);
    assert_eq!(
        seen_chunks.lock().unwrap().as_slice(),
        &[FS_WRITE_CHUNK_BYTES, FS_WRITE_CHUNK_BYTES, 123]
    );

    srv_handle.abort();
}

#[derive(Clone)]
struct NotFoundVirtaxGrpc {
    leader: Control,
}

#[tonic::async_trait]
impl Cluster for NotFoundVirtaxGrpc {
    async fn leadership(
        &self,
        _request: TonicRequest<LeadershipRequest>,
    ) -> Result<TonicResponse<BoxStream<LeadershipAnswer>>, Status> {
        use tokio_stream::StreamExt as _;
        let leader = self.leader.clone();
        let initial = tokio_stream::iter(vec![Ok(LeadershipAnswer {
            leader: Some(leader),
        })]);
        let keep_open = tokio_stream::pending();
        Ok(TonicResponse::new(Box::pin(initial.chain(keep_open))))
    }
}

#[tonic::async_trait]
impl MachineRpc for NotFoundVirtaxGrpc {
    async fn get(
        &self,
        request: TonicRequest<MachineGetRequest>,
    ) -> Result<TonicResponse<Placed>, Status> {
        let id = request.into_inner().machine;
        if id == "mch_precond" {
            return Err(Status::failed_precondition("wrong phase"));
        }
        Err(Status::not_found(format!("NoSuchMachine: {id}")))
    }

    async fn start(
        &self,
        request: TonicRequest<StartRequest>,
    ) -> Result<TonicResponse<Wanted>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn stop(
        &self,
        request: TonicRequest<StopRequest>,
    ) -> Result<TonicResponse<Wanted>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn hibernate(
        &self,
        request: TonicRequest<HibernateRequest>,
    ) -> Result<TonicResponse<Wanted>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn wake(
        &self,
        request: TonicRequest<WakeRequest>,
    ) -> Result<TonicResponse<Wanted>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn remove(
        &self,
        request: TonicRequest<MachineRemoveRequest>,
    ) -> Result<TonicResponse<MachineRemoveAnswer>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn resize(
        &self,
        request: TonicRequest<ResizeRequest>,
    ) -> Result<TonicResponse<Placed>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }

    async fn capture(
        &self,
        request: TonicRequest<MachineCaptureRequest>,
    ) -> Result<TonicResponse<MachinePoint>, Status> {
        Err(Status::not_found(request.into_inner().machine))
    }
}

#[tonic::async_trait]
impl PointRpc for NotFoundVirtaxGrpc {
    async fn get(
        &self,
        request: TonicRequest<PointGetRequest>,
    ) -> Result<TonicResponse<MachinePoint>, Status> {
        Err(Status::not_found(request.into_inner().point))
    }

    async fn ready(
        &self,
        request: TonicRequest<PointReadyRequest>,
    ) -> Result<TonicResponse<MachinePoint>, Status> {
        Err(Status::not_found(request.into_inner().point))
    }

    async fn pin(
        &self,
        request: TonicRequest<PinRequest>,
    ) -> Result<TonicResponse<MachinePoint>, Status> {
        Err(Status::not_found(request.into_inner().point))
    }

    async fn unpin(
        &self,
        request: TonicRequest<UnpinRequest>,
    ) -> Result<TonicResponse<MachinePoint>, Status> {
        Err(Status::not_found(request.into_inner().point))
    }

    async fn remove(
        &self,
        request: TonicRequest<PointRemoveRequest>,
    ) -> Result<TonicResponse<PointRemoveAnswer>, Status> {
        Err(Status::not_found(request.into_inner().point))
    }
}

#[tonic::async_trait]
impl DiskRpc for NotFoundVirtaxGrpc {
    async fn copy(
        &self,
        request: TonicRequest<DiskCopyRequest>,
    ) -> Result<TonicResponse<MachineDisk>, Status> {
        Err(Status::not_found(request.into_inner().disk))
    }

    async fn ready(
        &self,
        request: TonicRequest<DiskReadyRequest>,
    ) -> Result<TonicResponse<MachineDisk>, Status> {
        Err(Status::not_found(request.into_inner().disk))
    }

    async fn remove(
        &self,
        request: TonicRequest<DiskRemoveRequest>,
    ) -> Result<TonicResponse<DiskRemoveAnswer>, Status> {
        Err(Status::not_found(request.into_inner().disk))
    }
}

#[tokio::test]
async fn grpc_virtax_backend_maps_not_found_to_typed_ctrl_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let mock = NotFoundVirtaxGrpc {
        leader: Control {
            name: "ctl-nf".to_owned(),
            at: "127.0.0.1".to_owned(),
            ..Default::default()
        },
    };

    let srv_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(ClusterServer::new(mock.clone()))
            .add_service(MachineServer::new(mock.clone()))
            .add_service(PointServer::new(mock.clone()))
            .add_service(DiskServer::new(mock))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });

    let proof: AuthProof = "grpc-nf-token".parse().unwrap();
    let client = VirtaxClient::connect_addresses_with_port(vec![addr], Some(proof), addr.port());
    assert!(client.wait_for_leader(Duration::from_secs(3)).await.is_some());
    let backend = GrpcVirtaxBackend::new(client);

    // Machine RPCs: Code::NotFound -> CtrlError::MachineNotFound; other codes -> BackendRpc.
    assert!(matches!(
        backend.get_machine("mch_missing").await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.start_machine("mch_missing").await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.stop_machine("mch_missing", true, None).await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.hibernate_machine("mch_missing").await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.wake_machine("mch_missing").await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.remove_machine("mch_missing").await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.resize_machine("mch_missing", Some(2), None).await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.capture_point("mch_missing", None, BTreeMap::new()).await,
        Err(CtrlError::MachineNotFound(ref id)) if id == "mch_missing"
    ));
    assert!(matches!(
        backend.get_machine("mch_precond").await,
        Err(CtrlError::BackendRpc { op: "Machine.Get", .. })
    ));

    // Point RPCs: Code::NotFound -> CtrlError::PointNotFound.
    assert!(matches!(
        backend.get_point("pnt_missing").await,
        Err(CtrlError::PointNotFound(ref id)) if id == "pnt_missing"
    ));
    assert!(matches!(
        backend.wait_point_ready("pnt_missing").await,
        Err(CtrlError::PointNotFound(ref id)) if id == "pnt_missing"
    ));
    assert!(matches!(
        backend.pin_point("pnt_missing", vec![]).await,
        Err(CtrlError::PointNotFound(ref id)) if id == "pnt_missing"
    ));
    assert!(matches!(
        backend.unpin_point("pnt_missing").await,
        Err(CtrlError::PointNotFound(ref id)) if id == "pnt_missing"
    ));
    assert!(matches!(
        backend.remove_point("pnt_missing").await,
        Err(CtrlError::PointNotFound(ref id)) if id == "pnt_missing"
    ));

    // Disk RPCs: Code::NotFound -> CtrlError::DiskNotFound.
    assert!(matches!(
        backend.copy_disk("dsk_missing", None, BTreeMap::new()).await,
        Err(CtrlError::DiskNotFound(ref id)) if id == "dsk_missing"
    ));
    assert!(matches!(
        backend.wait_disk_ready("dsk_missing").await,
        Err(CtrlError::DiskNotFound(ref id)) if id == "dsk_missing"
    ));
    assert!(matches!(
        backend.remove_disk("dsk_missing").await,
        Err(CtrlError::DiskNotFound(ref id)) if id == "dsk_missing"
    ));

    srv_handle.abort();
}
