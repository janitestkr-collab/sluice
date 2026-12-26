use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request as HttpRequest, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use prost::Message as _;
use sluice_hostd::{
    BeaconForwarder, DEFAULT_GUEST_SERVICE, DEFAULT_HOSTD_PORT, DEFAULT_MAX_CONNS_PER_IP,
    HostdConfig, PROBE_QUIESCE_METHOD, PROBE_STATUS_METHOD, WorkerHostedClient, load_config,
    parse_cli_args, resolve_listen_addr, start_hostd_server, start_hostd_server_with_limits,
};
use sluice_proto::ReadyBeaconRequest;
use sluice_proto::pb::sluice::probe::{QuiesceReply, QuiesceRequest, StatusReply, StatusRequest};
use sluice_proto::pb::virtax::cluster::hosted_server::{Hosted, HostedServer};
use sluice_proto::pb::virtax::cluster::{
    HostedCallRequest, HostedCallStart, HostedChunk, Placed, WhoIsRequest, hosted_call_request,
};
use sluice_sys::beacon::{DEFAULT_MAX_CLOCK_SKEW_MS, HmacBeaconAuth, LoopbackBeaconServer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::BoxStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};

#[derive(Clone, Default)]
struct MockWorkerHosted {
    by_ip: Arc<Mutex<HashMap<String, Placed>>>,
    calls: Arc<Mutex<Vec<(String, String, String)>>>,
}

#[tonic::async_trait]
impl Hosted for MockWorkerHosted {
    async fn who_is(&self, request: Request<WhoIsRequest>) -> Result<Response<Placed>, Status> {
        let addr = request.into_inner().address;
        let map = self.by_ip.lock().unwrap();
        map.get(&addr)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::not_found(format!("no machine on this worker has {addr}")))
    }

    async fn call(
        &self,
        request: Request<Streaming<HostedCallRequest>>,
    ) -> Result<Response<BoxStream<HostedChunk>>, Status> {
        let mut stream = request.into_inner();
        let Some(HostedCallRequest {
            request:
                Some(hosted_call_request::Request::Start(HostedCallStart {
                    machine,
                    service,
                    method,
                })),
        }) = stream.message().await?
        else {
            return Err(Status::invalid_argument("missing Start message"));
        };

        let mut req_bytes = Vec::new();
        while let Some(msg) = stream.message().await? {
            if let Some(hosted_call_request::Request::Chunk(chunk)) = msg.request {
                req_bytes.extend_from_slice(&chunk.bytes);
            }
        }

        self.calls
            .lock()
            .unwrap()
            .push((machine.clone(), service.clone(), method.clone()));

        let reply_bytes = match method.as_str() {
            PROBE_STATUS_METHOD => {
                let _ = StatusRequest::decode(req_bytes.as_slice())
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                StatusReply {
                    machine_id: machine,
                    restored_seq: 4,
                    restored_why: "carried".to_owned(),
                    app_listening: true,
                    hook_count: 2,
                }
                .encode_to_vec()
            }
            PROBE_QUIESCE_METHOD => {
                let req = QuiesceRequest::decode(req_bytes.as_slice())
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                QuiesceReply {
                    ready_for_capture: req.timeout_ms > 0,
                }
                .encode_to_vec()
            }
            other => {
                return Err(Status::unimplemented(format!("unknown method {other}")));
            }
        };

        let out = tokio_stream::iter(vec![Ok(HostedChunk { bytes: reply_bytes })]);
        Ok(Response::new(Box::pin(out)))
    }
}

async fn spawn_mock_worker(mock: MockWorkerHosted) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind worker");
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(HostedServer::new(mock))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (addr, handle)
}

async fn send_http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, serde_json::Value) {
    let stream = TcpStream::connect(addr).await.expect("connect hostd");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = HttpRequest::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, addr.to_string())
        .header(http::header::CONNECTION, "close");
    if body.is_some() {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
    }
    let req = builder
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .unwrap();
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    conn_task.abort();
    let json = serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[test]
fn parses_virtax_host_service_cli_flags_and_config_defaults() {
    let flags = parse_cli_args([
        "sluice-hostd",
        "--listen=10.64.255.205",
        "--config=/var/lib/virtax/services/host/sluice-hostd/config.json",
        "--worker=/var/lib/virtax/services/host/sluice-hostd/worker.sock",
    ])
    .expect("parse equals-style virtax flags");
    assert_eq!(flags.listen_raw, "10.64.255.205");
    assert_eq!(
        flags.config_path,
        PathBuf::from("/var/lib/virtax/services/host/sluice-hostd/config.json")
    );
    assert_eq!(
        flags.worker_endpoint,
        "/var/lib/virtax/services/host/sluice-hostd/worker.sock"
    );

    let resolved = resolve_listen_addr(&flags.listen_raw, flags.port_override, DEFAULT_HOSTD_PORT)
        .expect("resolve bare IP with default port 7490");
    assert_eq!(resolved, "10.64.255.205:7490".parse::<SocketAddr>().unwrap());

    let explicit = resolve_listen_addr("127.0.0.1:8490", None, DEFAULT_HOSTD_PORT)
        .expect("resolve explicit ip:port");
    assert_eq!(explicit, "127.0.0.1:8490".parse::<SocketAddr>().unwrap());

    let dir = tempfile::tempdir().expect("tempdir");
    let null_cfg_path = dir.path().join("null.json");
    std::fs::write(&null_cfg_path, "null").expect("write null config");
    let loaded = load_config(&null_cfg_path).expect("null config loads defaults");
    assert_eq!(loaded, HostdConfig::default());

    let custom_cfg_path = dir.path().join("custom.json");
    std::fs::write(
        &custom_cfg_path,
        r#"{"port":7499,"loopback_beacon_addr":"127.0.0.1:9481","guest_service_name":"sluice-guestd"}"#,
    )
    .expect("write custom config");
    let custom = load_config(&custom_cfg_path).expect("custom config");
    assert_eq!(custom.port, 7499);
    assert_eq!(
        custom.loopback_beacon_addr,
        Some("127.0.0.1:9481".parse().unwrap())
    );

    // Space-separated flags + --port override + missing flag errors.
    let spaced = parse_cli_args([
        "sluice-hostd",
        "--listen",
        "10.64.255.205",
        "--config",
        "/etc/hostd.json",
        "--worker",
        "/run/worker.sock",
        "--port",
        "7495",
    ])
    .expect("parse space-separated flags");
    assert_eq!(spaced.port_override, Some(7495));
    assert_eq!(
        resolve_listen_addr(&spaced.listen_raw, spaced.port_override, DEFAULT_HOSTD_PORT).unwrap(),
        "10.64.255.205:7495".parse::<SocketAddr>().unwrap()
    );
    assert!(parse_cli_args(["sluice-hostd", "--listen=10.64.255.205"]).is_err());

    let short_secret_cfg = HostdConfig {
        hmac_secret: Some("too-short-secret".to_owned()),
        ..Default::default()
    };
    assert!(
        BeaconForwarder::from_config(&short_secret_cfg).is_err(),
        "secrets shorter than 32 bytes must be rejected"
    );

    let secret_cfg = HostdConfig {
        hmac_secret: Some("inline-test-secret-key-32-bytes!".to_owned()),
        ..Default::default()
    };
    let fwd = BeaconForwarder::from_config(&secret_cfg).expect("from_config");
    assert!(fwd.uds_path().is_some());
}

#[tokio::test]
async fn ready_endpoint_verifies_whois_rejects_spoof_with_403_and_forwards_valid_beacon() {
    // 1. Start mock Virtax worker Hosted gRPC service binding 127.0.0.1 -> mch_real.
    let worker_mock = MockWorkerHosted::default();
    worker_mock.by_ip.lock().unwrap().insert(
        "127.0.0.1".to_owned(),
        Placed {
            id: "mch_real".to_owned(),
            name: "payments-v2".to_owned(),
            labels: HashMap::from([
                ("sluice.managed".to_owned(), "true".to_owned()),
                ("sluice.service".to_owned(), "payments-grpc".to_owned()),
            ]),
            ..Default::default()
        },
    );
    let (worker_addr, worker_task) = spawn_mock_worker(worker_mock.clone()).await;

    // 2. Start real sluice-sys LoopbackBeaconServer representing sluiced.
    let hmac = HmacBeaconAuth::new(b"hostd-test-beacon-secret-32bytes").unwrap();
    let (beacon_srv, mut beacon_rx) = LoopbackBeaconServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        hmac.clone(),
        DEFAULT_MAX_CLOCK_SKEW_MS,
    )
    .await
    .expect("bind loopback beacon server");

    let worker_client =
        WorkerHostedClient::connect_uri(&format!("http://{worker_addr}"), Duration::from_secs(2))
            .expect("connect worker client");
    let forwarder = BeaconForwarder::new(
        None,
        Some(beacon_srv.local_addr()),
        Some(hmac),
        Duration::from_secs(2),
    );

    let hostd = start_hostd_server(
        "127.0.0.1:0".parse().unwrap(),
        worker_client,
        forwarder,
        DEFAULT_GUEST_SERVICE.to_owned(),
    )
    .await
    .expect("start hostd");
    let hostd_addr = hostd.local_addr();

    // Health check succeeds.
    let (health_status, health_body) = send_http(hostd_addr, Method::GET, "/healthz", None).await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body["ok"], true);

    // 3. SPOOF ATTEMPT: caller IP maps to mch_real, payload claims mch_victim -> 403 FORBIDDEN!
    let spoof_payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine: "mch_victim".to_owned(),
        restored_seq: 9,
        restored_why: "carried".to_owned(),
        app_port: 8080,
        app_ready: true,
    })
    .unwrap();
    let (spoof_status, spoof_body) =
        send_http(hostd_addr, Method::POST, "/v1/ready", Some(spoof_payload)).await;
    assert_eq!(spoof_status, StatusCode::FORBIDDEN);
    assert_eq!(spoof_body["verified"], false);
    assert_eq!(spoof_body["error"], "spoofed_machine_id");
    assert!(
        tokio::time::timeout(Duration::from_millis(80), beacon_rx.recv())
            .await
            .is_err(),
        "spoofed beacon must never be forwarded to sluiced"
    );

    // 4. VALID BEACON: claimed_machine == placed.id ("mch_real") -> 200 OK + forwarded BeaconEvent!
    let valid_payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine: "mch_real".to_owned(),
        restored_seq: 4,
        restored_why: "carried".to_owned(),
        app_port: 8080,
        app_ready: true,
    })
    .unwrap();
    let (ok_status, ok_body) =
        send_http(hostd_addr, Method::POST, "/v1/ready", Some(valid_payload)).await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_body["verified"], true);
    assert_eq!(ok_body["forwarded"], true);
    assert_eq!(ok_body["machine_id"], "mch_real");

    let received = tokio::time::timeout(Duration::from_secs(2), beacon_rx.recv())
        .await
        .expect("timed out waiting for forwarded beacon")
        .expect("beacon channel open");
    assert_eq!(received.machine_id, "mch_real");
    assert_eq!(received.overlay_ip, Ipv4Addr::LOCALHOST);
    assert_eq!(received.app_port, 8080);
    assert!(received.app_ready);
    assert_eq!(received.restored_seq, 4);
    assert_eq!(received.restored_why, "carried");
    assert_eq!(received.labels.get("sluice.service").map(String::as_str), Some("payments-grpc"));
    assert!(received.verified_at_ns > 0);

    // 4b. CARRIED FORK BEACON (empty claimed_machine + restored_why == "carried") resolves
    // authoritative placed.id from Hosted/WhoIs(peer_ip) -> 200 OK + forwarded!
    let carried_payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine: String::new(),
        restored_seq: 5,
        restored_why: "carried".to_owned(),
        app_port: 8080,
        app_ready: true,
    })
    .unwrap();
    let (carried_status, carried_body) =
        send_http(hostd_addr, Method::POST, "/v1/ready", Some(carried_payload)).await;
    assert_eq!(carried_status, StatusCode::OK);
    assert_eq!(carried_body["verified"], true);
    assert_eq!(carried_body["forwarded"], true);
    assert_eq!(carried_body["machine_id"], "mch_real");

    let carried_event = tokio::time::timeout(Duration::from_secs(2), beacon_rx.recv())
        .await
        .expect("timed out waiting for carried beacon")
        .expect("beacon channel open");
    assert_eq!(carried_event.machine_id, "mch_real");
    assert_eq!(carried_event.restored_seq, 5);
    assert_eq!(carried_event.restored_why, "carried");

    // 4c. Empty claimed_machine with non-"carried" restored_why is rejected with 400 BAD_REQUEST.
    let empty_wake_payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine: String::new(),
        restored_seq: 6,
        restored_why: "wake".to_owned(),
        app_port: 8080,
        app_ready: true,
    })
    .unwrap();
    let (empty_wake_status, empty_wake_body) =
        send_http(hostd_addr, Method::POST, "/v1/ready", Some(empty_wake_payload)).await;
    assert_eq!(empty_wake_status, StatusCode::BAD_REQUEST);
    assert_eq!(empty_wake_body["error"], "invalid_beacon_fields");

    // 5. UNKNOWN PEER IP: remove 127.0.0.1 from worker table -> 403 FORBIDDEN!
    worker_mock.by_ip.lock().unwrap().clear();
    let unknown_payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine: "mch_real".to_owned(),
        restored_seq: 5,
        restored_why: "wake".to_owned(),
        app_port: 8080,
        app_ready: true,
    })
    .unwrap();
    let (unknown_status, unknown_body) = send_http(
        hostd_addr,
        Method::POST,
        "/v1/ready",
        Some(unknown_payload),
    )
    .await;
    assert_eq!(unknown_status, StatusCode::FORBIDDEN);
    assert_eq!(unknown_body["error"], "caller_not_verified");

    // 6. Malformed body -> 400 BAD_REQUEST.
    let (bad_status, _) = send_http(
        hostd_addr,
        Method::POST,
        "/v1/ready",
        Some(b"not-json".to_vec()),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    hostd.shutdown();
    beacon_srv.shutdown();
    worker_task.abort();
}

#[tokio::test]
async fn hosted_call_proxies_guest_probe_status_and_quiesce() {
    let worker_mock = MockWorkerHosted::default();
    worker_mock.by_ip.lock().unwrap().insert(
        "127.0.0.1".to_owned(),
        Placed {
            id: "mch_probe_target".to_owned(),
            name: "api-v1".to_owned(),
            ..Default::default()
        },
    );
    let (worker_addr, worker_task) = spawn_mock_worker(worker_mock.clone()).await;

    let worker_client =
        WorkerHostedClient::connect_uri(&format!("http://{worker_addr}"), Duration::from_secs(2))
            .expect("connect worker client");

    // Direct Hosted/Call client methods work end-to-end.
    let status_reply = worker_client
        .probe_guest_status("mch_probe_target", DEFAULT_GUEST_SERVICE)
        .await
        .expect("probe_guest_status");
    assert_eq!(status_reply.machine_id, "mch_probe_target");
    assert_eq!(status_reply.restored_seq, 4);
    assert_eq!(status_reply.restored_why, "carried");
    assert!(status_reply.app_listening);
    assert_eq!(status_reply.hook_count, 2);

    let quiesce_reply = worker_client
        .quiesce_guest("mch_probe_target", DEFAULT_GUEST_SERVICE, 500)
        .await
        .expect("quiesce_guest");
    assert!(quiesce_reply.ready_for_capture);

    // HTTP /v1/probe resolves caller via WhoIs and proxies Hosted/Call to guest service.
    let forwarder = BeaconForwarder::new(None, None, None, Duration::from_secs(1));
    let hostd = start_hostd_server(
        "127.0.0.1:0".parse().unwrap(),
        worker_client,
        forwarder,
        DEFAULT_GUEST_SERVICE.to_owned(),
    )
    .await
    .expect("start hostd");

    let (probe_status, probe_json) =
        send_http(hostd.local_addr(), Method::GET, "/v1/probe", None).await;
    assert_eq!(probe_status, StatusCode::OK);
    assert_eq!(probe_json["machine_id"], "mch_probe_target");
    assert_eq!(probe_json["restored_seq"], 4);
    assert_eq!(probe_json["app_listening"], true);

    // HTTP /v1/quiesce resolves caller via WhoIs and proxies Probe/Quiesce.
    let (quiesce_status, quiesce_json) = send_http(
        hostd.local_addr(),
        Method::POST,
        "/v1/quiesce",
        Some(br#"{"timeout_ms":500}"#.to_vec()),
    )
    .await;
    assert_eq!(quiesce_status, StatusCode::OK);
    assert_eq!(quiesce_json["machine_id"], "mch_probe_target");
    assert_eq!(quiesce_json["ready_for_capture"], true);

    // Unknown caller cannot invoke /v1/probe or /v1/quiesce (403 FORBIDDEN).
    worker_mock.by_ip.lock().unwrap().clear();
    let (denied_probe, _) = send_http(hostd.local_addr(), Method::GET, "/v1/probe", None).await;
    assert_eq!(denied_probe, StatusCode::FORBIDDEN);
    let (denied_quiesce, _) =
        send_http(hostd.local_addr(), Method::POST, "/v1/quiesce", None).await;
    assert_eq!(denied_quiesce, StatusCode::FORBIDDEN);

    let recorded_calls = worker_mock.calls.lock().unwrap();
    assert_eq!(recorded_calls.len(), 4);
    assert_eq!(
        recorded_calls[2],
        (
            "mch_probe_target".to_owned(),
            DEFAULT_GUEST_SERVICE.to_owned(),
            PROBE_STATUS_METHOD.to_owned()
        )
    );
    assert_eq!(
        recorded_calls[3],
        (
            "mch_probe_target".to_owned(),
            DEFAULT_GUEST_SERVICE.to_owned(),
            PROBE_QUIESCE_METHOD.to_owned()
        )
    );

    hostd.shutdown();
    worker_task.abort();
}

#[tokio::test]
async fn hostd_enforces_header_read_timeout_and_connection_semaphore() {
    let worker_mock = MockWorkerHosted::default();
    let (worker_addr, worker_task) = spawn_mock_worker(worker_mock).await;
    let worker_client =
        WorkerHostedClient::connect_uri(&format!("http://{worker_addr}"), Duration::from_secs(2))
            .expect("connect worker client");
    let forwarder = BeaconForwarder::new(None, None, None, Duration::from_secs(1));

    let hostd = start_hostd_server_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        worker_client,
        forwarder,
        DEFAULT_GUEST_SERVICE.to_owned(),
        Duration::from_millis(80),
        2,
    )
    .await
    .expect("start hostd with limits");
    let hostd_addr = hostd.local_addr();

    // Open 2 stalled Slowloris TCP connections saturating the Semaphore(2).
    let mut slow1 = TcpStream::connect(hostd_addr).await.unwrap();
    let mut slow2 = TcpStream::connect(hostd_addr).await.unwrap();

    // Once the 80ms header_read_timeout fires, both Slowloris sockets are closed cleanly
    // and permits are released so a legitimate /healthz request succeeds immediately.
    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];
    let r1 = tokio::time::timeout(Duration::from_secs(1), slow1.read(&mut buf1))
        .await
        .expect("slow1 must time out and close");
    let r2 = tokio::time::timeout(Duration::from_secs(1), slow2.read(&mut buf2))
        .await
        .expect("slow2 must time out and close");
    assert!(r1.is_ok());
    assert!(r2.is_ok());

    let (status, body) = send_http(hostd_addr, Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    hostd.shutdown();
    worker_task.abort();
}

#[tokio::test]
async fn hostd_disables_keep_alive_and_enforces_per_ip_connection_cap() {
    let worker_mock = MockWorkerHosted::default();
    let (worker_addr, worker_task) = spawn_mock_worker(worker_mock).await;
    let worker_client =
        WorkerHostedClient::connect_uri(&format!("http://{worker_addr}"), Duration::from_secs(2))
            .expect("connect worker client");
    let forwarder = BeaconForwarder::new(None, None, None, Duration::from_secs(1));

    let hostd = start_hostd_server_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        worker_client,
        forwarder,
        DEFAULT_GUEST_SERVICE.to_owned(),
        Duration::from_secs(2),
        16,
    )
    .await
    .expect("start hostd");
    let hostd_addr = hostd.local_addr();

    // 1. HTTP/1.1 keep-alive is disabled: server closes socket right after a single response.
    let mut ka_stream = TcpStream::connect(hostd_addr).await.unwrap();
    ka_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = String::new();
    tokio::time::timeout(Duration::from_secs(1), ka_stream.read_to_string(&mut raw_resp))
        .await
        .expect("server must close connection after response (keep_alive=false)")
        .expect("read response");
    assert!(raw_resp.contains("200 OK"), "unexpected response: {raw_resp}");

    // 2. Per-IP concurrency cap (DEFAULT_MAX_CONNS_PER_IP = 4): holding 4 idle sockets from
    // 127.0.0.1 causes the 5th socket from the same IP to be dropped immediately even though
    // global max_concurrent_conns is 16.
    assert_eq!(DEFAULT_MAX_CONNS_PER_IP, 4);
    let mut held = Vec::new();
    for _ in 0..DEFAULT_MAX_CONNS_PER_IP {
        let mut s = TcpStream::connect(hostd_addr).await.unwrap();
        // Send partial request line so server holds the connection open waiting for headers.
        s.write_all(b"GET /healthz ").await.unwrap();
        held.push(s);
    }
    // Give the accept loop a moment to admit all 4 sockets.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut fifth = TcpStream::connect(hostd_addr).await.unwrap();
    let _ = fifth
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut fifth_buf = Vec::new();
    let fifth_res = tokio::time::timeout(Duration::from_millis(400), fifth.read_to_end(&mut fifth_buf))
        .await
        .expect("5th connection from same IP must close promptly");
    let rejected = fifth_res.is_err() || fifth_buf.is_empty();
    assert!(
        rejected,
        "5th concurrent connection from same IP must be dropped, got: {:?}",
        String::from_utf8_lossy(&fifth_buf)
    );

    // Dropping the held sockets frees per-IP slots immediately.
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (status, body) = send_http(hostd_addr, Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    hostd.shutdown();
    worker_task.abort();
}
