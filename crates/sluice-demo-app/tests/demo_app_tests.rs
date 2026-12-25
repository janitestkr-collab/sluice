use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request as HttpRequest, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use sluice_demo_app::pb::echo::EchoMessage;
use sluice_demo_app::pb::echo::echo_client::EchoClient;
use sluice_demo_app::pb::health::HealthCheckRequest;
use sluice_demo_app::pb::health::health_check_response::ServingStatus;
use sluice_demo_app::pb::health::health_client::HealthClient;
use sluice_demo_app::{
    CowFixture, DEFAULT_COW_MIB, DemoAppConfig, PAGE_SIZE, parse_cli_args, start_demo_app,
    websocket_accept_key,
};
use sluice_proto::pb::sluice::probe::probe_client::ProbeClient;
use sluice_proto::pb::sluice::probe::{QuiesceRequest, StatusRequest};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn send_http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, http::HeaderMap, serde_json::Value) {
    let stream = TcpStream::connect(addr).await.expect("connect demo app");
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
    let headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    conn_task.abort();
    let json = serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

fn encode_client_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    frame
}

async fn read_server_ws_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await.expect("read ws hdr");
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    assert!(!masked, "server WS frames must be unmasked per RFC 6455");
    let len_code = hdr[1] & 0x7f;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await.expect("read len16");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await.expect("read len64");
            u64::from_be_bytes(ext) as usize
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await.expect("read payload");
    (opcode, payload)
}

#[test]
fn cow_fixture_is_64mib_deterministic_and_touches_every_page() {
    let f1 = CowFixture::new(DEFAULT_COW_MIB);
    assert_eq!(f1.len(), 64 * 1024 * 1024);
    assert_eq!(f1.page_count(), (64 * 1024 * 1024) / PAGE_SIZE);

    // Every single 4 KiB page must contain non-zero deterministic bytes so physical pages are resident.
    for page_idx in 0..f1.page_count() {
        let base = page_idx * PAGE_SIZE;
        let head = &f1.bytes()[base..base + 8];
        let tail = &f1.bytes()[base + PAGE_SIZE - 8..base + PAGE_SIZE];
        assert!(
            head.iter().any(|&b| b != 0) && tail.iter().any(|&b| b != 0),
            "page {page_idx} must be deterministically populated"
        );
    }

    let f2 = CowFixture::new(DEFAULT_COW_MIB);
    assert_eq!(f1.checksum_hex(), f2.checksum_hex());
    assert_eq!(f1.sample_u64(0), f2.sample_u64(0));
    assert_eq!(f1.sample_u64(4096), f2.sample_u64(4096));

    // CLI supports configurable --cow-mib and revision flags.
    let cfg = parse_cli_args([
        "sluice-demo-app",
        "--listen=127.0.0.1:9090",
        "--cow-mib=16",
        "--revision=v2",
        "--machine-id=mch_demo",
    ])
    .expect("parse demo-app cli");
    assert_eq!(cfg.listen_addr, "127.0.0.1:9090".parse().unwrap());
    assert_eq!(cfg.cow_mib, 16);
    assert_eq!(cfg.revision, "v2");
    assert_eq!(cfg.machine_id, "mch_demo");
}

#[test]
fn websocket_accept_key_matches_rfc6455_test_vector() {
    assert_eq!(
        websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[tokio::test]
async fn serves_http1_h2c_grpc_bidi_websocket_fault_toggle_and_escape_probe_on_single_port() {
    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    std::fs::write(&restored_path, "3 carried\n").expect("write restored");

    let app = start_demo_app(DemoAppConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        cow_mib: 1,
        revision: "v2-canary".to_owned(),
        machine_id: "mch_demo_01".to_owned(),
        restored_path,
    })
    .await
    .expect("start demo app");
    let addr = app.local_addr();

    // 1. HTTP/1.1 /health, /work, /slow
    let (health_status, health_headers, health_json) =
        send_http(addr, Method::GET, "/health", None).await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(
        health_headers
            .get("x-sluice-revision")
            .and_then(|v| v.to_str().ok()),
        Some("v2-canary")
    );
    assert_eq!(health_json["ok"], true);
    assert_eq!(health_json["cow_bytes"], 1024 * 1024);
    assert_eq!(health_json["restored_seq"], 3);
    assert_eq!(health_json["restored_why"], "carried");

    let (work_status, _, work_json) = send_http(addr, Method::GET, "/work", None).await;
    assert_eq!(work_status, StatusCode::OK);
    assert_eq!(work_json["ok"], true);
    assert_eq!(work_json["revision"], "v2-canary");

    let t0 = Instant::now();
    let (slow_status, _, slow_json) =
        send_http(addr, Method::GET, "/slow?delay_ms=60", None).await;
    assert_eq!(slow_status, StatusCode::OK);
    assert_eq!(slow_json["delayed_ms"], 60);
    assert!(
        t0.elapsed() >= Duration::from_millis(45),
        "expected /slow to wait ~60ms, elapsed {:?}",
        t0.elapsed()
    );

    // 2. h2c gRPC sluice.probe.Probe/{Status,Quiesce} on the SAME port
    let endpoint = format!("http://{addr}");
    let mut probe_client = ProbeClient::connect(endpoint.clone())
        .await
        .expect("connect h2c ProbeClient");
    let status_reply = probe_client
        .status(StatusRequest {})
        .await
        .expect("Probe/Status")
        .into_inner();
    assert_eq!(status_reply.machine_id, "mch_demo_01");
    assert_eq!(status_reply.restored_seq, 3);
    assert_eq!(status_reply.restored_why, "carried");
    assert!(status_reply.app_listening);

    let quiesce_reply = probe_client
        .quiesce(QuiesceRequest { timeout_ms: 250 })
        .await
        .expect("Probe/Quiesce")
        .into_inner();
    assert!(quiesce_reply.ready_for_capture);

    // 3. h2c gRPC bidirectional streaming Echo/BidiEcho returning grpc-status: 0
    let mut echo_client = EchoClient::connect(endpoint.clone())
        .await
        .expect("connect h2c EchoClient");
    let outbound = tokio_stream::iter(vec![
        EchoMessage {
            seq: 1,
            payload: "alpha".to_owned(),
            delay_ms: 0,
        },
        EchoMessage {
            seq: 2,
            payload: "beta".to_owned(),
            delay_ms: 5,
        },
        EchoMessage {
            seq: 3,
            payload: "gamma".to_owned(),
            delay_ms: 0,
        },
    ]);
    let mut stream = echo_client
        .bidi_echo(outbound)
        .await
        .expect("BidiEcho RPC")
        .into_inner();
    let mut echoed = Vec::new();
    while let Some(msg) = stream.message().await.expect("BidiEcho frame ok") {
        echoed.push((msg.seq, msg.payload));
    }
    assert_eq!(
        echoed,
        vec![
            (1, "alpha".to_owned()),
            (2, "beta".to_owned()),
            (3, "gamma".to_owned()),
        ]
    );
    // Clean end-of-stream with no error status confirms grpc-status: 0.
    let trailers = stream.trailers().await.expect("trailers ok");
    if let Some(meta) = trailers
        && let Some(code) = meta.get("grpc-status")
    {
        assert_eq!(code.to_str().unwrap(), "0");
    }

    // 4. WebSocket echo (/ws) on the SAME port (text, binary, ping->pong, close)
    {
        let raw_stream = TcpStream::connect(addr).await.expect("connect ws");
        let (read_half, mut write_half) = raw_stream.into_split();
        let mut reader = BufReader::new(read_half);

        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let upgrade_req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        write_half
            .write_all(upgrade_req.as_bytes())
            .await
            .expect("write upgrade");
        write_half.flush().await.expect("flush upgrade");

        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("read status line");
        assert!(
            status_line.contains("101"),
            "expected 101 Switching Protocols, got {status_line:?}"
        );
        let mut saw_accept = false;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read header");
            if line == "\r\n" {
                break;
            }
            if line
                .to_ascii_lowercase()
                .starts_with("sec-websocket-accept:")
            {
                assert!(line.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
                saw_accept = true;
            }
        }
        assert!(saw_accept, "missing Sec-WebSocket-Accept header");

        // Send masked text frame (including >125 bytes to verify 16-bit extended length!).
        let long_msg = "sluice-ws-echo-".repeat(12);
        write_half
            .write_all(&encode_client_ws_frame(0x1, long_msg.as_bytes()))
            .await
            .unwrap();
        let (op, data) = read_server_ws_frame(&mut reader).await;
        assert_eq!(op, 0x1);
        assert_eq!(data, long_msg.as_bytes());

        // Send binary frame and verify exact echo.
        let bin_payload = [0x00u8, 0xFF, 0x42, 0x13, 0x37];
        write_half
            .write_all(&encode_client_ws_frame(0x2, &bin_payload))
            .await
            .unwrap();
        let (op_bin, echoed_bin) = read_server_ws_frame(&mut reader).await;
        assert_eq!(op_bin, 0x2);
        assert_eq!(echoed_bin, bin_payload);

        // Send Ping -> expect Pong with identical payload.
        write_half
            .write_all(&encode_client_ws_frame(0x9, b"keepalive"))
            .await
            .unwrap();
        let (op_pong, pong_data) = read_server_ws_frame(&mut reader).await;
        assert_eq!(op_pong, 0xA);
        assert_eq!(pong_data, b"keepalive");

        // Send Close -> expect Close reply.
        write_half
            .write_all(&encode_client_ws_frame(0x8, &[]))
            .await
            .unwrap();
        let (op_close, _) = read_server_ws_frame(&mut reader).await;
        assert_eq!(op_close, 0x8);
    }

    // 5. /admin/fault toggle: 100% fault -> HTTP 500 (/work and /slow) + gRPC INTERNAL
    let (f_get_status, _, f_get_json) = send_http(addr, Method::GET, "/admin/fault", None).await;
    assert_eq!(f_get_status, StatusCode::OK);
    assert_eq!(f_get_json["enabled"], false);

    let (f_on_status, _, f_on_json) = send_http(
        addr,
        Method::POST,
        "/admin/fault",
        Some(br#"{"enabled":true}"#.to_vec()),
    )
    .await;
    assert_eq!(f_on_status, StatusCode::OK);
    assert_eq!(f_on_json["enabled"], true);

    let (faulted_http, _, _) = send_http(addr, Method::GET, "/work", None).await;
    assert_eq!(faulted_http, StatusCode::INTERNAL_SERVER_ERROR);
    let (faulted_slow, _, _) = send_http(addr, Method::GET, "/slow?delay_ms=10", None).await;
    assert_eq!(faulted_slow, StatusCode::INTERNAL_SERVER_ERROR);

    let grpc_err = echo_client
        .bidi_echo(tokio_stream::iter(vec![EchoMessage {
            seq: 1,
            payload: "should-fail".to_owned(),
            delay_ms: 0,
        }]))
        .await
        .expect_err("gRPC BidiEcho must return INTERNAL when fault toggle is enabled");
    assert_eq!(grpc_err.code(), tonic::Code::Internal);

    // Partial deterministic 25% fault rate for canary SLO proof (5 out of 20 requests fail).
    let (f_25_status, _, _) = send_http(
        addr,
        Method::POST,
        "/admin/fault",
        Some(br#"{"enabled":true,"rate":0.25}"#.to_vec()),
    )
    .await;
    assert_eq!(f_25_status, StatusCode::OK);
    let mut http_500_count = 0usize;
    for _ in 0..20 {
        let (code, _, _) = send_http(addr, Method::GET, "/work", None).await;
        if code == StatusCode::INTERNAL_SERVER_ERROR {
            http_500_count += 1;
        } else {
            assert_eq!(code, StatusCode::OK);
        }
    }
    assert_eq!(http_500_count, 5, "expected exact 25% (5/20) fault rate");

    // Disable fault toggle -> both HTTP /work and gRPC BidiEcho recover immediately.
    let (f_off_status, _, f_off_json) = send_http(
        addr,
        Method::POST,
        "/admin/fault",
        Some(br#"{"enabled":false}"#.to_vec()),
    )
    .await;
    assert_eq!(f_off_status, StatusCode::OK);
    assert_eq!(f_off_json["enabled"], false);
    let (recovered_http, _, _) = send_http(addr, Method::GET, "/work", None).await;
    assert_eq!(recovered_http, StatusCode::OK);
    let mut recovered_stream = echo_client
        .bidi_echo(tokio_stream::iter(vec![EchoMessage {
            seq: 99,
            payload: "recovered".to_owned(),
            delay_ms: 0,
        }]))
        .await
        .expect("gRPC BidiEcho recovers when fault disabled")
        .into_inner();
    let msg = recovered_stream
        .message()
        .await
        .expect("frame ok")
        .expect("one frame");
    assert_eq!(msg.seq, 99);
    assert_eq!(msg.payload, "recovered");

    // 6. /admin/escape outbound TCP probe: blocked (closed port -> 200 blocked:true) vs open (500 blocked:false)
    let temp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp");
    let open_addr = temp_listener.local_addr().unwrap();
    let (open_status, _, open_json) = send_http(
        addr,
        Method::GET,
        &format!("/admin/escape?target={open_addr}&timeout_ms=500"),
        None,
    )
    .await;
    assert_eq!(open_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(open_json["blocked"], false);

    drop(temp_listener);
    let (blocked_status, _, blocked_json) = send_http(
        addr,
        Method::GET,
        &format!("/admin/escape?target={open_addr}&timeout_ms=500"),
        None,
    )
    .await;
    assert_eq!(blocked_status, StatusCode::OK);
    assert_eq!(blocked_json["blocked"], true);

    app.shutdown();
}

#[tokio::test]
async fn grpc_health_v1_check_and_watch_serve_status_and_admin_health_toggle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    let app = start_demo_app(DemoAppConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        cow_mib: 1,
        revision: "v8-health".to_owned(),
        machine_id: "mch_health_01".to_owned(),
        restored_path,
    })
    .await
    .expect("start demo app");
    let addr = app.local_addr();
    let endpoint = format!("http://{addr}");

    let mut health = HealthClient::connect(endpoint)
        .await
        .expect("connect h2c HealthClient");

    // Overall server health and known service names report SERVING.
    for svc in ["", "sluice.echo.Echo", "sluice.probe.Probe"] {
        let reply = health
            .check(HealthCheckRequest {
                service: svc.to_owned(),
            })
            .await
            .expect("grpc.health.v1.Health/Check ok")
            .into_inner();
        assert_eq!(reply.status, ServingStatus::Serving as i32);
    }

    // Unknown service name returns gRPC NOT_FOUND per standard health checking protocol.
    let err = health
        .check(HealthCheckRequest {
            service: "unknown.Service".to_owned(),
        })
        .await
        .expect_err("unknown service must return NOT_FOUND");
    assert_eq!(err.code(), tonic::Code::NotFound);

    // Toggle NOT_SERVING via /admin/health and confirm Check & Watch reflect NOT_SERVING.
    let (h_status, _, h_json) = send_http(
        addr,
        Method::POST,
        "/admin/health",
        Some(br#"{"serving":false}"#.to_vec()),
    )
    .await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(h_json["serving"], false);
    assert_eq!(h_json["grpc_status"], "NOT_SERVING");

    let not_serving = health
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("NOT_SERVING check ok")
        .into_inner();
    assert_eq!(not_serving.status, ServingStatus::NotServing as i32);

    let mut watch_stream = health
        .watch(HealthCheckRequest {
            service: "sluice.echo.Echo".to_owned(),
        })
        .await
        .expect("Watch stream ok")
        .into_inner();
    let first = watch_stream
        .message()
        .await
        .expect("watch message ok")
        .expect("initial watch status");
    assert_eq!(first.status, ServingStatus::NotServing as i32);

    // Restore SERVING via RunningDemoApp handle and re-verify.
    app.set_serving(true);
    assert!(app.is_serving());
    let recovered = health
        .check(HealthCheckRequest {
            service: "sluice.echo.Echo".to_owned(),
        })
        .await
        .expect("recovered Check ok")
        .into_inner();
    assert_eq!(recovered.status, ServingStatus::Serving as i32);

    app.shutdown();
}
