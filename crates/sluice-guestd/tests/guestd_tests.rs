use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sluice_guestd::{
    DEFAULT_APP_PORT, DEFAULT_HOSTD_URL, DEFAULT_RESTORED_PATH, GuestService, GuestdConfig,
    GuestdError, RestoredInfo, check_local_app_ready, parse_cli_args, parse_restored_contents,
    push_readiness_beacon, read_restored_file, read_restored_file_strict,
};
use sluice_proto::ReadyBeaconRequest;
use sluice_proto::pb::sluice::probe::probe_client::ProbeClient;
use sluice_proto::pb::sluice::probe::probe_server::ProbeServer;
use sluice_proto::pb::sluice::probe::{QuiesceRequest, StatusRequest};
use sluice_proto::pb::virtax::init::guest_client::GuestClient;
use sluice_proto::pb::virtax::init::guest_server::GuestServer;
use sluice_proto::pb::virtax::init::{ConfigureRequest, Hook, HookRequest, Why};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

async fn spawn_capture_hostd(
    status: StatusCode,
    delay: Duration,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<ReadyBeaconRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock hostd");
    let addr = listener.local_addr().expect("local_addr");
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&received);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let captured = Arc::clone(&captured);
                    async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        if let Ok(parsed) = serde_json::from_slice::<ReadyBeaconRequest>(&body) {
                            captured.lock().unwrap().push(parsed);
                        }
                        let resp = HttpResponse::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(br#"{"verified":true}"#)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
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

#[test]
fn parses_virtax_restored_file_formats_and_rejects_malformed() {
    assert_eq!(
        parse_restored_contents("0 booted\n").unwrap(),
        RestoredInfo {
            seq: 0,
            why: "booted".to_owned(),
        }
    );
    assert_eq!(
        parse_restored_contents("1 carried\n").unwrap(),
        RestoredInfo {
            seq: 1,
            why: "carried".to_owned(),
        }
    );
    assert_eq!(
        parse_restored_contents("  42   point \r\n").unwrap(),
        RestoredInfo {
            seq: 42,
            why: "point".to_owned(),
        }
    );
    assert_eq!(
        parse_restored_contents("7 wake").unwrap(),
        RestoredInfo {
            seq: 7,
            why: "wake".to_owned(),
        }
    );

    for bad in ["", "   \n", "42", "abc carried", "1 a b", "-1 point"] {
        assert!(
            matches!(
                parse_restored_contents(bad),
                Err(GuestdError::InvalidRestoredFormat(_))
            ),
            "expected InvalidRestoredFormat for {bad:?}"
        );
    }
}

#[test]
fn reads_restored_file_and_falls_back_when_absent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("restored");

    // Absent file falls back cleanly to (0, "boot") while strict reports error.
    assert_eq!(read_restored_file(&path), RestoredInfo::default());
    assert!(read_restored_file_strict(&path).is_err());

    std::fs::write(&path, "5 carried\n").expect("write restored");
    assert_eq!(
        read_restored_file_strict(&path).unwrap(),
        RestoredInfo {
            seq: 5,
            why: "carried".to_owned(),
        }
    );
    assert_eq!(
        read_restored_file(&path),
        RestoredInfo {
            seq: 5,
            why: "carried".to_owned(),
        }
    );
}

#[test]
fn parses_cli_args_with_socket_as_last_argument() {
    let cfg = parse_cli_args(["sluice-guestd", "/run/virtax/services/sluice-guestd.sock"])
        .expect("minimal virtax-init invocation");
    assert_eq!(
        cfg.socket_path,
        PathBuf::from("/run/virtax/services/sluice-guestd.sock")
    );
    assert_eq!(cfg.app_port, DEFAULT_APP_PORT);
    assert_eq!(cfg.hostd_url, DEFAULT_HOSTD_URL);
    assert_eq!(cfg.restored_path, PathBuf::from(DEFAULT_RESTORED_PATH));

    let custom = parse_cli_args([
        "sluice-guestd",
        "--app-port=9090",
        "--hostd-url",
        "http://127.0.0.1:7490/v1/ready",
        "--restored-path=/tmp/restored",
        "/tmp/custom.sock",
    ])
    .expect("custom flags + trailing socket");
    assert_eq!(custom.app_port, 9090);
    assert_eq!(custom.hostd_url, "http://127.0.0.1:7490/v1/ready");
    assert_eq!(custom.restored_path, PathBuf::from("/tmp/restored"));
    assert_eq!(custom.socket_path, PathBuf::from("/tmp/custom.sock"));

    assert!(matches!(
        parse_cli_args(["sluice-guestd"]),
        Err(GuestdError::MissingSocketArg)
    ));
    assert!(matches!(
        parse_cli_args(["sluice-guestd", "--app-port=0", "/tmp/a.sock"]),
        Err(GuestdError::InvalidCliArg { .. })
    ));
    assert!(matches!(
        parse_cli_args([
            "sluice-guestd",
            "--hostd-url=https://10.64.255.205:7490/v1/ready",
            "/tmp/a.sock"
        ]),
        Err(GuestdError::InvalidHostdUrl { .. })
    ));
}

#[tokio::test]
async fn guest_hooks_probe_and_beacon_push_end_to_end_under_200ms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    std::fs::write(&restored_path, "0 booted\n").expect("write initial restored");

    // Start a mock local app listening on 127.0.0.1:<app_port>.
    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app_port = app_listener.local_addr().unwrap().port();
    let app_task = tokio::spawn(async move {
        while let Ok((_s, _)) = app_listener.accept().await {}
    });

    assert!(check_local_app_ready(app_port, Duration::from_millis(100)).await);

    // Start mock hostd capturing POST /v1/ready beacons.
    let (hostd_addr, beacons, hostd_task) =
        spawn_capture_hostd(StatusCode::OK, Duration::ZERO).await;
    let hostd_url = format!("http://{hostd_addr}/v1/ready");

    let service = GuestService::new(GuestdConfig {
        socket_path: dir.path().join("sluice-guestd.sock"),
        restored_path: restored_path.clone(),
        hostd_url: hostd_url.clone(),
        app_port: 1, // Will be overridden by Configure JSON!
        probe_timeout: Duration::from_millis(50),
        beacon_timeout: Duration::from_millis(100),
    });

    // Serve Guest + Probe over local gRPC listener (cross-platform test transport).
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let svc_clone = service.clone();
    let grpc_task = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(GuestServer::new(svc_clone.clone()))
            .add_service(ProbeServer::new(svc_clone))
            .serve_with_incoming(TcpListenerStream::new(grpc_listener))
            .await;
    });

    let endpoint = format!("http://{grpc_addr}");
    let mut guest_client = GuestClient::connect(endpoint.clone())
        .await
        .expect("connect guest client");
    let mut probe_client = ProbeClient::connect(endpoint)
        .await
        .expect("connect probe client");

    // 1. Configure updates machine_id, app_port, and hostd_url.
    let cfg_json = serde_json::json!({
        "app_port": app_port,
        "hostd_url": hostd_url,
    })
    .to_string();
    let cfg_ans = guest_client
        .configure(ConfigureRequest {
            config: cfg_json,
            machine: "mch_01guest".to_owned(),
            why: Why::Started as i32,
        })
        .await
        .expect("configure")
        .into_inner();
    assert!(cfg_ans.configured);
    assert_eq!(service.machine_id(), "mch_01guest");
    assert_eq!(service.app_port(), app_port);

    // 1b. Cold Configure immediately spawns a follow-up readiness beacon once local app accepts.
    tokio::time::timeout(Duration::from_secs(2), async {
        while beacons.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cold Configure must emit readiness beacon");
    {
        let mut sent = beacons.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0],
            ReadyBeaconRequest {
                claimed_machine: "mch_01guest".to_owned(),
                restored_seq: 0,
                restored_why: "booted".to_owned(),
                app_port,
                app_ready: true,
            }
        );
        sent.clear();
    }

    // 2. HOOK_BEFORE_CAPTURE quiesces quickly (<200ms) and does NOT emit a ready beacon.
    let t0 = Instant::now();
    let hook_before = guest_client
        .hook(HookRequest {
            moment: Hook::BeforeCapture as i32,
        })
        .await
        .expect("before capture hook")
        .into_inner();
    assert!(hook_before.done);
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "before-capture hook exceeded 200ms: {:?}",
        t0.elapsed()
    );
    assert!(service.is_quiescing());
    assert!(beacons.lock().unwrap().is_empty());

    // 3. Simulate NMI restore updating /sys/kernel/virtax/restored -> HOOK_AFTER_START_FROM_POINT.
    std::fs::write(&restored_path, "2 carried\n").expect("update restored for fork");
    let t1 = Instant::now();
    let hook_point = guest_client
        .hook(HookRequest {
            moment: Hook::AfterStartFromPoint as i32,
        })
        .await
        .expect("after start from point hook")
        .into_inner();
    assert!(hook_point.done);
    assert!(
        t1.elapsed() < Duration::from_millis(200),
        "after-start-from-point hook exceeded 200ms: {:?}",
        t1.elapsed()
    );
    assert!(!service.is_quiescing());

    {
        let sent = beacons.lock().unwrap();
        assert_eq!(sent.len(), 1);
        // On AfterStartFromPoint, guestd omits stale claimed_machine and sends
        // restored_why == "carried" so hostd resolves authoritative placed.id via WhoIs.
        assert_eq!(
            sent[0],
            ReadyBeaconRequest {
                claimed_machine: String::new(),
                restored_seq: 2,
                restored_why: "carried".to_owned(),
                app_port,
                app_ready: true,
            }
        );
    }

    // 4. HOOK_AFTER_WAKE updates restored seq and pushes a second beacon under 200ms.
    std::fs::write(&restored_path, "3 wake\n").expect("update restored for wake");
    let t2 = Instant::now();
    let hook_wake = guest_client
        .hook(HookRequest {
            moment: Hook::AfterWake as i32,
        })
        .await
        .expect("after wake hook")
        .into_inner();
    assert!(hook_wake.done);
    assert!(
        t2.elapsed() < Duration::from_millis(200),
        "after-wake hook exceeded 200ms: {:?}",
        t2.elapsed()
    );
    {
        let sent = beacons.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].claimed_machine, "mch_01guest");
        assert_eq!(sent[1].restored_seq, 3);
        assert_eq!(sent[1].restored_why, "wake");
        assert!(sent[1].app_ready);
    }

    // 5. Probe/Status reflects exact state; Probe/Quiesce marks ready_for_capture.
    let status = probe_client
        .status(StatusRequest {})
        .await
        .expect("probe status")
        .into_inner();
    assert_eq!(status.machine_id, "mch_01guest");
    assert_eq!(status.restored_seq, 3);
    assert_eq!(status.restored_why, "wake");
    assert!(status.app_listening);
    assert_eq!(status.hook_count, 3);

    let quiesce = probe_client
        .quiesce(QuiesceRequest { timeout_ms: 100 })
        .await
        .expect("probe quiesce")
        .into_inner();
    assert!(quiesce.ready_for_capture);
    assert!(service.is_quiescing());

    // 6. Stop local app and verify Probe/Status reports app_listening = false.
    app_task.abort();
    // Wait briefly until port closes cleanly.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let status_after = probe_client
        .status(StatusRequest {})
        .await
        .expect("probe status after app stop")
        .into_inner();
    assert!(!status_after.app_listening);

    grpc_task.abort();
    hostd_task.abort();
}

#[tokio::test]
async fn hook_respects_200ms_budget_even_when_hostd_stalls_and_configure_accepts_null() {
    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    std::fs::write(&restored_path, "1 carried\n").expect("write restored");

    // Deliberately slow hostd (500ms delay) to prove hook enforces <200ms deadline.
    let (slow_hostd_addr, _beacons, hostd_task) =
        spawn_capture_hostd(StatusCode::OK, Duration::from_millis(500)).await;
    let slow_url = format!("http://{slow_hostd_addr}/v1/ready");

    let service = GuestService::new(GuestdConfig {
        socket_path: dir.path().join("sluice-guestd.sock"),
        restored_path,
        hostd_url: slow_url.clone(),
        app_port: 1, // Closed port
        probe_timeout: Duration::from_millis(30),
        beacon_timeout: Duration::from_millis(80),
    });

    // Configure with "null" (what virtax-init sends when no config is supplied).
    use sluice_proto::pb::virtax::init::guest_server::Guest as _;
    let ans = service
        .configure(tonic::Request::new(ConfigureRequest {
            config: "null".to_owned(),
            machine: "mch_null_cfg".to_owned(),
            why: Why::Started as i32,
        }))
        .await
        .expect("null config must succeed")
        .into_inner();
    assert!(ans.configured);

    let t0 = Instant::now();
    let hook = service
        .hook(tonic::Request::new(HookRequest {
            moment: Hook::AfterStartFromPoint as i32,
        }))
        .await
        .expect("hook must not fail when hostd stalls")
        .into_inner();
    assert!(hook.done);
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "hook exceeded 200ms deadline against slow hostd: {:?}",
        t0.elapsed()
    );

    // Direct push helper returns exact 403 outcome when hostd rejects.
    let (reject_addr, _b2, reject_task) =
        spawn_capture_hostd(StatusCode::FORBIDDEN, Duration::ZERO).await;
    let res = push_readiness_beacon(
        &format!("http://{reject_addr}/v1/ready"),
        &ReadyBeaconRequest {
            claimed_machine: "mch_spoof".to_owned(),
            restored_seq: 1,
            restored_why: "carried".to_owned(),
            app_port: 8080,
            app_ready: true,
        },
        Duration::from_millis(200),
    )
    .await
    .expect("push receives HTTP 403 response");
    assert_eq!(res.status_code, 403);
    assert!(!res.accepted);

    hostd_task.abort();
    reject_task.abort();
}

#[tokio::test]
async fn configure_rejects_malformed_json_and_zero_app_port() {
    use sluice_proto::pb::virtax::init::guest_server::Guest as _;

    let service = GuestService::new(GuestdConfig::default());

    let bad_json = service
        .configure(tonic::Request::new(ConfigureRequest {
            config: "{not-valid-json".to_owned(),
            machine: "mch_bad".to_owned(),
            why: Why::ConfigChanged as i32,
        }))
        .await
        .expect_err("malformed JSON must return InvalidArgument");
    assert_eq!(bad_json.code(), tonic::Code::InvalidArgument);

    let zero_port = service
        .configure(tonic::Request::new(ConfigureRequest {
            config: r#"{"app_port":0}"#.to_owned(),
            machine: "mch_bad".to_owned(),
            why: Why::ConfigChanged as i32,
        }))
        .await
        .expect_err("app_port == 0 must return InvalidArgument");
    assert_eq!(zero_port.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn from_point_hook_omits_stale_parent_id_and_refreshes_from_hostd_whois_reply() {
    use sluice_proto::pb::virtax::init::guest_server::Guest as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    std::fs::write(&restored_path, "1 carried\n").expect("write restored");

    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app_port = app_listener.local_addr().unwrap().port();
    let app_task = tokio::spawn(async move {
        while let Ok((_s, _)) = app_listener.accept().await {}
    });

    // Mock hostd that echoes authoritative forked machine_id derived from Hosted/WhoIs.
    let hostd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hostd_addr = hostd_listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<ReadyBeaconRequest>::new()));
    let seen_srv = Arc::clone(&seen);
    let hostd_task = tokio::spawn(async move {
        while let Ok((stream, _)) = hostd_listener.accept().await {
            let seen_srv = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let seen_srv = Arc::clone(&seen_srv);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if let Ok(parsed) = serde_json::from_slice::<ReadyBeaconRequest>(&body) {
                            seen_srv.lock().unwrap().push(parsed);
                        }
                        let resp = HttpResponse::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(
                                br#"{"verified":true,"forwarded":true,"machine_id":"mch_forked_authoritative"}"#,
                            )))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let service = GuestService::new(GuestdConfig {
        socket_path: dir.path().join("sluice-guestd.sock"),
        restored_path,
        hostd_url: format!("http://{hostd_addr}/v1/ready"),
        app_port,
        probe_timeout: Duration::from_millis(50),
        beacon_timeout: Duration::from_millis(120),
    });

    // Golden parent configured as `mch_golden_parent` before Point capture.
    service
        .configure(tonic::Request::new(ConfigureRequest {
            config: "null".to_owned(),
            machine: "mch_golden_parent".to_owned(),
            why: Why::Started as i32,
        }))
        .await
        .expect("configure parent");
    assert_eq!(service.machine_id(), "mch_golden_parent");

    // Quiesce before capture (cancelling any cold-boot follow-up) and clear parent beacons.
    service
        .hook(tonic::Request::new(HookRequest {
            moment: Hook::BeforeCapture as i32,
        }))
        .await
        .expect("before capture");
    tokio::time::sleep(Duration::from_millis(20)).await;
    seen.lock().unwrap().clear();

    // Fork boots FromPoint without a new Guest.Configure call -> sends empty claimed_machine
    // with restored_why == "carried", and refreshes local machine_id from hostd response.
    service
        .hook(tonic::Request::new(HookRequest {
            moment: Hook::AfterStartFromPoint as i32,
        }))
        .await
        .expect("after start from point");

    let captured = seen.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].claimed_machine, "");
    assert_eq!(captured[0].restored_why, "carried");
    assert_eq!(captured[0].restored_seq, 1);
    assert!(captured[0].app_ready);
    assert_eq!(service.machine_id(), "mch_forked_authoritative");

    app_task.abort();
    hostd_task.abort();
}

#[tokio::test]
async fn cold_configure_emits_beacon_after_delayed_app_start_and_cancels_on_quiesce() {
    use sluice_proto::pb::virtax::init::guest_server::Guest as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let restored_path = dir.path().join("restored");
    std::fs::write(&restored_path, "0 booted\n").expect("write restored");

    let (hostd_addr, beacons, hostd_task) =
        spawn_capture_hostd(StatusCode::OK, Duration::ZERO).await;
    let hostd_url = format!("http://{hostd_addr}/v1/ready");

    // Reserve an ephemeral port, close it so the app starts "cold" after Guest::configure.
    let reserved = TcpListener::bind("127.0.0.1:0").await.expect("reserve port");
    let delayed_addr = reserved.local_addr().unwrap();
    let delayed_port = delayed_addr.port();
    drop(reserved);

    let service = GuestService::new(GuestdConfig {
        socket_path: dir.path().join("sluice-guestd.sock"),
        restored_path: restored_path.clone(),
        hostd_url: hostd_url.clone(),
        app_port: delayed_port,
        probe_timeout: Duration::from_millis(30),
        beacon_timeout: Duration::from_millis(120),
    });

    // Cold FromOci boot: only Guest::configure runs (zero Hook RPCs).
    let ans = service
        .configure(tonic::Request::new(ConfigureRequest {
            config: "null".to_owned(),
            machine: "mch_cold_oci_01".to_owned(),
            why: Why::Started as i32,
        }))
        .await
        .expect("configure cold oci")
        .into_inner();
    assert!(ans.configured);

    // App binds 120ms after configure returns; bounded backoff follow-up must discover it.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let app_listener = TcpListener::bind(delayed_addr)
        .await
        .expect("bind delayed app");
    let app_task = tokio::spawn(async move {
        while let Ok((_s, _)) = app_listener.accept().await {}
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while beacons.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("cold Guest::configure must emit beacon once app binds");

    {
        let sent = beacons.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0],
            ReadyBeaconRequest {
                claimed_machine: "mch_cold_oci_01".to_owned(),
                restored_seq: 0,
                restored_why: "booted".to_owned(),
                app_port: delayed_port,
                app_ready: true,
            }
        );
    }

    // Quiesced guest must NOT spawn a cold-boot beacon loop on Configure.
    beacons.lock().unwrap().clear();
    let quiesced_service = GuestService::new(GuestdConfig {
        socket_path: dir.path().join("sluice-guestd-q.sock"),
        restored_path,
        hostd_url,
        app_port: delayed_port,
        probe_timeout: Duration::from_millis(30),
        beacon_timeout: Duration::from_millis(120),
    });
    quiesced_service
        .hook(tonic::Request::new(HookRequest {
            moment: Hook::BeforeCapture as i32,
        }))
        .await
        .expect("quiesce");
    quiesced_service
        .configure(tonic::Request::new(ConfigureRequest {
            config: "null".to_owned(),
            machine: "mch_quiesced".to_owned(),
            why: Why::ConfigChanged as i32,
        }))
        .await
        .expect("configure while quiescing");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        beacons.lock().unwrap().is_empty(),
        "quiescing guest must not emit cold-boot beacons"
    );

    app_task.abort();
    hostd_task.abort();
}

#[tokio::test]
async fn push_readiness_beacon_rejects_oversized_hostd_response_over_64kib() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let oversized_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let svc = service_fn(|_req: http::Request<Incoming>| async {
                let big = vec![b'A'; 128 * 1024];
                let resp = HttpResponse::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(big)))
                    .unwrap();
                Ok::<_, Infallible>(resp)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    });

    let err = push_readiness_beacon(
        &format!("http://{addr}/v1/ready"),
        &ReadyBeaconRequest {
            claimed_machine: "mch_cap_test".to_owned(),
            restored_seq: 1,
            restored_why: "booted".to_owned(),
            app_port: 8080,
            app_ready: true,
        },
        Duration::from_secs(2),
    )
    .await
    .expect_err("response > 64 KiB must be rejected by Limited body cap");
    assert!(matches!(err, GuestdError::Io { .. }));

    oversized_task.abort();
}
