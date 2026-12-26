use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sluice_ctrl::{
    ApiServerConfig, CreateMachineSpec, CtrlError, DiskBank, InMemoryTelemetryProvider,
    InMemoryVirtaxBackend, MAX_API_BODY_BYTES, MAX_CONCURRENT_SSE_STREAMS, MachineSource,
    Orchestrator, OrchestratorConfig, StateStore, VirtaxControlBackend, build_router,
    start_api_server_with_config, to_virtax_egress, try_to_virtax_egress,
};
use sluice_proto::pb::virtax::machine::{Point as VirtaxPoint, PointDisk, egress, rule};
use sluice_proto::{
    DrainPolicy, EgressPolicy, EgressRule, MAX_CONCURRENT_FORKS_CAP, MAX_DISK_BANK_SIZE,
    MAX_HELD_REQUESTS_CAP, MAX_SCALE_REPLICAS, MatchRule, ProbeKind, ProbeSpec, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol,
};
use sluice_sys::beacon::HmacBeaconAuth;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tower::ServiceExt as _;

fn sample_spec(name: &str) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::Host {
            host: format!("{name}.internal"),
        },
        protocol: UpstreamProtocol::Http1,
        app_port: 8080,
        network_id: "net_sec".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/health".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 500,
        },
        drain: DrainPolicy::default(),
        scale: ScalePolicy {
            min_replicas: 1,
            max_replicas: 4,
            target_concurrency: 8,
            disk_bank_size: 2,
            idle_hibernate_after_s: 300,
            max_held_requests: 64,
            hold_timeout_ms: 1_000,
            max_concurrent_forks: 2,
        },
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

fn new_orchestrator() -> (Arc<InMemoryVirtaxBackend>, Arc<Orchestrator>) {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::default());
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
    (backend, orch)
}

#[tokio::test]
async fn sec05_unauthenticated_malformed_and_oversized_requests_return_401_before_extraction_while_cors_preflight_passes() {
    let (_backend, orch) = new_orchestrator();
    orch.upsert_service(sample_spec("payments")).unwrap();

    let token = "sec05-operator-secret-token";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    // 1. CORS preflight OPTIONS (no Authorization header) must pass through CorsLayer cleanly.
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/services/payments/deploy")
        .header(header::ORIGIN, "http://127.0.0.1:5173")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            "authorization, content-type",
        )
        .body(Body::empty())
        .unwrap();
    let preflight_res = router.clone().oneshot(preflight).await.unwrap();
    assert_eq!(preflight_res.status(), StatusCode::OK);
    assert_eq!(
        preflight_res
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:5173")
    );

    // 2. Malformed JSON on ALL body-bearing routes without auth must return 401 (never 400/422).
    let malformed_routes = [
        (Method::PUT, "/v1/services/payments"),
        (Method::POST, "/v1/services/payments/deploy"),
        (Method::POST, "/v1/services/payments/cutover"),
        (Method::POST, "/v1/services/payments/canary"),
        (Method::POST, "/v1/services/payments/rollback"),
        (Method::POST, "/v1/services/payments/burst"),
        (Method::POST, "/v1/services/payments/verify-point"),
        (Method::POST, "/v1/cutover-batch"),
    ];
    for (method, uri) in malformed_routes {
        let req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::ORIGIN, "http://127.0.0.1:5173")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{not-valid-json"))
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated malformed JSON on {method} {uri} must return 401 before Json extractor"
        );
        // Loopback CORS header must still be present on 401 responses.
        assert_eq!(
            res.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("http://127.0.0.1:5173")
        );
    }

    // 3. Invalid query params without auth must return 401 (never 400 from Query extractor).
    for uri in ["/v1/events?limit=notanumber", "/v1/stream?after=notanumber"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated malformed query on {uri} must return 401 before Query extractor"
        );
    }

    // 4. Oversized >256 KiB payload WITHOUT auth returns 401 (never 413), while WITH auth returns 413.
    let oversized = vec![b'A'; MAX_API_BODY_BYTES + 4096];
    for (method, uri) in [
        (Method::PUT, "/v1/services/payments"),
        (Method::POST, "/v1/services/payments/deploy"),
        (Method::POST, "/v1/services/payments/cutover"),
    ] {
        let unauth_req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oversized.clone()))
            .unwrap();
        let unauth_res = router.clone().oneshot(unauth_req).await.unwrap();
        assert_eq!(
            unauth_res.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated oversized body on {method} {uri} must return 401 before body limit"
        );

        let authed_req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oversized.clone()))
            .unwrap();
        let authed_res = router.clone().oneshot(authed_req).await.unwrap();
        assert_eq!(
            authed_res.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "authenticated oversized body on {method} {uri} must return 413 Payload Too Large"
        );
    }

    // 5. Wrong tokens of both equal and differing lengths are rejected with 401.
    for wrong in [
        "short",
        "sec05-operator-secret-tokeN",
        "sec05-operator-secret-token-with-extra-suffix",
        "",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/health")
            .header(header::AUTHORIZATION, format!("Bearer {wrong}"))
            .body(Body::empty())
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn sec05_sse_stream_enforces_bounded_semaphore_of_64_and_releases_permits_on_drop() {
    let (_backend, orch) = new_orchestrator();
    let token = "sse-cap-secret";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    let mut active_responses = Vec::with_capacity(MAX_CONCURRENT_SSE_STREAMS);
    for _ in 0..MAX_CONCURRENT_SSE_STREAMS {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/stream")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        active_responses.push(res);
    }

    // 65th concurrent SSE stream must fail fast with 429 Too Many Requests + Retry-After: 1.
    let overflow_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let overflow_res = router.clone().oneshot(overflow_req).await.unwrap();
    assert_eq!(overflow_res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        overflow_res
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // Dropping one SSE response releases its permit so a new SSE client is accepted.
    active_responses.pop();
    let recovered_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let recovered_res = router.clone().oneshot(recovered_req).await.unwrap();
    assert_eq!(recovered_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn sec05_api_listener_enforces_header_read_timeout_and_connection_cap() {
    let (_backend, orch) = new_orchestrator();

    // 1. Slowloris header_read_timeout closes both 0-byte and partial-header clients.
    let slow_server = start_api_server_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&orch),
        None,
        ApiServerConfig {
            extra_allowed_origins: Vec::new(),
            max_connections: 16,
            header_read_timeout: Duration::from_millis(150),
            max_headers: 64,
        },
    )
    .await
    .expect("start slowloris-test server");
    let slow_addr = slow_server.local_addr();

    // Partial HTTP/1.1 header (no terminating CRLFCRLF).
    let mut partial = TcpStream::connect(slow_addr).await.unwrap();
    partial
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let read_res = tokio::time::timeout(Duration::from_secs(2), partial.read(&mut buf))
        .await
        .expect("server must close partial-header connection on header_read_timeout");
    match read_res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!(
            "expected EOF/reset after header_read_timeout, got bytes: {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
    }

    // 0-byte idle TCP connection.
    let mut silent = TcpStream::connect(slow_addr).await.unwrap();
    let silent_res = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
        .await
        .expect("server must close 0-byte stalled connection on header_read_timeout");
    match silent_res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!(
            "expected EOF/reset for 0-byte stall, got bytes: {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
    }
    slow_server.shutdown();

    // 2. Connection cap rejects connections exceeding max_connections and recovers when one closes.
    let cap_server = start_api_server_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&orch),
        None,
        ApiServerConfig {
            extra_allowed_origins: Vec::new(),
            max_connections: 2,
            header_read_timeout: Duration::from_secs(5),
            max_headers: 64,
        },
    )
    .await
    .expect("start connection-cap server");
    let cap_addr = cap_server.local_addr();

    // Hold both connection slots open with incomplete requests.
    let mut held1 = TcpStream::connect(cap_addr).await.unwrap();
    held1
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let mut held2 = TcpStream::connect(cap_addr).await.unwrap();
    held2
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 3rd connection exceeds cap=2 and must be closed without returning 200 OK.
    let mut third = TcpStream::connect(cap_addr).await.unwrap();
    let _ = third
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let mut third_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), third.read_to_end(&mut third_buf)).await;
    assert!(
        third_buf.is_empty(),
        "3rd connection beyond cap must be closed immediately, got: {:?}",
        String::from_utf8_lossy(&third_buf)
    );

    // Dropping one held connection frees a slot so a valid HTTP/1.1 request succeeds.
    drop(held1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut fourth = TcpStream::connect(cap_addr).await.unwrap();
    fourth
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), fourth.read_to_end(&mut resp_bytes))
        .await
        .expect("4th request must complete once slot is freed")
        .unwrap();
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_text.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK after freeing slot, got: {resp_text}"
    );

    drop(held2);
    cap_server.shutdown();
}

#[tokio::test]
async fn sec06_oom_replicas_and_spec_caps_are_rejected_before_allocation() {
    let (backend, orch) = new_orchestrator();
    let token = "sec06-secret";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));

    // Register a valid service with max_replicas = 4.
    let valid_spec = sample_spec("oom-guard");
    let put_valid = Request::builder()
        .method(Method::PUT)
        .uri("/v1/services/oom-guard")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&valid_spec).unwrap()))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(put_valid).await.unwrap().status(),
        StatusCode::OK
    );

    // Oversized ServiceSpec caps and bad names must be rejected with 400 Bad Request.
    let mut bad_specs = Vec::new();
    let mut s = sample_spec("cap-replicas");
    s.scale.max_replicas = MAX_SCALE_REPLICAS + 1;
    bad_specs.push(("cap-replicas", s));

    let mut s = sample_spec("cap-diskbank");
    s.scale.disk_bank_size = MAX_DISK_BANK_SIZE + 1;
    bad_specs.push(("cap-diskbank", s));

    let mut s = sample_spec("cap-held");
    s.scale.max_held_requests = MAX_HELD_REQUESTS_CAP + 1;
    bad_specs.push(("cap-held", s));

    let mut s = sample_spec("cap-forks");
    s.scale.max_concurrent_forks = MAX_CONCURRENT_FORKS_CAP + 1;
    bad_specs.push(("cap-forks", s));

    let bad_name_spec = sample_spec("-invalid-leading-dash");
    bad_specs.push(("-invalid-leading-dash", bad_name_spec));

    for (path_name, spec) in bad_specs {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/services/{path_name}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&spec).unwrap()))
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "invalid spec {path_name} must return 400"
        );
    }

    // u32::MAX and 0 replicas on deploy, cutover, and canary must return 400 without OOM!
    let oom_cases = [
        (
            "/v1/services/oom-guard/deploy",
            json!({ "revision": "v1", "replicas": 0 }),
        ),
        (
            "/v1/services/oom-guard/deploy",
            json!({ "revision": "v1", "replicas": u32::MAX }),
        ),
        (
            "/v1/services/oom-guard/deploy",
            json!({ "revision": "v1", "replicas": 5 }),
        ),
        (
            "/v1/services/oom-guard/cutover",
            json!({ "to_revision": "v2", "replicas": 0 }),
        ),
        (
            "/v1/services/oom-guard/cutover",
            json!({ "to_revision": "v2", "replicas": u32::MAX }),
        ),
        (
            "/v1/services/oom-guard/canary",
            json!({ "revision": "v2", "weight": 10, "replicas": 0 }),
        ),
        (
            "/v1/services/oom-guard/canary",
            json!({ "revision": "v2", "weight": 10, "replicas": u32::MAX }),
        ),
    ];

    for (uri, payload) in oom_cases {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "out-of-bounds replicas on {uri} ({payload}) must return 400 before allocation"
        );
        let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert!(
            parsed["error"]
                .as_str()
                .is_some_and(|m| m.contains("replicas")),
            "expected replicas error message, got {parsed}"
        );
    }

    // Defense-in-depth: DiskBank::replenish_for_point rejects usize::MAX before Vec::with_capacity.
    let bank = DiskBank::new(Arc::new(StateStore::open_in_memory().unwrap()));
    let ready_pt = VirtaxPoint {
        id: "pnt_sec06".to_owned(),
        ready: true,
        disks: vec![PointDisk {
            disk: "dsk_frozen".to_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = bank
        .replenish_for_point("oom-guard", &ready_pt, usize::MAX, backend.as_ref())
        .await
        .expect_err("usize::MAX target_size must be rejected before Vec::with_capacity");
    assert!(matches!(err, CtrlError::InvalidArgument(_)));
}

#[tokio::test]
async fn sec08_egress_rules_fail_closed_on_empty_rules_and_reject_unknown_protocol_or_bad_cidr() {
    // 1. Empty EgressPolicy::Rules([]) MUST fail closed to Everything(false) (never empty Rules([])).
    let empty_rules = EgressPolicy::Rules { rules: vec![] };
    assert_eq!(
        to_virtax_egress(&empty_rules).egress,
        Some(egress::Egress::Everything(false))
    );
    assert_eq!(
        try_to_virtax_egress(&empty_rules).unwrap().egress,
        Some(egress::Egress::Everything(false))
    );

    // 2. Valid protocols ("", "any", "tcp", "udp", "icmp") encode explicitly.
    let valid_rules = EgressPolicy::Rules {
        rules: vec![
            EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: "".to_owned(),
                port_start: 0,
                port_end: 0,
                allow: true,
            },
            EgressRule {
                cidr: "2001:db8::/32".to_owned(),
                protocol: "any".to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            },
            EgressRule {
                cidr: "1.1.1.1/32".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            },
            EgressRule {
                cidr: "8.8.8.8/32".to_owned(),
                protocol: "udp".to_owned(),
                port_start: 53,
                port_end: 53,
                allow: true,
            },
            EgressRule {
                cidr: "10.64.0.0/16".to_owned(),
                protocol: "icmp".to_owned(),
                port_start: 0,
                port_end: 0,
                allow: false,
            },
        ],
    };
    let encoded = try_to_virtax_egress(&valid_rules).expect("valid egress rules must encode");
    let Some(egress::Egress::Rules(wire_rules)) = encoded.egress else {
        panic!("expected Rules wire variant");
    };
    assert_eq!(wire_rules.rules.len(), 5);
    assert_eq!(wire_rules.rules[0].protocol, None);
    assert_eq!(wire_rules.rules[1].protocol, None);
    assert_eq!(wire_rules.rules[2].protocol, Some(rule::Protocol::Tcp as i32));
    assert_eq!(wire_rules.rules[3].protocol, Some(rule::Protocol::Udp as i32));
    assert_eq!(wire_rules.rules[4].protocol, Some(rule::Protocol::Icmp as i32));

    // 3. Unknown or whitespace-padded protocol strings MUST be rejected by try_to_virtax_egress
    //    and fail closed to Everything(false) in to_virtax_egress (never silently widen to None).
    for bad_proto in ["tcp ", " tcp", "http", "sctp", "all"] {
        let bad_policy = EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: bad_proto.to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            }],
        };
        assert!(
            matches!(
                try_to_virtax_egress(&bad_policy),
                Err(CtrlError::InvalidArgument(_))
            ),
            "unknown protocol {bad_proto:?} must be rejected"
        );
        assert_eq!(
            to_virtax_egress(&bad_policy).egress,
            Some(egress::Egress::Everything(false)),
            "to_virtax_egress must fail closed on unknown protocol {bad_proto:?}"
        );
    }

    // 4. Backend create_machine rejects unknown protocol / bad CIDR before creating any VM.
    let (backend, orch) = new_orchestrator();
    let disk = backend
        .create_disk_from_image("demo:v1", None, None, BTreeMap::new())
        .await
        .unwrap();
    let create_err = backend
        .create_machine(CreateMachineSpec {
            name: "bad-egress-vm".to_owned(),
            source: MachineSource::OciDisk {
                disk_id: disk.id,
                cpus: 1,
                memory_bytes: 256 * 1024 * 1024,
                command: vec![],
                args: vec![],
                guest_services: vec![],
            },
            network_id: "net_sec".to_owned(),
            egress: EgressPolicy::Rules {
                rules: vec![EgressRule {
                    cidr: "10.0.0.0/33".to_owned(),
                    protocol: "tcp".to_owned(),
                    port_start: 443,
                    port_end: 443,
                    allow: true,
                }],
            },
            labels: BTreeMap::new(),
            tags: vec![],
            on_worker: None,
        })
        .await
        .expect_err("bad CIDR must be rejected by create_machine");
    assert!(matches!(create_err, CtrlError::InvalidArgument(_)));
    assert_eq!(backend.machine_count(), 0);

    // 5. REST API PUT /v1/services/{name} rejects empty Rules, unknown protocol, and bad CIDR.
    let token = "sec08-secret";
    let router = build_router(Arc::clone(&orch), Some(token.to_owned()));
    for bad_egress in [
        EgressPolicy::Rules { rules: vec![] },
        EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: "http".to_owned(),
                port_start: 80,
                port_end: 80,
                allow: true,
            }],
        },
        EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: "10.0.0.1".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            }],
        },
    ] {
        let mut spec = sample_spec("egress-api");
        spec.egress_mode = bad_egress;
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/v1/services/egress-api")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&spec).unwrap()))
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn sec07_and_sec09_non_loopback_binds_are_rejected_by_orchestrator_and_sluiced_cli() {
    // 1. Programmatic Orchestrator guard rejects non-loopback beacon listener binds.
    let (_backend, orch) = new_orchestrator();
    let auth = HmacBeaconAuth::new(b"sluice-loopback-guard-secret-32b!".to_vec()).unwrap();
    let err = orch
        .start_loopback_beacon_listener("0.0.0.0:0".parse().unwrap(), auth)
        .await
        .expect_err("non-loopback beacon listener must be rejected");
    assert!(matches!(err, CtrlError::InvalidArgument(_)));

    // 2. Real `sluiced` CLI binary refuses --allow-unauthenticated on non-loopback --api-listen
    //    AND refuses non-loopback --beacon-loopback.
    let bin = env!("CARGO_BIN_EXE_sluiced");
    let cli_cases: &[(&[&str], &str)] = &[
        (
            &[
                "--in-memory",
                "--db-path",
                ":memory:",
                "--allow-unauthenticated",
                "--api-listen",
                "0.0.0.0:9480",
            ],
            "--allow-unauthenticated",
        ),
        (
            &[
                "--in-memory",
                "--db-path",
                ":memory:",
                "--allow-unauthenticated",
                "--api-listen",
                "[::]:9480",
            ],
            "--allow-unauthenticated",
        ),
        (
            &[
                "--in-memory",
                "--db-path",
                ":memory:",
                "--api-token",
                "cli-test-token",
                "--beacon-loopback",
                "0.0.0.0:9481",
                "--beacon-secret",
                "0123456789abcdef0123456789abcdef",
            ],
            "--beacon-loopback",
        ),
        (
            &[
                "--in-memory",
                "--db-path",
                ":memory:",
                "--api-token",
                "cli-test-token",
                "--beacon-loopback",
                "10.0.0.5:9481",
                "--beacon-secret",
                "0123456789abcdef0123456789abcdef",
            ],
            "--beacon-loopback",
        ),
    ];

    for (args, expected_flag) in cli_cases {
        let output = Command::new(bin)
            .args(*args)
            .env_remove("SLUICE_API_TOKEN")
            .env_remove("SLUICE_API_LISTEN")
            .env_remove("SLUICE_BEACON_LOOPBACK")
            .env_remove("SLUICE_BEACON_SECRET")
            .output()
            .expect("spawn sluiced binary");
        assert!(
            !output.status.success(),
            "sluiced must exit non-zero for args {args:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("non-loopback") && stderr.contains(expected_flag),
            "expected non-loopback rejection mentioning {expected_flag} for {args:?}, got stderr: {stderr}"
        );
    }
}
