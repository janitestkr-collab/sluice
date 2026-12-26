use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clap::Parser as _;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sluice_cli::{
    Cli, DEFAULT_MUTATING_TIMEOUT_S, DEFAULT_READONLY_TIMEOUT_S, effective_timeout_secs,
    execute_cli, parse_service_spec_str,
};
use sluice_ctrl::{
    InMemoryTelemetryProvider, InMemoryVirtaxBackend, Orchestrator, OrchestratorConfig,
    StateStore, start_api_server,
};
use sluice_proto::{
    CowSnapshot, DrainPolicy, DropsSnapshot, EgressPolicy, MatchRule, ProbeKind, ProbeSpec,
    ScalePolicy, ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol, VIRTAX_DROPS_SLOTS,
};
use tokio::net::TcpListener;

fn sample_spec(name: &str) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::Host {
            host: format!("{name}.internal"),
        },
        protocol: UpstreamProtocol::Http1,
        app_port: 8080,
        network_id: "net_cli".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/health".to_owned(),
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

async fn spawn_ok_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ok")))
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

#[test]
fn parse_service_spec_supports_toml_and_json_and_rejects_disallowed_fields() {
    let spec = sample_spec("orders");
    let toml_str = toml::to_string(&spec).unwrap();
    assert_eq!(parse_service_spec_str(&toml_str, Some("toml")).unwrap(), spec);

    let json_str = serde_json::to_string_pretty(&spec).unwrap();
    assert_eq!(parse_service_spec_str(&json_str, Some("json")).unwrap(), spec);

    let mut with_mirror = serde_json::to_value(&spec).unwrap();
    with_mirror
        .as_object_mut()
        .unwrap()
        .insert("mirror".to_owned(), json!({ "percent": 5 }));
    let bad_json = serde_json::to_string(&with_mirror).unwrap();
    assert!(parse_service_spec_str(&bad_json, Some("json")).is_err());

    let mut bad_points = spec;
    bad_points.max_retained_points = 4;
    let bad_toml = toml::to_string(&bad_points).unwrap();
    assert!(parse_service_spec_str(&bad_toml, Some("toml")).is_err());
}

#[tokio::test]
async fn all_cli_subcommands_work_end_to_end_in_json_and_human_modes() {
    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let telemetry = Arc::new(InMemoryTelemetryProvider::new(
        Some(CowSnapshot {
            abi_version: 2,
            captured_at_ms: 1000,
            in_memory_bytes: 64 * 1024 * 1024,
            put_away_bytes: 0,
            room_bytes: 1024 * 1024 * 1024,
            layers: 2,
            regions_total: 0,
            regions: vec![],
        }),
        Some(DropsSnapshot {
            captured_at_ms: 1000,
            num_possible_cpus: 4,
            map_ids: vec![1],
            slots: [0u64; VIRTAX_DROPS_SLOTS],
            by_reason: BTreeMap::new(),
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
    let server = start_api_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&orch), None)
        .await
        .expect("start sluiced api");
    let api = format!("http://{}", server.local_addr());

    let tmp = tempfile::tempdir().unwrap();
    let spec_file = tmp.path().join("payments.toml");
    std::fs::write(&spec_file, toml::to_string(&sample_spec("payments")).unwrap()).unwrap();
    let spec_path = spec_file.to_string_lossy().into_owned();

    // 1. `sluice up --spec <file> --json`
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "--json", "up", "--spec", &spec_path,
    ]))
    .await
    .expect("up --spec");
    assert_eq!(out.exit_code, 0);
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["name"], json!("payments"));

    // 2. `sluice deploy payments --revision v1 --image demo:v1 --capture-point --json`
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "deploy",
        "payments",
        "--revision",
        "v1",
        "--image",
        "demo:v1",
        "--capture-point",
    ]))
    .await
    .expect("deploy");
    assert_eq!(out.exit_code, 0);
    let dep_json: Value = serde_json::from_str(&out.stdout).unwrap();
    let golden_pt = dep_json["golden_point_id"]
        .as_str()
        .expect("golden point id")
        .to_owned();

    // 3. `sluice verify-point payments --json` (PASS -> exit_code 0)
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "verify-point",
        "payments",
        "--json",
    ]))
    .await
    .expect("verify-point pass");
    assert_eq!(out.exit_code, 0);
    let vp: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(vp["passed"], json!(true));

    // 4. `sluice canary payments --revision v2 --weight 25 --sticky-header x-canary` (human output)
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "canary",
        "payments",
        "--revision",
        "v2",
        "--weight",
        "25",
        "--sticky-header",
        "x-canary",
    ]))
    .await
    .expect("canary");
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("canary service=payments"));
    assert!(out.stdout.contains("v2=25%"));

    // 5. `sluice rollback payments --json`
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "rollback", "payments", "--json",
    ]))
    .await
    .expect("rollback");
    assert_eq!(out.exit_code, 0);
    let rb: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rb["active_revision"], json!("v1"));

    // 6. `sluice cutover payments --to v2 --json`
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "cutover", "payments", "--to", "v2", "--json",
    ]))
    .await
    .expect("cutover");
    assert_eq!(out.exit_code, 0);
    let cut: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(cut["new_revision"], json!("v2"));

    // 7. `sluice status --telemetry --events 10` (human output) and `--json`
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "status",
        "--telemetry",
        "--events",
        "10",
    ]))
    .await
    .expect("status human");
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("sluiced ok=true"));
    assert!(out.stdout.contains("payments rev=v2"));
    assert!(out.stdout.contains("telemetry.cow"));

    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "status", "payments", "--json",
    ]))
    .await
    .expect("status json");
    assert_eq!(out.exit_code, 0);
    let st: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(st["service"]["active_revision"], json!("v2"));

    // 8. `sluice hibernate payments --json`
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "hibernate",
        "payments",
        "--json",
    ]))
    .await
    .expect("hibernate");
    assert_eq!(out.exit_code, 0);
    let hib: Value = serde_json::from_str(&out.stdout).unwrap();
    assert!(!hib["hibernated_machines"].as_array().unwrap().is_empty());

    // 9. `sluice verify-point` on a broken point returns exit_code 1 with structured JSON
    backend.fail_restore_drill_for_point(&golden_pt, "broken restore image");
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "verify-point",
        "payments",
        "--point",
        &golden_pt,
        "--json",
    ]))
    .await
    .expect("verify-point fail");
    assert_eq!(out.exit_code, 1);
    let fail_vp: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(fail_vp["passed"], json!(false));

    // 10. `sluice bench --url <target> -n 20 -c 4 --json`
    let (bench_addr, bench_srv) = spawn_ok_target().await;
    let bench_url = format!("http://{bench_addr}/work");
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "bench",
        "--url",
        &bench_url,
        "-n",
        "20",
        "-c",
        "4",
        "--json",
    ]))
    .await
    .expect("bench");
    assert_eq!(out.exit_code, 0);
    let bench_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(bench_json["total_requests"], json!(20));
    assert_eq!(bench_json["succeeded_2xx"], json!(20));
    assert_eq!(bench_json["dropped_requests"], json!(0));

    // 11. Compiled `sluice` binary smoke test (`sluice up --json` against live server)
    let api_for_bin = api.clone();
    let bin_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_sluice"))
            .args(["--api", &api_for_bin, "--json", "up"])
            .output()
            .expect("execute sluice binary")
    })
    .await
    .expect("spawn_blocking join");
    assert!(
        bin_out.status.success(),
        "sluice binary failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bin_out.stdout),
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let health: Value = serde_json::from_slice(&bin_out.stdout).unwrap();
    assert_eq!(health["ok"], json!(true));

    bench_srv.abort();
    server.shutdown();
}

#[tokio::test]
async fn cli_timeouts_burst_registry_cred_egress_telemetry_errors_and_bench_halfway_trigger() {
    // 1. Default timeouts: 180s for mutating commands, 30s for status/health, explicit --timeout-s override.
    let cli_deploy = Cli::parse_from(["sluice", "deploy", "svc-a"]);
    assert_eq!(effective_timeout_secs(&cli_deploy).unwrap(), DEFAULT_MUTATING_TIMEOUT_S);
    let cli_status = Cli::parse_from(["sluice", "status"]);
    assert_eq!(effective_timeout_secs(&cli_status).unwrap(), DEFAULT_READONLY_TIMEOUT_S);
    let cli_override = Cli::parse_from(["sluice", "--timeout-s", "42", "deploy", "svc-a"]);
    assert_eq!(effective_timeout_secs(&cli_override).unwrap(), 42);
    let cli_zero = Cli::parse_from(["sluice", "--timeout-s", "0", "status"]);
    assert!(effective_timeout_secs(&cli_zero).is_err());

    // Start sluiced with NO telemetry snapshots to prove `status --telemetry` surfaces errors cleanly.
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
    let server = start_api_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&orch), None)
        .await
        .unwrap();
    let api = format!("http://{}", server.local_addr());

    // 2. `sluice up --service ... --egress all`
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "--json", "up", "--service", "edge-api", "--network", "net_1",
        "--egress", "all",
    ]))
    .await
    .expect("up --egress all");
    assert_eq!(out.exit_code, 0);
    let up_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(up_json["spec"]["egress_mode"]["mode"], json!("all"));

    // 3. `sluice deploy --registry-cred ... --capture-point`
    let out = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "deploy",
        "edge-api",
        "--revision",
        "v1",
        "--image",
        "172.17.0.1:5000/demo:v1",
        "--registry-cred",
        "rgc_cli_test",
        "--capture-point",
    ]))
    .await
    .expect("deploy with --registry-cred");
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        backend.metrics().last_disk_credential.as_deref(),
        Some("rgc_cli_test")
    );

    // 4. `sluice burst edge-api --count 2 --json`
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "--json", "burst", "edge-api", "--count", "2",
    ]))
    .await
    .expect("sluice burst");
    assert_eq!(out.exit_code, 0);
    let burst_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(burst_json["forks"].as_array().unwrap().len(), 2);

    // 5. `sluice status --telemetry --json` surfaces cow_error and drops_error.
    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &api, "--json", "status", "--telemetry",
    ]))
    .await
    .expect("status --telemetry");
    let st_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert!(st_json["cow_error"].is_string());
    assert!(st_json["drops_error"].is_string());

    // 6. `sluice bench` triggers --burst halfway and surfaces action errors with non-zero exit code.
    let (bench_addr, bench_srv) = spawn_ok_target().await;
    let bench_url = format!("http://{bench_addr}/work");
    let ok_bench = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "bench",
        "--url",
        &bench_url,
        "-n",
        "12",
        "-c",
        "2",
        "--service",
        "edge-api",
        "--burst",
        "1",
    ]))
    .await
    .expect("bench with halfway burst");
    assert_eq!(ok_bench.exit_code, 0);
    let ok_json: Value = serde_json::from_str(&ok_bench.stdout).unwrap();
    assert!(ok_json["action_triggered_at_request"].as_u64().unwrap() >= 6);
    assert!(ok_json["action_result"].is_object());
    assert!(ok_json.get("action_error").is_none());

    let bad_bench = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "bench",
        "--url",
        &bench_url,
        "-n",
        "6",
        "-c",
        "2",
        "--service",
        "nonexistent-svc",
        "--burst",
        "1",
    ]))
    .await
    .expect("bench with failing action returns structured report");
    assert_eq!(bad_bench.exit_code, 1);
    let bad_json: Value = serde_json::from_str(&bad_bench.stdout).unwrap();
    assert!(bad_json["action_error"].is_string());

    bench_srv.abort();
    server.shutdown();
}

#[tokio::test]
async fn cli_https_tls_client_roundtrips_with_custom_ca_cert() {
    use base64::Engine as _;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .expect("generate self-signed cert");
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert.cert.der().as_ref());
    let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(tls_stream) = acceptor.accept(stream).await
        {
            let io = TokioIo::new(tls_stream);
            let svc = service_fn(|_req: Request<Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(
                            br#"{"ok":true,"sluiced_version":"0.1.0","virtax_version":"0.1.20","services":[],"uptime_ms":5}"#,
                        )))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let ca_file = tmp.path().join("ca.pem");
    std::fs::write(&ca_file, cert_pem.as_bytes()).unwrap();
    let ca_path = ca_file.to_string_lossy().into_owned();
    let https_api = format!("https://127.0.0.1:{}", addr.port());

    let out = execute_cli(Cli::parse_from([
        "sluice", "--api", &https_api, "--ca-cert", &ca_path, "--json", "up",
    ]))
    .await
    .expect("https:// CLI request must succeed");
    assert_eq!(out.exit_code, 0);
    let health: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(health["ok"], json!(true));
    assert_eq!(health["virtax_version"], json!("0.1.20"));

    srv.abort();
}

#[tokio::test]
async fn cli_top_diff_and_logs_operator_diagnostics_work_end_to_end() {
    // 1. Verify read-only default timeout applies to top, diff, and logs.
    assert_eq!(
        effective_timeout_secs(&Cli::parse_from(["sluice", "top"])).unwrap(),
        DEFAULT_READONLY_TIMEOUT_S
    );
    assert_eq!(
        effective_timeout_secs(&Cli::parse_from(["sluice", "diff", "svc.toml"])).unwrap(),
        DEFAULT_READONLY_TIMEOUT_S
    );
    assert_eq!(
        effective_timeout_secs(&Cli::parse_from(["sluice", "logs", "payments"])).unwrap(),
        DEFAULT_READONLY_TIMEOUT_S
    );

    let backend = Arc::new(InMemoryVirtaxBackend::new());
    let store = Arc::new(StateStore::open_in_memory().unwrap());
    let mut slots = [0u64; VIRTAX_DROPS_SLOTS];
    slots[9] = 7;
    slots[4] = 2;
    let telemetry = Arc::new(InMemoryTelemetryProvider::new(
        Some(CowSnapshot {
            abi_version: 2,
            captured_at_ms: 1_798_200_000_000,
            in_memory_bytes: 128 * 1024 * 1024,
            put_away_bytes: 0,
            room_bytes: 2 * 1024 * 1024 * 1024,
            layers: 3,
            regions_total: 0,
            regions: vec![],
        }),
        Some(DropsSnapshot {
            captured_at_ms: 1_798_200_000_000,
            num_possible_cpus: 4,
            map_ids: vec![5],
            slots,
            by_reason: BTreeMap::from([("egress".to_owned(), 7), ("spoofed".to_owned(), 2)]),
        }),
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
    let server = start_api_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&orch), None)
        .await
        .expect("start sluiced api");
    let api = format!("http://{}", server.local_addr());

    let base_spec = sample_spec("payments");
    orch.upsert_service(base_spec.clone()).unwrap();
    let dep = orch
        .deploy_revision(
            "payments",
            sluice_ctrl::DeployRequest {
                revision: "v1".to_owned(),
                image: Some("demo:v1".to_owned()),
                capture_point: true,
                cutover: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mch_id = dep.machines[0].clone();

    // Hold a live in-flight request and WebSocket so `sluice top` displays real non-zero counters.
    let rep = orch.get_replica_state("payments", &mch_id).unwrap();
    let _stream_guard = rep.try_acquire_stream().expect("acquire stream");
    let _ws_guard = rep.try_acquire_ws().expect("acquire ws");

    // 2. `sluice top` (human table & --json & multi-iteration).
    let top_human = execute_cli(Cli::parse_from(["sluice", "--api", &api, "top"]))
        .await
        .expect("sluice top human");
    assert_eq!(top_human.exit_code, 0);
    assert!(top_human.stdout.contains("SLUICE TOP"));
    assert!(top_human.stdout.contains("cow_ram=128.0MiB"));
    assert!(top_human.stdout.contains("egress:7"));
    assert!(top_human.stdout.contains("SERVICE"));
    assert!(top_human.stdout.contains("SLO_ERR"));
    assert!(top_human.stdout.contains("payments"));

    let top_json = execute_cli(Cli::parse_from(["sluice", "--api", &api, "--json", "top"]))
        .await
        .expect("sluice top json");
    assert_eq!(top_json.exit_code, 0);
    let parsed_top: Value = serde_json::from_str(&top_json.stdout).unwrap();
    let row = &parsed_top["services"][0];
    assert_eq!(row["service"], json!("payments"));
    assert_eq!(row["active_revision"], json!("v1"));
    assert_eq!(row["in_flight"], json!(1));
    assert_eq!(row["active_ws"], json!(1));
    assert_eq!(row["disk_bank_available"], json!(2));

    let top_iter = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "top",
        "--iterations",
        "2",
        "--interval-ms",
        "50",
    ]))
    .await
    .expect("sluice top --iterations 2");
    let parsed_iter: Value = serde_json::from_str(&top_iter.stdout).unwrap();
    assert_eq!(parsed_iter["snapshots"].as_array().unwrap().len(), 2);

    // 3. `sluice diff <spec.toml>` (unchanged, update, create, --exit-code, strictly dry-run).
    let tmp = tempfile::tempdir().unwrap();
    let unchanged_file = tmp.path().join("payments-same.toml");
    std::fs::write(&unchanged_file, toml::to_string(&base_spec).unwrap()).unwrap();
    let same_path = unchanged_file.to_string_lossy().into_owned();

    let diff_same = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "diff",
        &same_path,
        "--exit-code",
    ]))
    .await
    .expect("diff unchanged");
    assert_eq!(diff_same.exit_code, 0);
    assert!(diff_same.stdout.contains("no changes"));

    let mut updated_spec = base_spec.clone();
    updated_spec.scale.max_replicas = 12;
    updated_spec.drain.drain_timeout_ms = 25_000;
    let updated_file = tmp.path().join("payments-update.toml");
    std::fs::write(&updated_file, toml::to_string(&updated_spec).unwrap()).unwrap();
    let updated_path = updated_file.to_string_lossy().into_owned();

    let diff_upd_json = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "diff",
        &updated_path,
        "--exit-code",
    ]))
    .await
    .expect("diff update json");
    assert_eq!(diff_upd_json.exit_code, 2);
    let diff_val: Value = serde_json::from_str(&diff_upd_json.stdout).unwrap();
    assert_eq!(diff_val["action"], json!("update"));
    assert_eq!(diff_val["has_changes"], json!(true));
    let changes = diff_val["changes"].as_array().unwrap();
    assert!(changes.iter().any(|c| {
        c["path"] == "scale.max_replicas" && c["before"] == 6 && c["after"] == 12
    }));
    assert!(changes.iter().any(|c| {
        c["path"] == "drain.drain_timeout_ms" && c["before"] == 15_000 && c["after"] == 25_000
    }));
    // Confirm diff is strictly dry-run and did NOT mutate the running cluster spec.
    assert_eq!(
        orch.service_status("payments").unwrap().spec.scale.max_replicas,
        6
    );

    let new_spec = sample_spec("new-billing");
    let new_file = tmp.path().join("new-billing.toml");
    std::fs::write(&new_file, toml::to_string(&new_spec).unwrap()).unwrap();
    let new_path = new_file.to_string_lossy().into_owned();
    let diff_create = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "diff",
        &new_path,
    ]))
    .await
    .expect("diff create");
    assert_eq!(diff_create.exit_code, 0);
    let create_val: Value = serde_json::from_str(&diff_create.stdout).unwrap();
    assert_eq!(create_val["action"], json!("create"));
    assert_eq!(create_val["has_changes"], json!(true));

    // 4. `sluice logs <service> [--limit N]` returns the N most recent receipt events in order.
    for idx in 1..=6 {
        orch.events()
            .emit(
                "payments",
                sluice_proto::ReceiptEventKind::BeaconVerified,
                Some(format!("mch_log_{idx}")),
                Some("v1".to_owned()),
                json!({ "seq_tag": idx }),
            )
            .unwrap();
    }

    let logs_tail = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "logs",
        "payments",
        "--limit",
        "3",
    ]))
    .await
    .expect("sluice logs --limit 3");
    assert_eq!(logs_tail.exit_code, 0);
    let logs_val: Value = serde_json::from_str(&logs_tail.stdout).unwrap();
    assert_eq!(logs_val["count"], json!(3));
    let evs = logs_val["events"].as_array().unwrap();
    assert_eq!(evs[0]["detail"]["seq_tag"], json!(4));
    assert_eq!(evs[1]["detail"]["seq_tag"], json!(5));
    assert_eq!(evs[2]["detail"]["seq_tag"], json!(6));

    let logs_human = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "logs",
        "payments",
        "--limit",
        "10",
        "--kind",
        "cutover_drained",
    ]))
    .await
    .expect("sluice logs human filtered");
    assert_eq!(logs_human.exit_code, 0);
    assert!(logs_human.stdout.contains("cutover_drained"));
    assert!(logs_human.stdout.contains("payments"));

    // 5. Server-side `logs --kind` filters BEFORE `LIMIT`: even when > limit newer events
    //    (6 beacon_verified > limit=3) follow `cutover_drained`, `--limit 3 --kind cutover_drained`
    //    (and case-insensitive `--kind CUTOVER_DRAINED`) still returns the matching event!
    let logs_kind_before_limit = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "logs",
        "payments",
        "--limit",
        "3",
        "--kind",
        "cutover_drained",
    ]))
    .await
    .expect("sluice logs --limit 3 --kind cutover_drained");
    assert_eq!(logs_kind_before_limit.exit_code, 0);
    let kind_val: Value = serde_json::from_str(&logs_kind_before_limit.stdout).unwrap();
    assert_eq!(
        kind_val["count"],
        json!(1),
        "expected server-side kind filter before LIMIT to return cutover_drained: {kind_val}"
    );
    assert_eq!(
        kind_val["events"][0]["kind"],
        json!("cutover_drained")
    );

    let logs_kind_case_insensitive = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "logs",
        "payments",
        "--limit",
        "3",
        "--kind",
        "CUTOVER_DRAINED",
    ]))
    .await
    .expect("sluice logs case-insensitive --kind");
    assert_eq!(logs_kind_case_insensitive.exit_code, 0);
    let ci_val: Value = serde_json::from_str(&logs_kind_case_insensitive.stdout).unwrap();
    assert_eq!(ci_val["count"], json!(1));
    assert_eq!(ci_val["events"][0]["kind"], json!("cutover_drained"));

    let logs_kind_after = execute_cli(Cli::parse_from([
        "sluice",
        "--api",
        &api,
        "--json",
        "logs",
        "payments",
        "--after",
        "0",
        "--limit",
        "2",
        "--kind",
        "cutover_drained",
    ]))
    .await
    .expect("sluice logs --after 0 --limit 2 --kind cutover_drained");
    assert_eq!(logs_kind_after.exit_code, 0);
    let after_val: Value = serde_json::from_str(&logs_kind_after.stdout).unwrap();
    assert_eq!(after_val["count"], json!(1));
    assert_eq!(after_val["events"][0]["kind"], json!("cutover_drained"));

    drop(_stream_guard);
    drop(_ws_guard);
    server.shutdown();
}

#[test]
fn cli_parses_hyphen_prefixed_guest_command_and_args_and_kvm_proof_invocations() {
    use sluice_cli::Command as CliCommand;

    // 1. Repeatable `--command` with guest flags starting with `--` (including `--revision`).
    let cli = Cli::try_parse_from([
        "sluice",
        "deploy",
        "payments",
        "--revision",
        "v1",
        "--image",
        "172.17.0.1:5000/sluice-demo-app:v1",
        "--replicas",
        "1",
        "--cpus",
        "1",
        "--memory-mib",
        "256",
        "--capture-point",
        "--command",
        "/sluice-demo-app",
        "--command",
        "--listen",
        "--command",
        "0.0.0.0:8080",
        "--command",
        "--revision",
        "--command",
        "v1",
    ])
    .expect("deploy with hyphen-prefixed --command values must parse cleanly");

    match cli.command {
        CliCommand::Deploy(args) => {
            assert_eq!(args.service, "payments");
            assert_eq!(args.revision, "v1");
            assert_eq!(
                args.image.as_deref(),
                Some("172.17.0.1:5000/sluice-demo-app:v1")
            );
            assert_eq!(args.replicas, Some(1));
            assert_eq!(args.cpus, Some(1));
            assert_eq!(args.memory_mib, Some(256));
            assert!(args.capture_point);
            assert_eq!(
                args.command,
                vec![
                    "/sluice-demo-app",
                    "--listen",
                    "0.0.0.0:8080",
                    "--revision",
                    "v1",
                ]
            );
            assert!(args.args.is_empty());
        }
        other => panic!("expected Deploy command, got {other:?}"),
    }

    // 2. Exact P5 KVM harness `deploy` invocations (`--args --listen=... --args --revision=...`).
    let kvm_v1 = Cli::try_parse_from([
        "sluice",
        "--api",
        "http://127.0.0.1:19480",
        "--token",
        "tok_p5",
        "--json",
        "deploy",
        "p5-ctrl-123",
        "--revision",
        "v1",
        "--image",
        "172.17.0.1:5000/sluice-demo-app:v1",
        "--replicas",
        "1",
        "--cpus",
        "1",
        "--memory-mib",
        "256",
        "--capture-point",
        "--command",
        "/sluice-demo-app",
        "--args",
        "--listen=0.0.0.0:8080",
        "--args",
        "--cow-mib=16",
        "--args",
        "--revision=v1",
        "--guest-service",
        "sluice-guestd",
        "--registry-cred",
        "rgc_local",
    ])
    .expect("KVM P5 deploy v1 with hyphen-prefixed --args must parse cleanly");

    match kvm_v1.command {
        CliCommand::Deploy(args) => {
            assert_eq!(args.service, "p5-ctrl-123");
            assert_eq!(args.revision, "v1");
            assert!(args.capture_point);
            assert_eq!(args.command, vec!["/sluice-demo-app"]);
            assert_eq!(
                args.args,
                vec!["--listen=0.0.0.0:8080", "--cow-mib=16", "--revision=v1"]
            );
            assert_eq!(args.guest_service.as_deref(), Some("sluice-guestd"));
            assert_eq!(args.registry_cred.as_deref(), Some("rgc_local"));
        }
        other => panic!("expected Deploy command, got {other:?}"),
    }

    let kvm_broken = Cli::try_parse_from([
        "sluice",
        "--api",
        "http://127.0.0.1:19480",
        "--token",
        "tok_p5",
        "--json",
        "deploy",
        "p5-ctrl-123",
        "--revision",
        "v2-broken",
        "--image",
        "172.17.0.1:5000/sluice-demo-app:v1",
        "--replicas",
        "1",
        "--cpus",
        "1",
        "--memory-mib",
        "256",
        "--no-cutover",
        "--command",
        "/sluice-demo-app",
        "--args",
        "--listen=0.0.0.0:9999",
        "--args",
        "--cow-mib=8",
        "--args",
        "--revision=v2-broken",
        "--registry-cred",
        "rgc_local",
    ])
    .expect("KVM P5 deploy v2-broken must parse cleanly");

    match kvm_broken.command {
        CliCommand::Deploy(args) => {
            assert_eq!(args.revision, "v2-broken");
            assert!(args.no_cutover);
            assert_eq!(args.command, vec!["/sluice-demo-app"]);
            assert_eq!(
                args.args,
                vec![
                    "--listen=0.0.0.0:9999",
                    "--cow-mib=8",
                    "--revision=v2-broken",
                ]
            );
        }
        other => panic!("expected Deploy command, got {other:?}"),
    }

    // 3. `cutover` and `canary` also accept hyphen-prefixed `--command` and `--args` values.
    let cutover = Cli::try_parse_from([
        "sluice",
        "cutover",
        "payments",
        "--to",
        "v2",
        "--command",
        "/bin/sh",
        "--command",
        "-c",
        "--args",
        "--listen=0.0.0.0:8080",
        "--args",
        "--revision=v2",
        "--keep-old",
    ])
    .expect("cutover with hyphen-prefixed command/args must parse");
    match cutover.command {
        CliCommand::Cutover(args) => {
            assert_eq!(args.to_revision, "v2");
            assert!(args.keep_old);
            assert_eq!(args.command, vec!["/bin/sh", "-c"]);
            assert_eq!(args.args, vec!["--listen=0.0.0.0:8080", "--revision=v2"]);
        }
        other => panic!("expected Cutover command, got {other:?}"),
    }

    let canary = Cli::try_parse_from([
        "sluice",
        "canary",
        "payments",
        "--revision",
        "v3",
        "--weight",
        "20",
        "--command",
        "/sluice-demo-app",
        "--command",
        "--listen",
        "--args",
        "-v",
        "--args",
        "--revision=v3",
    ])
    .expect("canary with hyphen-prefixed command/args must parse");
    match canary.command {
        CliCommand::Canary(args) => {
            assert_eq!(args.revision, "v3");
            assert_eq!(args.weight, 20);
            assert_eq!(args.command, vec!["/sluice-demo-app", "--listen"]);
            assert_eq!(args.args, vec!["-v", "--revision=v3"]);
        }
        other => panic!("expected Canary command, got {other:?}"),
    }

    // 4. All remaining audited KVM P5 (`kvm.rs`) and P6 (`run-p6-nginx-proof.sh`) invocations parse.
    for argv in [
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19480",
            "--token",
            "tok",
            "--json",
            "up",
            "--service",
            "p5-ctrl-123",
            "--network",
            "net_1",
            "--app-port",
            "8080",
            "--listen-port",
            "18080",
            "--egress",
            "none",
            "--protocol",
            "http1",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19480",
            "--token",
            "tok",
            "--json",
            "burst",
            "p5-ctrl-123",
            "--count",
            "1",
            "--wait-ready-ms",
            "15000",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19480",
            "--token",
            "tok",
            "--json",
            "verify-point",
            "p5-ctrl-123",
            "--capture-from",
            "mch_1",
            "--revision",
            "v2-broken",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19480",
            "--token",
            "tok",
            "--json",
            "status",
            "p5-ctrl-123",
            "--events",
            "100",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19486",
            "--json",
            "deploy",
            "nginx-edge",
            "--revision",
            "v1",
            "--disk",
            "dsk_1",
            "--replicas",
            "1",
            "--cpus",
            "1",
            "--memory-mib",
            "256",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19486",
            "--json",
            "deploy",
            "nginx-edge",
            "--revision",
            "v2",
            "--disk",
            "dsk_2",
            "--replicas",
            "1",
            "--no-cutover",
            "--cpus",
            "1",
            "--memory-mib",
            "256",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19486",
            "--json",
            "cutover",
            "nginx-edge",
            "--to",
            "v2",
        ],
        vec![
            "sluice",
            "--api",
            "http://127.0.0.1:19486",
            "--json",
            "cutover",
            "nginx-edge",
            "--to",
            "v1",
            "--keep-old",
        ],
    ] {
        Cli::try_parse_from(&argv).unwrap_or_else(|e| {
            panic!("audited KVM CLI invocation {argv:?} failed to parse: {e}")
        });
    }
}
