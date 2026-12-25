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
use sluice_cli::{Cli, execute_cli, parse_service_spec_str};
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
