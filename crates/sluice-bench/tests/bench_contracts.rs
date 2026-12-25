#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde_json::json;
use sluice_bench::bundle::{
    RECEIPT_BUNDLE_FILENAME, SHA256SUMS_FILENAME, WorkbenchBundle, build_workbench_bundle,
    verify_sha256sums,
};
use sluice_bench::cli::{BenchConfig, BenchMode, SuiteId, parse_cli_args};
use sluice_bench::env::{compute_latency_stats, format_rfc3339_utc_secs};
use sluice_bench::local_selftest::evaluate_pool_budget_guard;
use sluice_bench::run_bench;
use sluice_proto::{
    CowRegionEntry, CowSnapshot, PROOF_SCHEMA_VERSION, ProofCheck, ProofEnvironment, ProofReport,
    ReceiptEvent, ReceiptEventKind,
};

#[test]
fn cli_parses_kvm_and_local_selftest_modes_and_rejects_invalid_args() {
    let local = parse_cli_args([
        "sluice-bench",
        "--mode=local-selftest",
        "--out",
        "results-test",
        "--suites",
        "p1,p3,p4",
        "--cutovers=12",
        "--service=orders-grpc",
    ])
    .expect("parse local selftest args");
    assert_eq!(local.mode, BenchMode::LocalSelftest);
    assert_eq!(local.out_dir.to_string_lossy(), "results-test");
    assert_eq!(local.suites, vec![SuiteId::P1, SuiteId::P3, SuiteId::P4]);
    assert_eq!(local.cutovers, 12);
    assert_eq!(local.service_name, "orders-grpc");

    let kvm = parse_cli_args([
        "sluice-bench",
        "--mode",
        "kvm",
        "--suites=all",
        "--demo-image=172.17.0.1:5000/sluice-demo-app@sha256:abc",
        "--registry-cred=rgc_01",
        "--host-addr=10.0.0.5",
        "--commit-sha=deadbeef1234",
        "--gha-run-id=987654321",
    ])
    .expect("parse kvm args");
    assert_eq!(kvm.mode, BenchMode::Kvm);
    assert_eq!(kvm.suites, SuiteId::ALL.to_vec());
    assert_eq!(kvm.commit_sha.as_deref(), Some("deadbeef1234"));
    assert_eq!(kvm.gha_run_id.as_deref(), Some("987654321"));

    assert!(parse_cli_args(["sluice-bench", "--mode=invalid"]).is_err());
    assert!(parse_cli_args(["sluice-bench", "--cutovers=0"]).is_err());
    assert!(parse_cli_args(["sluice-bench", "--suites=p9"]).is_err());
    assert!(parse_cli_args(["sluice-bench", "--unknown-flag"]).is_err());
}

#[test]
fn latency_percentiles_rfc3339_and_pool_budget_guard_are_exact() {
    assert_eq!(format_rfc3339_utc_secs(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_rfc3339_utc_secs(1_798_185_600),
        "2026-12-25T08:00:00Z"
    );

    let stats = compute_latency_stats(&[10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]);
    assert_eq!(stats.count, 10);
    assert_eq!(stats.min_ms, 10.0);
    assert_eq!(stats.p50_ms, 50.0);
    assert_eq!(stats.p95_ms, 100.0);
    assert_eq!(stats.p99_ms, 100.0);
    assert_eq!(stats.max_ms, 100.0);
    assert_eq!(stats.mean_ms, 55.0);

    assert!(evaluate_pool_budget_guard(20, 100, 2, 3).is_ok());
    assert!(evaluate_pool_budget_guard(76, 100, 1, 3).is_err());
    assert!(evaluate_pool_budget_guard(20, 100, 3, 3).is_err());
    assert!(evaluate_pool_budget_guard(20, 100, 0, 4).is_err());
}

#[test]
fn kvm_workbench_bundle_matches_typescript_contract_and_computes_cow_metrics() {
    let env = ProofEnvironment {
        virtax_version: "0.1.20".to_owned(),
        kernel_release: "7.0.0-1024-azure".to_owned(),
        cpu_count: 4,
        memory_bytes: 16 * 1024 * 1024 * 1024,
        commit_sha: "abc123def456".to_owned(),
        gha_run_id: Some("55123456".to_owned()),
    };

    let p1 = ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P1.suite_name().to_owned(),
        passed: true,
        generated_at_rfc3339: "2026-12-25T08:00:00Z".to_owned(),
        environment: env.clone(),
        summary: BTreeMap::from([
            ("rolling_cutovers".to_owned(), json!(50)),
            ("stock_tcp_resets".to_owned(), json!(18)),
            ("sluice_dropped_streams".to_owned(), json!(0)),
            ("arc_swap_p50_ms".to_owned(), json!(0.35)),
            ("v1_machine_id".to_owned(), json!("mch_v1")),
            ("v2_machine_id".to_owned(), json!("mch_v2")),
        ]),
        checks: vec![ProofCheck {
            name: "sluice_50_cutovers_zero_dropped_streams".to_owned(),
            passed: true,
            observed: json!({ "dropped_streams": 0 }),
            expected: json!({ "dropped_streams": 0 }),
            notes: None,
        }],
        cow_snapshots: Vec::new(),
        drops_snapshots: Vec::new(),
        events: vec![ReceiptEvent {
            seq: 1,
            timestamp_ms: 1_798_185_600_000,
            service: "payments-grpc".to_owned(),
            kind: ReceiptEventKind::CutoverDrained,
            machine_id: Some("mch_v1".to_owned()),
            revision_id: Some("v2".to_owned()),
            detail: json!({ "dropped": 0 }),
        }],
    };

    let p2 = ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P2.suite_name().to_owned(),
        passed: true,
        generated_at_rfc3339: "2026-12-25T08:01:00Z".to_owned(),
        environment: env.clone(),
        summary: BTreeMap::from([
            ("p50_warm_fork_ms".to_owned(), json!(215.0)),
            ("p50_cold_oci_ms".to_owned(), json!(1270.0)),
            ("dropped_requests".to_owned(), json!(0)),
        ]),
        checks: vec![ProofCheck {
            name: "cow_abi_v2_physical_memory_sharing".to_owned(),
            passed: true,
            observed: json!({ "shared_pct": 75.0 }),
            expected: json!({ "shared_pct": "> 0" }),
            notes: None,
        }],
        cow_snapshots: vec![CowSnapshot {
            abi_version: 2,
            captured_at_ms: 1_798_185_660_000,
            in_memory_bytes: 256 * 1024 * 1024,
            put_away_bytes: 0,
            room_bytes: 4 * 1024 * 1024 * 1024,
            layers: 6,
            regions_total: 4,
            regions: vec![
                CowRegionEntry {
                    region: "r1".to_owned(),
                    own_layer: "l1".to_owned(),
                    memory: "virtax-mch_v2".to_owned(),
                    machine_id: Some("mch_v2".to_owned()),
                    size_bytes: 256 * 1024 * 1024,
                    held_bytes: 128 * 1024 * 1024,
                    away_bytes: 0,
                    taken: true,
                    mapped: true,
                },
                CowRegionEntry {
                    region: "r2".to_owned(),
                    own_layer: "l2".to_owned(),
                    memory: "virtax-mch_fork_1".to_owned(),
                    machine_id: Some("mch_fork_1".to_owned()),
                    size_bytes: 256 * 1024 * 1024,
                    held_bytes: 48 * 1024 * 1024,
                    away_bytes: 0,
                    taken: true,
                    mapped: true,
                },
                CowRegionEntry {
                    region: "r3".to_owned(),
                    own_layer: "l3".to_owned(),
                    memory: "virtax-mch_fork_2".to_owned(),
                    machine_id: Some("mch_fork_2".to_owned()),
                    size_bytes: 256 * 1024 * 1024,
                    held_bytes: 40 * 1024 * 1024,
                    away_bytes: 0,
                    taken: true,
                    mapped: true,
                },
                CowRegionEntry {
                    region: "r4".to_owned(),
                    own_layer: "l4".to_owned(),
                    memory: "virtax-mch_fork_3".to_owned(),
                    machine_id: Some("mch_fork_3".to_owned()),
                    size_bytes: 256 * 1024 * 1024,
                    held_bytes: 40 * 1024 * 1024,
                    away_bytes: 0,
                    taken: true,
                    mapped: true,
                },
            ],
        }],
        drops_snapshots: Vec::new(),
        events: Vec::new(),
    };

    let bundle = build_workbench_bundle(BenchMode::Kvm, "payments-grpc", &env, &[p1, p2]);
    let val = serde_json::to_value(&bundle).expect("serialize WorkbenchBundle");

    assert_eq!(val["provenance"], "kvm_receipt");
    assert_eq!(val["schema_version"], PROOF_SCHEMA_VERSION);
    assert_eq!(val["virtaxVersion"], "v0.1.20");
    assert_eq!(val["environment"]["commit_sha"], "abc123def456");
    assert_eq!(val["environment"]["gha_run_id"], "55123456");
    assert_eq!(val["cutover"]["rollingCutovers"], 50);
    assert_eq!(val["cutover"]["stockTcpResets"], 18);
    assert_eq!(val["cutover"]["sluiceDroppedStreams"], 0);
    assert_eq!(val["burst"]["p50WarmForkMs"], 215.0);
    assert_eq!(val["burst"]["p50ColdOciMs"], 1270.0);
    assert_eq!(val["burst"]["speedupFactor"], 5.9);
    assert_eq!(val["cow"]["abiVersion"], 2);
    assert_eq!(val["cow"]["replicaCount"], 4);
    assert_eq!(val["cow"]["logicalCommittedMiB"], 1024);
    assert_eq!(val["cow"]["physicalHeldMiB"], 256);
    assert_eq!(val["cow"]["sharedPct"], 75.0);
    assert_eq!(val["cow"]["rows"].as_array().unwrap().len(), 4);
    assert!(val["reproduceCli"]["commands"].is_array());
    assert!(val["rawProof"]["checks"].is_array());
}

#[tokio::test]
async fn end_to_end_local_selftest_emits_canonical_proofs_bundle_and_verified_sha256sums() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = BenchConfig {
        mode: BenchMode::LocalSelftest,
        out_dir: dir.path().to_path_buf(),
        suites: SuiteId::ALL.to_vec(),
        service_name: "payments-grpc".to_owned(),
        cutovers: 10,
        commit_sha: Some("selftest-sha-01".to_owned()),
        ..BenchConfig::default()
    };

    let (summary, bundle) = run_bench(config)
        .await
        .expect("local-selftest run_bench must succeed");

    assert_eq!(summary.mode, "local-selftest");
    assert_eq!(summary.provenance, "local_selftest");
    assert!(
        summary.all_passed,
        "all 5 local self-test suites must pass: {:#?}",
        summary.suites
    );
    assert_eq!(summary.suites.len(), 5);
    assert_eq!(bundle.provenance, "local_selftest");
    assert_eq!(bundle.schema_version, PROOF_SCHEMA_VERSION);
    assert_eq!(bundle.cutover.rolling_cutovers, 10);
    assert_eq!(bundle.cutover.sluice_dropped_streams, 0);
    assert!(bundle.cutover.stock_tcp_resets >= 1);

    // Every canonical proof-p1.json..proof-p5.json must deserialize into sluice_proto::ProofReport.
    for id in SuiteId::ALL {
        let path = dir.path().join(id.filename());
        let raw = std::fs::read_to_string(&path).expect("read proof file");
        assert!(
            !raw.contains('\r'),
            "{} must use LF line endings",
            id.filename()
        );
        let report: ProofReport = serde_json::from_str(&raw).expect("parse ProofReport");
        assert_eq!(report.schema_version, PROOF_SCHEMA_VERSION);
        assert!(report.passed, "suite {} failed: {:#?}", report.suite, report.checks);
    }

    // receipt-bundle.json must round-trip cleanly as WorkbenchBundle.
    let bundle_raw =
        std::fs::read_to_string(dir.path().join(RECEIPT_BUNDLE_FILENAME)).expect("read bundle");
    let parsed_bundle: WorkbenchBundle =
        serde_json::from_str(&bundle_raw).expect("parse WorkbenchBundle");
    assert_eq!(parsed_bundle.provenance, "local_selftest");
    assert_eq!(parsed_bundle.environment.commit_sha, "selftest-sha-01");

    // SHA256SUMS must exist with LF endings and verify all 6 JSON files.
    let sums_raw =
        std::fs::read_to_string(dir.path().join(SHA256SUMS_FILENAME)).expect("read SHA256SUMS");
    assert!(!sums_raw.contains('\r'), "SHA256SUMS must use LF endings");
    let verified = verify_sha256sums(dir.path()).expect("SHA256SUMS must verify cleanly");
    assert_eq!(verified, 6);

    // Tampering with any byte in proof-p1.json must be detected by verify_sha256sums.
    let p1_path = dir.path().join("proof-p1.json");
    let mut tampered = std::fs::read(&p1_path).unwrap();
    tampered.push(b' ');
    std::fs::write(&p1_path, tampered).unwrap();
    assert!(
        verify_sha256sums(dir.path()).is_err(),
        "SHA256SUMS verification must reject modified receipt"
    );
}
