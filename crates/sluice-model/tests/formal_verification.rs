#![forbid(unsafe_code)]

use std::collections::HashSet;

use sluice_model::bfs::BfsVerifier;
use sluice_model::model::{
    CompactState, InvariantId, ModelConfig, PointState, ReplicaPhase, RoutingTarget, VirtaxPhase,
};
use sluice_model::mutants::{ALL_MUTANTS, run_mutation_suite};
use sluice_model::{
    MIN_REQUIRED_STATES, MIN_REQUIRED_TRANSITIONS, MODEL_CHECK_SCHEMA_VERSION,
    ModelCheckReceipt, REQUIRED_MUTANTS, run_full_verification, write_receipt_json,
};

#[test]
fn compact_state_encoding_round_trips_all_fields() {
    let mut s = CompactState::initial();
    s = s
        .with_phase(0, ReplicaPhase::Draining)
        .with_phase(1, ReplicaPhase::Faulted)
        .with_in_flight(0, 3)
        .with_in_flight(1, 2)
        .with_active_ws(0, 2)
        .with_active_ws(1, 1)
        .with_routing_target(RoutingTarget::CanarySplit)
        .with_hold_gate_held(3)
        .with_wake_latch(true)
        .with_wake_rpcs_active(1)
        .with_vx_phase(0, VirtaxPhase::Running)
        .with_vx_wanted(0, VirtaxPhase::Stopped)
        .with_vx_phase(1, VirtaxPhase::Hibernated)
        .with_vx_wanted(1, VirtaxPhase::Running)
        .with_sluiced_alive(false)
        .with_wal_epoch(3)
        .with_wal_target(RoutingTarget::V2Only)
        .with_slo_tripped(true)
        .with_ws_promoting(0, true)
        .with_ws_promoting(1, false)
        .with_leaked_guard(0, false)
        .with_leaked_guard(1, true)
        .with_point_state(PointState::GoldenDrilled)
        .with_h2_goaway_sent(true);

    let d = s.decode();
    assert_eq!(d.replica_phase, [ReplicaPhase::Draining, ReplicaPhase::Faulted]);
    assert_eq!(d.in_flight, [3, 2]);
    assert_eq!(d.active_ws, [2, 1]);
    assert_eq!(d.routing_target, RoutingTarget::CanarySplit);
    assert_eq!(d.hold_gate_held, 3);
    assert!(d.wake_in_flight);
    assert_eq!(d.wake_rpcs_active, 1);
    assert_eq!(d.virtax_phase, [VirtaxPhase::Running, VirtaxPhase::Hibernated]);
    assert_eq!(d.virtax_wanted, [VirtaxPhase::Stopped, VirtaxPhase::Running]);
    assert!(!d.sluiced_alive);
    assert_eq!(d.sqlite_wal_epoch, 3);
    assert_eq!(d.wal_target, RoutingTarget::V2Only);
    assert!(d.slo_tripped);
    assert_eq!(d.ws_promoting, [true, false]);
    assert!(s.leaked_guard(1));
    assert!(!s.leaked_guard(0));
    assert_eq!(d.point_state, PointState::GoldenDrilled);
    assert!(d.h2_goaway_sent);
}

#[test]
fn exhaustive_bfs_proves_all_invariants_and_liveness_above_250k_states() {
    let cfg = ModelConfig::canonical();
    let verifier = BfsVerifier::new(cfg);
    let report = verifier.explore(None, true);

    assert!(
        report.counterexample.is_none(),
        "clean Sluice model unexpectedly violated invariant: {:?}",
        report.counterexample
    );
    assert!(
        report.distinct_states >= MIN_REQUIRED_STATES,
        "expected >= {} reachable states, explored only {}",
        MIN_REQUIRED_STATES,
        report.distinct_states
    );
    assert!(
        report.transitions >= MIN_REQUIRED_TRANSITIONS,
        "expected >= {} transitions, explored only {}",
        MIN_REQUIRED_TRANSITIONS,
        report.transitions
    );

    let live = report
        .liveness
        .as_ref()
        .expect("liveness report must be populated");
    assert!(live.passed, "liveness verification failed: {live:?}");
    assert_eq!(live.deadlocked_states, 0, "found deadlock sink states");
    assert_eq!(
        live.unrecoverable_states, 0,
        "found unrecoverable trap states"
    );
    assert!(
        live.settled_goal_states > 0,
        "must reach settled healthy/quiesced goal states"
    );
    assert!((live.reachable_ratio - 1.0).abs() < f64::EPSILON);
}

#[test]
fn mutation_suite_kills_20_of_20_mutants_with_replayed_minimal_traces() {
    assert_eq!(ALL_MUTANTS.len(), REQUIRED_MUTANTS);
    assert_eq!(REQUIRED_MUTANTS, 20);

    let mut unique_codes = HashSet::new();
    let mut unique_names = HashSet::new();
    for spec in &ALL_MUTANTS {
        assert!(unique_codes.insert(spec.code), "duplicate mutant code {}", spec.code);
        assert!(unique_names.insert(spec.name), "duplicate mutant name {}", spec.name);
    }

    let cfg = ModelConfig::canonical();
    let suite = run_mutation_suite(cfg);

    assert_eq!(suite.total_mutants, 20);
    assert_eq!(
        suite.killed_mutants, 20,
        "surviving mutants: {:?}",
        suite
            .mutants
            .iter()
            .filter(|m| !m.killed || !m.trace_replayed)
            .map(|m| (&m.code, &m.name, m.killed, m.trace_replayed))
            .collect::<Vec<_>>()
    );
    assert_eq!(suite.survived_mutants, 0);
    assert!(suite.all_killed);

    let mut covered_core_invariants = HashSet::new();
    for (spec, res) in ALL_MUTANTS.iter().zip(suite.mutants.iter()) {
        assert!(res.killed, "mutant {} ({}) survived", res.code, res.name);
        assert!(
            res.trace_replayed,
            "mutant {} ({}) counterexample failed independent replay",
            res.code, res.name
        );
        assert_eq!(
            res.violated_invariant.as_deref(),
            Some(spec.expected_invariant.code()),
            "mutant {} ({}) violated {:?}, expected {}",
            res.code,
            res.name,
            res.violated_invariant,
            spec.expected_invariant.code()
        );
        let ce = res
            .counterexample
            .as_ref()
            .expect("killed mutant must carry minimal BFS counterexample");
        assert!(ce.depth >= 1, "counterexample must take at least one transition");
        assert_eq!(ce.steps.len(), ce.depth + 1);
        if InvariantId::CORE_EIGHT.contains(&spec.expected_invariant) {
            covered_core_invariants.insert(spec.expected_invariant);
        }
    }

    // Prove all 8 core safety & liveness invariants are non-vacuously exercised by the mutant suite.
    assert_eq!(
        covered_core_invariants.len(),
        InvariantId::CORE_EIGHT.len(),
        "every core invariant INV-1..INV-8 must be exercised by at least one mutant"
    );
}

#[test]
fn canonical_receipt_is_deterministic_and_round_trips_json() {
    let cfg = ModelConfig::canonical();
    let r1 = run_full_verification(cfg);

    assert!(r1.passed, "canonical verification must pass");
    assert_eq!(r1.schema_version, MODEL_CHECK_SCHEMA_VERSION);
    assert_eq!(r1.invariants.len(), 8);
    assert_eq!(r1.protocol_contracts.len(), 3);
    assert_eq!(r1.mutation_suite.total_mutants, 20);
    assert_eq!(r1.mutation_suite.killed_mutants, 20);

    // Determinism check on canonical BFS state/transition counts and on full receipt digest.
    let repeat_clean = BfsVerifier::new(cfg).explore(None, false);
    assert_eq!(r1.state_space.distinct_states, repeat_clean.distinct_states);
    assert_eq!(r1.state_space.transitions, repeat_clean.transitions);

    let compact_cfg = ModelConfig {
        max_in_flight: 2,
        max_ws: 2,
        max_held_requests: 2,
        max_wal_epoch: 2,
    };
    let d1 = run_full_verification(compact_cfg);
    let d2 = run_full_verification(compact_cfg);
    assert_eq!(
        d1.deterministic_digest_sha256, d2.deterministic_digest_sha256,
        "full verification + 20-mutant digest must be 100% deterministic across repeated runs"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("results").join("model-check.json");
    write_receipt_json(&out_path, &r1).expect("write receipt");

    let raw = std::fs::read_to_string(&out_path).expect("read receipt");
    assert!(!raw.contains('\r'), "receipt JSON must use LF line endings");
    let parsed: ModelCheckReceipt = serde_json::from_str(&raw).expect("parse receipt JSON");
    assert_eq!(parsed.deterministic_digest_sha256, r1.deterministic_digest_sha256);
    assert_eq!(parsed.mutation_suite.killed_mutants, 20);
    assert!(parsed.passed);
}

#[test]
fn cli_binary_emits_canonical_json_receipt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("model-check.json");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sluice-model"))
        .arg("--out")
        .arg(&out_path)
        .output()
        .expect("execute sluice-model binary");

    assert!(
        output.status.success(),
        "sluice-model CLI exited with {:?}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("verdict=PASS"), "unexpected stdout: {stdout}");
    assert!(stdout.contains("mutants=20/20"), "unexpected stdout: {stdout}");

    let raw = std::fs::read_to_string(&out_path).expect("read CLI receipt");
    assert!(!raw.contains('\r'), "CLI receipt must use LF line endings");
    let receipt: ModelCheckReceipt = serde_json::from_str(&raw).expect("parse CLI receipt");
    assert!(receipt.passed);
    assert!(receipt.state_space.distinct_states >= MIN_REQUIRED_STATES);
    assert!(receipt.state_space.transitions >= MIN_REQUIRED_TRANSITIONS);
    assert_eq!(receipt.mutation_suite.killed_mutants, 20);
}
