#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashSet};

use sluice_model::bfs::{BfsVerifier, Counterexample, LivenessScope, TraceStep, replay_counterexample};
use sluice_model::model::{
    ALL_STATE_FIELDS, Action, COMPACT_STATE_SPARE_BITS, COMPACT_STATE_USED_BITS, CompactState,
    InvariantId, ModelConfig, MutantId, PointState, ReplicaPhase, RoutingTarget, StaleReader,
    VirtaxPhase, check_state_invariants, check_transition_invariants, next_transitions,
};
use sluice_model::mutants::{ALL_MUTANTS, run_mutation_suite};
use sluice_model::refinement::{
    run_production_refinement, verify_production_cow_abi_contract,
    verify_production_egress_contract, verify_virtax_raft_oracle_parity,
};
use sluice_model::{
    MODEL_CHECK_SCHEMA_VERSION, ModelCheckReceipt, REQUIRED_MUTANTS, VerdictStatus, build_verdicts,
    run_full_verification, write_receipt_json,
};

#[test]
fn compact_state_encoding_round_trips_all_fields() {
    assert_eq!(COMPACT_STATE_USED_BITS, 45);
    assert_eq!(COMPACT_STATE_SPARE_BITS, 19);

    let s = CompactState::initial()
        .with_phase(0, ReplicaPhase::Draining)
        .with_phase(1, ReplicaPhase::Faulted)
        .with_in_flight(0, 2)
        .with_in_flight(1, 1)
        .with_active_ws(0, 2)
        .with_active_ws(1, 1)
        .with_acquiring(0, true)
        .with_acquiring(1, false)
        .with_ws_promoting(0, true)
        .with_ws_promoting(1, false)
        .with_drain_timed_out(0, false)
        .with_drain_timed_out(1, true)
        .with_routing_target(RoutingTarget::CanarySplit)
        .with_wal_target(RoutingTarget::V2Only)
        .with_stale_reader(StaleReader::ReadingV2)
        .with_hold_gate_held(3)
        .with_wake_latch(true)
        .with_wake_queued(true)
        .with_wake_rpcs_active(2)
        .with_vx_phase(0, VirtaxPhase::Running)
        .with_vx_wanted(0, VirtaxPhase::Stopped)
        .with_vx_phase(1, VirtaxPhase::Hibernated)
        .with_vx_wanted(1, VirtaxPhase::Running)
        .with_sluiced_alive(false)
        .with_point_state(PointState::UnpinnedGc)
        .with_disk_bank_ready(true);

    let d = s.decode();
    assert_eq!(d.replica_phase, [ReplicaPhase::Draining, ReplicaPhase::Faulted]);
    assert_eq!(d.in_flight, [2, 1]);
    assert_eq!(d.active_ws, [2, 1]);
    assert_eq!(d.acquiring, [true, false]);
    assert_eq!(d.ws_promoting, [true, false]);
    assert_eq!(d.drain_timed_out, [false, true]);
    assert_eq!(d.routing_target, RoutingTarget::CanarySplit);
    assert_eq!(d.wal_target, RoutingTarget::V2Only);
    assert_eq!(d.stale_reader, StaleReader::ReadingV2);
    assert_eq!(d.hold_gate_held, 3);
    assert!(d.wake_in_flight);
    assert!(d.wake_queued);
    assert_eq!(d.wake_rpcs_active, 2);
    assert_eq!(d.virtax_phase, [VirtaxPhase::Running, VirtaxPhase::Hibernated]);
    assert_eq!(d.virtax_wanted, [VirtaxPhase::Stopped, VirtaxPhase::Running]);
    assert!(!d.sluiced_alive);
    assert_eq!(d.point_state, PointState::UnpinnedGc);
    assert!(d.disk_bank_ready);

    // Zero stray bits above COMPACT_STATE_USED_BITS.
    assert_eq!(s.raw() >> COMPACT_STATE_USED_BITS, 0);
}

/// Automated anti-padding proof: verifies that EVERY SINGLE bitfield in `CompactState`
/// (100% of bits `0..45`) is genuinely read by a guard or invariant in a way that alters
/// behavior OUTSIDE merely toggling that bitfield itself.
#[test]
fn every_compact_state_bitfield_is_semantically_read_by_guard_or_invariant() {
    let cfg = ModelConfig::canonical();
    let reachable = BfsVerifier::new(cfg).collect_reachable_states();
    assert!(!reachable.is_empty());

    // Confirm ALL_STATE_FIELDS covers 100% of used bits with zero overlap.
    let mut covered_mask = 0u64;
    for field in &ALL_STATE_FIELDS {
        let m = field.mask();
        assert_eq!(covered_mask & m, 0, "overlapping bitfield {}", field.name);
        covered_mask |= m;
    }
    assert_eq!(covered_mask, (1u64 << COMPACT_STATE_USED_BITS) - 1);

    // Extract a non-self-toggle behavioral signature of a state with respect to field `field_mask`:
    // - actions emitted (including action payloads like `disk_bank_hit`) whose transition changes
    //   at least one bit OUTSIDE `field_mask` (so a write-only self-setter like `SendH2Goaway`
    //   cannot fool this check!)
    // - state invariant verdict
    // - transition invariant verdicts
    // - settled-goal status
    let behavior_signature = |st: CompactState, field_mask: u64| {
        let mut scratch = Vec::with_capacity(64);
        next_transitions(st, cfg, None, &mut scratch);

        let mut external_actions: BTreeSet<String> = BTreeSet::new();
        let mut transition_invs: BTreeSet<String> = BTreeSet::new();
        for &(act, next) in &scratch {
            let changed_outside_field = ((st.raw() ^ next.raw()) & !field_mask) != 0;
            if changed_outside_field {
                external_actions.insert(act.label());
            }
            if let Some(inv) = check_transition_invariants(st, act, next, cfg) {
                transition_invs.insert(format!("{}:{}", act.label(), inv.code()));
            }
        }
        let state_inv = check_state_invariants(st, cfg).map(|i| i.code().to_owned());
        (external_actions, transition_invs, state_inv)
    };

    for field in &ALL_STATE_FIELDS {
        let mask = field.mask();
        let max_val = (1u64 << field.width) - 1;
        let mut observed_distinct_values = BTreeSet::new();
        let mut proven_read = false;

        for &st in &reachable {
            let cur_val = (st.raw() & mask) >> field.shift;
            observed_distinct_values.insert(cur_val);

            if proven_read {
                continue;
            }
            let sig_orig = behavior_signature(st, mask);
            for alt_val in 0..=max_val {
                if alt_val == cur_val {
                    continue;
                }
                let perturbed = CompactState((st.raw() & !mask) | (alt_val << field.shift));
                let sig_alt = behavior_signature(perturbed, mask);
                if sig_orig != sig_alt {
                    proven_read = true;
                    break;
                }
            }
        }

        assert!(
            observed_distinct_values.len() >= 2,
            "bitfield `{}` is constant across all {} reachable states (only {:?})",
            field.name,
            reachable.len(),
            observed_distinct_values
        );
        assert!(
            proven_read,
            "bitfield `{}` is NEVER read by any guard or invariant affecting external behavior (write-only padding detected!)",
            field.name
        );
    }
}

/// Anti-padding transition audit: proves the clean model emits ZERO self-loops and ZERO
/// duplicate parallel `(src -> dst)` edges across the entire reachable graph.
#[test]
fn clean_model_has_zero_self_loops_and_zero_duplicate_parallel_edges() {
    let cfg = ModelConfig::canonical();
    let reachable = BfsVerifier::new(cfg).collect_reachable_states();
    let mut scratch = Vec::with_capacity(64);
    let mut dsts = HashSet::with_capacity(64);

    for &st in &reachable {
        next_transitions(st, cfg, None, &mut scratch);
        dsts.clear();
        for &(act, next) in &scratch {
            assert_ne!(
                next.raw(),
                st.raw(),
                "self-loop detected in clean model on action {} at {:?}",
                act.label(),
                st.decode()
            );
            assert!(
                dsts.insert(next.raw()),
                "duplicate parallel edge detected in clean model from {:?} via {} to {:?}",
                st.decode(),
                act.label(),
                next.decode()
            );
        }
    }
}

#[test]
fn settled_goal_predicate_rejects_uncommitted_wal_and_in_progress_points() {
    let base = CompactState::initial();
    assert!(base.is_settled_goal());

    // Reject uncommitted ArcSwap -> WAL crash window.
    let uncommitted_wal = base.with_wal_target(RoutingTarget::V2Only);
    assert!(!uncommitted_wal.is_settled_goal());

    // Reject in-progress Point capture, undrilled pinned candidate, and pending GC.
    assert!(!base.with_point_state(PointState::Capturing).is_settled_goal());
    assert!(
        !base
            .with_point_state(PointState::PinnedUndrilled)
            .is_settled_goal()
    );
    assert!(!base.with_point_state(PointState::UnpinnedGc).is_settled_goal());
    assert!(
        base.with_point_state(PointState::GoldenDrilled)
            .is_settled_goal()
    );

    // Reject stale ArcSwap reader, Dekker acquiring, or DrainOutcome::TimedOut.
    assert!(
        !base
            .with_stale_reader(StaleReader::ReadingV1)
            .is_settled_goal()
    );
    assert!(!base.with_acquiring(0, true).is_settled_goal());
    assert!(!base.with_drain_timed_out(0, true).is_settled_goal());
    assert!(!base.with_wake_queued(true).is_settled_goal());
}

#[test]
fn exhaustive_bfs_proves_all_invariants_and_dual_liveness() {
    let cfg = ModelConfig::canonical();
    let verifier = BfsVerifier::new(cfg);
    let report = verifier.explore(None, true);

    assert!(report.completed_full_graph);
    assert!(
        report.counterexample.is_none(),
        "clean Sluice model unexpectedly violated invariant: {:?}",
        report.counterexample
    );
    assert!(report.distinct_states > 0);
    assert!(report.transitions > 0);

    let dual = report
        .liveness
        .as_ref()
        .expect("dual liveness report must be populated");
    assert!(dual.passed, "dual liveness failed: {dual:?}");

    assert!(dual.crash_free.passed);
    assert_eq!(dual.crash_free.scope, LivenessScope::CrashFree);
    assert_eq!(dual.crash_free.deadlocked_states, 0);
    assert_eq!(dual.crash_free.unrecoverable_states, 0);
    assert!(dual.crash_free.settled_goal_states > 0);
    assert!((dual.crash_free.reachable_ratio - 1.0).abs() < f64::EPSILON);

    assert!(dual.crash_recovery.passed);
    assert_eq!(dual.crash_recovery.scope, LivenessScope::CrashRecovery);
    assert_eq!(dual.crash_recovery.deadlocked_states, 0);
    assert_eq!(dual.crash_recovery.unrecoverable_states, 0);
    assert!(dual.crash_recovery.settled_goal_states > 0);
    assert!((dual.crash_recovery.reachable_ratio - 1.0).abs() < f64::EPSILON);
}

/// Verifies that when BFS aborts early on a safety violation, `build_verdicts` marks
/// only the violating invariant `Failed` and mark all remaining invariants `UncheckedAfterAbort`
/// (`passed == false`), never misreporting them as `Passed`.
#[test]
fn early_abort_verdicts_mark_remaining_invariants_unchecked_not_passed() {
    let cfg = ModelConfig::canonical();
    let aborted = BfsVerifier::new(cfg).explore(Some(MutantId::M01RemoveStopDrainFence), true);
    assert!(!aborted.completed_full_graph);
    assert_eq!(
        aborted
            .counterexample
            .as_ref()
            .map(|c| c.violated_invariant),
        Some(InvariantId::Inv1DrainFenceBeforeStopOrHibernate)
    );

    let core = build_verdicts(&InvariantId::CORE_EIGHT, &aborted);
    let contracts = build_verdicts(&InvariantId::PROTOCOL_CONTRACTS, &aborted);

    for v in core.iter().chain(contracts.iter()) {
        if v.id == "INV-1" {
            assert_eq!(v.status, VerdictStatus::Failed);
            assert!(!v.passed);
            assert_eq!(v.violations, 1);
        } else {
            assert_eq!(
                v.status,
                VerdictStatus::UncheckedAfterAbort,
                "invariant {} must be UncheckedAfterAbort after early safety abort",
                v.id
            );
            assert!(!v.passed);
            assert_eq!(v.violations, 0);
        }
    }
}

/// Verifies that `replay_counterexample` genuinely checks liveness unreachability for `INV-8`
/// and rejects a bogus `INV-8` counterexample whose final state CAN still reach a settled goal.
#[test]
fn liveness_counterexample_replay_rejects_recoverable_state() {
    let cfg = ModelConfig::canonical();
    let init = CompactState::initial();
    let mut scratch = Vec::new();
    next_transitions(init, cfg, None, &mut scratch);
    let &(act, next) = scratch
        .iter()
        .find(|&&(a, _)| matches!(a, Action::LoadSnapshot(0)))
        .expect("LoadSnapshot(v1) enabled from initial");

    let bogus_ce = Counterexample {
        violated_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        invariant_code: "INV-8".to_owned(),
        liveness_scope: Some(LivenessScope::CrashFree),
        depth: 1,
        reason: "bogus liveness trace".to_owned(),
        steps: vec![
            TraceStep {
                step: 0,
                action: "Initial".to_owned(),
                action_kind: Action::Initial,
                state: init.decode(),
            },
            TraceStep {
                step: 1,
                action: act.label(),
                action_kind: act,
                state: next.decode(),
            },
        ],
    };

    let err = replay_counterexample(&bogus_ce, cfg, None)
        .expect_err("replay_counterexample must reject recoverable INV-8 trace");
    assert!(
        err.contains("IS reachable"),
        "unexpected error message: {err}"
    );
}

#[test]
fn production_coupling_and_bfs_trace_refinement_pass() {
    verify_production_egress_contract().expect("CTR-1 production egress check");
    verify_production_cow_abi_contract().expect("CTR-2 production CoW ABI check");
    verify_virtax_raft_oracle_parity().expect("Virtax v0.1.20 Raft oracle parity");

    let report = run_production_refinement(ModelConfig::canonical());
    assert!(report.ctr1_egress_none_is_everything_false);
    assert!(report.ctr2_cow_snapshot_scales_by_4096);
    assert!(report.virtax_raft_oracle_parity);
    assert!(
        report.replayed_traces.len() >= 10,
        "expected >= 10 replayed BFS adversarial traces, got {}",
        report.replayed_traces.len()
    );
    for tr in &report.replayed_traces {
        assert!(
            tr.passed,
            "production trace replay `{}` failed: {:?}",
            tr.name, tr.error
        );
    }
    assert!(report.all_passed);
}

#[test]
fn structural_mutation_suite_kills_all_24_mutants_with_verified_replay() {
    assert_eq!(ALL_MUTANTS.len(), REQUIRED_MUTANTS);
    assert_eq!(REQUIRED_MUTANTS, 24);

    let mut unique_codes = HashSet::new();
    let mut unique_names = HashSet::new();
    for spec in &ALL_MUTANTS {
        assert!(unique_codes.insert(spec.code), "duplicate mutant code {}", spec.code);
        assert!(unique_names.insert(spec.name), "duplicate mutant name {}", spec.name);
    }

    let cfg = ModelConfig::canonical();
    let suite = run_mutation_suite(cfg);

    assert_eq!(suite.total_mutants, 24);
    assert_eq!(
        suite.killed_mutants,
        24,
        "surviving mutants: {:?}",
        suite
            .mutants
            .iter()
            .filter(|m| !m.killed || !m.trace_replayed)
            .map(|m| (&m.code, &m.name, m.killed, m.trace_replayed, &m.violated_invariant))
            .collect::<Vec<_>>()
    );
    assert_eq!(suite.survived_mutants, 0);
    assert!(suite.all_killed);

    let mut covered_invariants = HashSet::new();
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
        assert_eq!(
            res.liveness_scope,
            spec.expected_liveness_scope,
            "mutant {} ({}) liveness_scope mismatch",
            res.code,
            res.name
        );
        let ce = res
            .counterexample
            .as_ref()
            .expect("killed mutant must carry minimal BFS counterexample");
        assert!(ce.depth >= 1, "counterexample must take at least one transition");
        assert_eq!(ce.steps.len(), ce.depth + 1);
        covered_invariants.insert(spec.expected_invariant);
    }

    // Prove ALL 11 invariants (INV-1..INV-8 AND CTR-1..CTR-3) are non-vacuously exercised!
    let expected_all: HashSet<InvariantId> = InvariantId::CORE_EIGHT
        .iter()
        .chain(InvariantId::PROTOCOL_CONTRACTS.iter())
        .copied()
        .collect();
    assert_eq!(
        covered_invariants, expected_all,
        "every core and contract invariant must be exercised by at least one structural mutant"
    );
}

#[test]
fn canonical_receipt_is_deterministic_and_cli_emits_clean_lf_json() {
    let cfg = ModelConfig::canonical();
    let r1 = run_full_verification(cfg);
    let r2 = run_full_verification(cfg);

    assert!(r1.passed, "canonical verification must pass");
    assert_eq!(r1.schema_version, MODEL_CHECK_SCHEMA_VERSION);
    assert_eq!(r1.invariants.len(), 8);
    assert_eq!(r1.protocol_contracts.len(), 3);
    assert_eq!(r1.mutation_suite.total_mutants, 24);
    assert_eq!(r1.mutation_suite.killed_mutants, 24);
    assert!(r1.production_refinement.all_passed);
    assert_eq!(
        r1.deterministic_digest_sha256, r2.deterministic_digest_sha256,
        "full verification digest must be 100% deterministic across repeated runs"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("model-check.json");
    write_receipt_json(&out_path, &r1).expect("write receipt");
    let raw = std::fs::read_to_string(&out_path).expect("read receipt");
    assert!(!raw.contains('\r'), "receipt JSON must use LF line endings");
    let parsed: ModelCheckReceipt = serde_json::from_str(&raw).expect("parse receipt JSON");
    assert_eq!(parsed.deterministic_digest_sha256, r1.deterministic_digest_sha256);

    let cli_out = dir.path().join("cli-model-check.json");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sluice-model"))
        .arg("--out")
        .arg(&cli_out)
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
    assert!(stdout.contains("mutants=24/24"), "unexpected stdout: {stdout}");
}
