use serde::{Deserialize, Serialize};

use crate::bfs::{BfsVerifier, Counterexample, LivenessScope, replay_counterexample};
use crate::model::{InvariantId, ModelConfig, MutantId};

/// Static specification for one single-bug structural mutant in the 24-mutant suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutantSpec {
    pub id: MutantId,
    pub code: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub expected_invariant: InvariantId,
    pub expected_liveness_scope: Option<LivenessScope>,
    pub requires_liveness: bool,
}

/// Complete 24-mutant structural fault-injection catalog with zero synthetic fault or guard-leak bits.
///
/// Covers drain fencing (`M01`, `M02`, `M07`), 2-step Dekker admission & cutover blackout (`M03`–`M05`),
/// WS upgrade promotion (`M06`), single-flight `HoldGate` wakes (`M08`, `M09`), independent Virtax
/// `v0.1.20` Raft `WrongPhase` & Point pin/drill rules (`M10`–`M13`, `M22`, `M23`), `HoldGate` queue
/// bounds (`M14`), crash-free guard leak & `notify_wake_failed` deadlocks (`M15`, `M16`, `M24`),
/// crash-recovery `SIGKILL` reconciliation deadlock (`M17`), `DrainOutcome::TimedOut` quiesce bug
/// (`M21`), and production `to_virtax_egress` / `build_cow_snapshot` / WAL contracts (`M18`–`M20`).
pub const ALL_MUTANTS: [MutantSpec; 24] = [
    MutantSpec {
        id: MutantId::M01RemoveStopDrainFence,
        code: "M01",
        name: "remove_stop_drain_fence",
        description: "Calls Machine.Stop on a retired cutover Draining replica while in_flight > 0 or active_ws > 0",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M02RemoveHibernateDrainFence,
        code: "M02",
        name: "remove_hibernate_drain_fence",
        description: "Calls Machine.Hibernate on a Draining replica while active HTTP/gRPC/WS streams are open",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M03AllowDrainingAdmission,
        code: "M03",
        name: "allow_draining_admission",
        description: "Step 2 of SeqCst Dekker try_acquire_stream commits a StreamGuard onto a Draining replica",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M04AllowQuiescedOrHibernatedAdmission,
        code: "M04",
        name: "allow_quiesced_or_hibernated_admission",
        description: "Stale ArcSwap reader commits a StreamGuard onto a Quiesced, Hibernated, or Faulted replica",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M05CutoverMarkDrainingBeforeArcSwap,
        code: "M05",
        name: "cutover_mark_draining_before_arcswap",
        description: "Marks replaced replica Draining before atomically swapping ArcSwap<RoutingSnapshot>, causing a 0-healthy blackout",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M06TransientZeroWsPromotion,
        code: "M06",
        name: "transient_zero_ws_promotion",
        description: "Drops StreamGuard before incrementing active_ws during HTTP 101->WS upgrade",
        expected_invariant: InvariantId::Inv3NoTransientZeroWsPromotion,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M07DrainIgnoresActiveWs,
        code: "M07",
        name: "drain_ignores_active_ws",
        description: "Cutover drain fence checks only in_flight == 0 and calls Machine.Stop while WebSockets remain live",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M08ResetWakeInFlightOnClientDrop,
        code: "M08",
        name: "reset_wake_in_flight_on_client_drop",
        description: "Resets wake_in_flight latch when held client cancels while Machine.Wake RPC is still in flight",
        expected_invariant: InvariantId::Inv4SingleFlightWake,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M09MissingWakeSingleFlightLatch,
        code: "M09",
        name: "missing_wake_single_flight_latch",
        description: "Dispatches a Machine.Wake RPC per arriving cold request without atomic single-flight latch",
        expected_invariant: InvariantId::Inv4SingleFlightWake,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M10CallStartAfterCreate,
        code: "M10",
        name: "call_start_after_create",
        description: "Calls Machine.Start immediately after Machine.Create when Virtax Raft already set wanted=Running",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M11OmitSettledBeforeRemove,
        code: "M11",
        name: "omit_settled_before_remove",
        description: "Calls Machine.Remove before Virtax phase settles to Stopped (phase != wanted)",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M12OmitSettledBeforeHibernate,
        code: "M12",
        name: "omit_settled_before_hibernate",
        description: "Calls Machine.Hibernate during NoneHeld before a waking Virtax machine settles Running",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M13WakeNonHibernatedMachine,
        code: "M13",
        name: "wake_non_hibernated_machine",
        description: "Calls Machine.Wake on a Running machine instead of a settled Hibernated machine",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M14MissingHoldGateCap,
        code: "M14",
        name: "missing_hold_gate_cap",
        description: "Omits HoldGate max_held_requests cap allowing unbounded cold queue growth",
        expected_invariant: InvariantId::Inv6BoundedHoldGateQueue,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M15LeakStreamGuardOnRelease,
        code: "M15",
        name: "leak_stream_guard_on_release",
        description: "StreamGuard::drop omits in_flight decrement, wedging drain forever in crash-free liveness",
        expected_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        expected_liveness_scope: Some(LivenessScope::CrashFree),
        requires_liveness: true,
    },
    MutantSpec {
        id: MutantId::M16LeakWsGuardOnWsClose,
        code: "M16",
        name: "leak_ws_guard_on_ws_close",
        description: "WsGuard::drop omits active_ws decrement, wedging drain forever in crash-free liveness",
        expected_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        expected_liveness_scope: Some(LivenessScope::CrashFree),
        requires_liveness: true,
    },
    MutantSpec {
        id: MutantId::M17DeadlockMissingSigkillReconcile,
        code: "M17",
        name: "deadlock_missing_sigkill_reconcile",
        description: "Restart after SIGKILL fails to clear wake_latch after wake_tx died, creating an unrecoverable deadlock",
        expected_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        expected_liveness_scope: Some(LivenessScope::CrashRecovery),
        requires_liveness: true,
    },
    MutantSpec {
        id: MutantId::M18EgressNoneEncodesEmptyRules,
        code: "M18",
        name: "egress_none_encodes_empty_rules",
        description: "Maps EgressPolicy::None to Virtax Egress::Rules([]) (fail-open allow-all) instead of Everything(false)",
        expected_invariant: InvariantId::Ctr1ZeroEgressIsolation,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M19SkipCowPageScale4096,
        code: "M19",
        name: "skip_cow_page_scale_4096",
        description: "Omits *4096 page-to-byte scaling when building /dev/virtax-control ABI v2 CoW snapshots",
        expected_invariant: InvariantId::Ctr2CowPageScale4096,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M20LoseWalRevisionOnSigkill,
        code: "M20",
        name: "lose_wal_revision_on_sigkill",
        description: "Stops replaced VM before committing new cutover target to SQLite WAL so SIGKILL + restart restores a stopped VM",
        expected_invariant: InvariantId::Ctr3WalRevisionDurability,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M21QuiesceOnDrainTimeout,
        code: "M21",
        name: "quiesce_on_drain_timeout",
        description: "Transitions Draining replica to Quiesced on DrainOutcome::TimedOut while StreamGuard/WsGuard remain active",
        expected_invariant: InvariantId::Inv7NoLeakedGuardsOnRecovery,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M22RemovePinnedPointWithoutUnpin,
        code: "M22",
        name: "remove_pinned_point_without_unpin",
        description: "Calls Point.Remove directly on a pinned Point without calling Point.Unpin first",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M23WakeFromUndrilledPoint,
        code: "M23",
        name: "wake_from_undrilled_point",
        description: "Creates a FromPoint VM from PinnedUndrilled before the mandatory dry-boot restore drill passes",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        expected_liveness_scope: None,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M24NotifyWakeFailedKeepsLatch,
        code: "M24",
        name: "notify_wake_failed_keeps_latch",
        description: "HoldGate::notify_wake_failed omits clearing wake_in_flight latch, wedging live wakes in crash-free liveness",
        expected_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        expected_liveness_scope: Some(LivenessScope::CrashFree),
        requires_liveness: true,
    },
];

/// Result of running exhaustive BFS against a single structural mutant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantResult {
    pub code: String,
    pub name: String,
    pub description: String,
    pub expected_invariant: String,
    pub violated_invariant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness_scope: Option<LivenessScope>,
    pub killed: bool,
    pub trace_replayed: bool,
    pub states_explored: usize,
    pub transitions_explored: u64,
    pub elapsed_ms: u64,
    pub counterexample_depth: Option<usize>,
    pub counterexample_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<Counterexample>,
}

/// Aggregated structural mutation kill matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationSuiteReport {
    pub total_mutants: usize,
    pub killed_mutants: usize,
    pub survived_mutants: usize,
    pub kill_rate: f64,
    pub all_killed: bool,
    pub mutants: Vec<MutantResult>,
}

/// Runs the exhaustive BFS verifier against one mutant and replays its counterexample trace.
pub fn run_single_mutant(cfg: ModelConfig, spec: &MutantSpec) -> MutantResult {
    let verifier = BfsVerifier::new(cfg);
    let mut bfs = verifier.explore(Some(spec.id), spec.requires_liveness);
    if bfs.counterexample.is_none() && !spec.requires_liveness {
        bfs = verifier.explore(Some(spec.id), true);
    }

    let (
        killed,
        violated_invariant,
        liveness_scope,
        trace_replayed,
        counterexample_depth,
        counterexample_actions,
    ) = if let Some(ref ce) = bfs.counterexample {
        let replayed = replay_counterexample(ce, cfg, Some(spec.id)).is_ok();
        let actions = ce.steps.iter().map(|s| s.action.clone()).collect();
        (
            true,
            Some(ce.invariant_code.clone()),
            ce.liveness_scope,
            replayed,
            Some(ce.depth),
            actions,
        )
    } else {
        (false, None, None, false, None, Vec::new())
    };

    MutantResult {
        code: spec.code.to_owned(),
        name: spec.name.to_owned(),
        description: spec.description.to_owned(),
        expected_invariant: spec.expected_invariant.code().to_owned(),
        violated_invariant,
        liveness_scope,
        killed,
        trace_replayed,
        states_explored: bfs.distinct_states,
        transitions_explored: bfs.transitions,
        elapsed_ms: bfs.elapsed_ms,
        counterexample_depth,
        counterexample_actions,
        counterexample: bfs.counterexample,
    }
}

/// Executes all 24 structural mutants and builds the canonical kill matrix.
pub fn run_mutation_suite(cfg: ModelConfig) -> MutationSuiteReport {
    let mut results = Vec::with_capacity(ALL_MUTANTS.len());
    let mut killed_mutants = 0usize;

    for spec in &ALL_MUTANTS {
        let res = run_single_mutant(cfg, spec);
        if res.killed && res.trace_replayed {
            killed_mutants += 1;
        }
        results.push(res);
    }

    let total_mutants = results.len();
    let survived_mutants = total_mutants.saturating_sub(killed_mutants);
    let kill_rate = if total_mutants == 0 {
        0.0
    } else {
        (killed_mutants as f64) / (total_mutants as f64)
    };

    MutationSuiteReport {
        total_mutants,
        killed_mutants,
        survived_mutants,
        kill_rate,
        all_killed: killed_mutants == total_mutants && total_mutants == ALL_MUTANTS.len(),
        mutants: results,
    }
}
