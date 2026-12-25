use serde::{Deserialize, Serialize};

use crate::bfs::{BfsVerifier, Counterexample, replay_counterexample};
use crate::model::{InvariantId, ModelConfig, MutantId};

/// Static specification for one single-bug mutant in the 20-mutant fault-injection suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutantSpec {
    pub id: MutantId,
    pub code: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub expected_invariant: InvariantId,
    pub requires_liveness: bool,
}

/// Complete 20-mutant fault-injection catalog covering drain fencing, admission guards,
/// WebSocket promotion, single-flight `HoldGate` wakes, Virtax Raft `WrongPhase` rules,
/// `HoldGate` queue caps, RAII guard leaks, `SIGKILL` liveness recovery, zero-egress
/// encoding, `/dev/virtax-control` `*4096` page scaling, and SQLite WAL durability.
pub const ALL_MUTANTS: [MutantSpec; 20] = [
    MutantSpec {
        id: MutantId::M01RemoveStopDrainFence,
        code: "M01",
        name: "remove_stop_drain_fence",
        description: "Calls Machine.Stop on a Draining replica without waiting for in_flight == 0 && active_ws == 0",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M02RemoveHibernateDrainFence,
        code: "M02",
        name: "remove_hibernate_drain_fence",
        description: "Calls Machine.Hibernate on a Draining replica while active HTTP/gRPC/WS streams are open",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M03AllowDrainingAdmission,
        code: "M03",
        name: "allow_draining_admission",
        description: "Admits new HTTP/gRPC requests to a replica already in ReplicaPhase::Draining",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M04AllowQuiescedOrHibernatedAdmission,
        code: "M04",
        name: "allow_quiesced_or_hibernated_admission",
        description: "Admits new requests to a Quiesced, Hibernated, or Faulted replica",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M05CutoverMarkDrainingBeforeArcSwap,
        code: "M05",
        name: "cutover_mark_draining_before_arcswap",
        description: "Marks replaced replica Draining before atomically swapping ArcSwap<RoutingSnapshot>",
        expected_invariant: InvariantId::Inv2NoNonHealthyAdmission,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M06TransientZeroWsPromotion,
        code: "M06",
        name: "transient_zero_ws_promotion",
        description: "Drops StreamGuard before incrementing active_ws during HTTP 101->WS upgrade",
        expected_invariant: InvariantId::Inv3NoTransientZeroWsPromotion,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M07DrainIgnoresActiveWs,
        code: "M07",
        name: "drain_ignores_active_ws",
        description: "Drain fence checks only in_flight == 0 and calls Machine.Stop while WebSockets remain live",
        expected_invariant: InvariantId::Inv1DrainFenceBeforeStopOrHibernate,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M08ResetWakeInFlightOnClientDrop,
        code: "M08",
        name: "reset_wake_in_flight_on_client_drop",
        description: "Resets wake_in_flight latch when held client cancels while Machine.Wake RPC is still in flight",
        expected_invariant: InvariantId::Inv4SingleFlightWake,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M09MissingWakeSingleFlightLatch,
        code: "M09",
        name: "missing_wake_single_flight_latch",
        description: "Dispatches a Machine.Wake RPC per arriving cold request without atomic single-flight latch",
        expected_invariant: InvariantId::Inv4SingleFlightWake,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M10CallStartAfterCreate,
        code: "M10",
        name: "call_start_after_create",
        description: "Calls Machine.Start immediately after Machine.Create when Virtax Raft already set wanted=Running",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M11OmitSettledBeforeRemove,
        code: "M11",
        name: "omit_settled_before_remove",
        description: "Calls Machine.Remove before Virtax phase settles to Stopped (phase != wanted)",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M12OmitSettledBeforeHibernate,
        code: "M12",
        name: "omit_settled_before_hibernate",
        description: "Calls Machine.Hibernate before Virtax phase settles (phase != wanted)",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M13WakeNonHibernatedMachine,
        code: "M13",
        name: "wake_non_hibernated_machine",
        description: "Calls Machine.Wake on a Running machine instead of a settled Hibernated machine",
        expected_invariant: InvariantId::Inv5NoVirtaxWrongPhase,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M14MissingHoldGateCap,
        code: "M14",
        name: "missing_hold_gate_cap",
        description: "Omits HoldGate max_held_requests cap allowing unbounded cold queue growth",
        expected_invariant: InvariantId::Inv6BoundedHoldGateQueue,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M15LeakStreamGuardOnClientAbort,
        code: "M15",
        name: "leak_stream_guard_on_client_abort",
        description: "Client abort drops HTTP/gRPC stream without decrementing StreamGuard in_flight counter",
        expected_invariant: InvariantId::Inv7NoLeakedGuardsOnRecovery,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M16LeakWsGuardOnWsClose,
        code: "M16",
        name: "leak_ws_guard_on_ws_close",
        description: "WebSocket tunnel close fails to decrement WsGuard active_ws counter",
        expected_invariant: InvariantId::Inv7NoLeakedGuardsOnRecovery,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M17DeadlockMissingSigkillReconcile,
        code: "M17",
        name: "deadlock_missing_sigkill_reconcile",
        description: "Restart after SIGKILL fails to reconcile lost wake latch, creating an absorbing deadlock trap",
        expected_invariant: InvariantId::Inv8LivenessZeroDeadlocks,
        requires_liveness: true,
    },
    MutantSpec {
        id: MutantId::M18EgressNoneEncodesAllowAll,
        code: "M18",
        name: "egress_none_encodes_allow_all",
        description: "Maps EgressPolicy::None to Virtax Egress::Everything(true) instead of empty Rules([])",
        expected_invariant: InvariantId::Ctr1ZeroEgressIsolation,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M19SkipCowPageScale4096,
        code: "M19",
        name: "skip_cow_page_scale_4096",
        description: "Omits *4096 page-to-byte scaling when reading /dev/virtax-control ABI v2 CoW counters",
        expected_invariant: InvariantId::Ctr2CowPageScale4096,
        requires_liveness: false,
    },
    MutantSpec {
        id: MutantId::M20LoseWalRevisionOnSigkill,
        code: "M20",
        name: "lose_wal_revision_on_sigkill",
        description: "Skips SQLite WAL commit on cutover so SIGKILL + restart regresses active revision",
        expected_invariant: InvariantId::Ctr3WalRevisionDurability,
        requires_liveness: false,
    },
];

/// Result of running exhaustive BFS against a single fault-injected mutant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantResult {
    pub code: String,
    pub name: String,
    pub description: String,
    pub expected_invariant: String,
    pub violated_invariant: Option<String>,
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

/// Aggregated 20/20 mutation kill matrix.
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

    let (killed, violated_invariant, trace_replayed, counterexample_depth, counterexample_actions) =
        if let Some(ref ce) = bfs.counterexample {
            let replayed = replay_counterexample(ce, cfg, Some(spec.id)).is_ok();
            let actions = ce.steps.iter().map(|s| s.action.clone()).collect();
            (
                true,
                Some(ce.invariant_code.clone()),
                replayed,
                Some(ce.depth),
                actions,
            )
        } else {
            (false, None, false, None, Vec::new())
        };

    MutantResult {
        code: spec.code.to_owned(),
        name: spec.name.to_owned(),
        description: spec.description.to_owned(),
        expected_invariant: spec.expected_invariant.code().to_owned(),
        violated_invariant,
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

/// Executes all 20 mutants and builds the canonical kill matrix.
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
