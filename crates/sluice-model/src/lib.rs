#![forbid(unsafe_code)]

//! Exhaustive BFS formal state-space verifier, production refinement checker, and 24-mutant
//! structural fault-injection suite for Sluice.
//!
//! Models Sluice's 2-step `SeqCst` Dekker `try_acquire_stream` admission protocol, lock-free
//! `ArcSwap<RoutingSnapshot>` stale readers vs `cutover_pools`, non-atomic `ArcSwap -> WAL`
//! crash windows, `DrainOutcome::TimedOut`, `HoldGate::notify_wake_failed()`, coupled
//! `PointState` / `DiskBank` / `PoolBudgetGuard`, and independent Virtax `v0.1.20` Raft
//! machine phase rules — coupled directly to `sluice-proto`, `sluice-sys`, `sluice-proxy`,
//! and `sluice-ctrl`.

pub mod bfs;
pub mod model;
pub mod mutants;
pub mod refinement;

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::bfs::{BfsReport, BfsVerifier, DualLivenessReport};
use crate::model::{InvariantId, ModelConfig};
use crate::mutants::{ALL_MUTANTS, MutationSuiteReport, run_mutation_suite};
use crate::refinement::{ProductionRefinementReport, run_production_refinement};

pub const MODEL_CHECK_SCHEMA_VERSION: &str = "sluice.model_check.v2";
pub const MODEL_NAME: &str = "sluice-dekker-arcswap-holdgate-virtax-wal-points";
pub const REQUIRED_MUTANTS: usize = ALL_MUTANTS.len();

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("I/O error writing model-check receipt: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Exact verification status for one invariant, distinguishing full-graph passes from
/// invariants left unchecked after an early safety abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    Passed,
    Failed,
    UncheckedAfterAbort,
}

/// Verdict for one formally verified safety, liveness, or protocol contract invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantVerdict {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub status: VerdictStatus,
    pub passed: bool,
    pub checked_states: usize,
    pub violations: usize,
}

/// Honest, unpadded summary metrics of the exhaustive BFS exploration on the clean Sluice model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateSpaceSummary {
    pub distinct_states: usize,
    pub transitions: u64,
    pub max_bfs_depth: usize,
    pub completed_full_graph: bool,
    pub crash_free_evaluated_states: usize,
    pub crash_free_settled_goals: usize,
    pub crash_free_deadlocks: usize,
    pub crash_free_unrecoverable: usize,
    pub crash_free_reachable_ratio: f64,
    pub crash_recovery_evaluated_states: usize,
    pub crash_recovery_settled_goals: usize,
    pub crash_recovery_deadlocks: usize,
    pub crash_recovery_unrecoverable: usize,
    pub crash_recovery_reachable_ratio: f64,
    pub elapsed_ms: u64,
}

/// Canonical JSON receipt emitted by `sluice-model`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCheckReceipt {
    pub schema_version: String,
    pub model_name: String,
    pub passed: bool,
    pub config: ModelConfig,
    pub state_space: StateSpaceSummary,
    pub liveness: Option<DualLivenessReport>,
    pub invariants: Vec<InvariantVerdict>,
    pub protocol_contracts: Vec<InvariantVerdict>,
    pub production_refinement: ProductionRefinementReport,
    pub mutation_suite: MutationSuiteReport,
    pub deterministic_digest_sha256: String,
}

#[derive(Serialize)]
struct MutantTraceProjection<'a> {
    code: &'a str,
    violated_invariant: Option<&'a str>,
    killed_and_replayed: bool,
    states_explored: usize,
    transitions_explored: u64,
    counterexample_depth: Option<usize>,
    counterexample_actions: &'a [String],
}

/// Deterministic projection excluding wall-clock timings for reproducible digest calculation.
#[derive(Serialize)]
struct DeterministicProjection<'a> {
    schema_version: &'a str,
    model_name: &'a str,
    passed: bool,
    config: ModelConfig,
    distinct_states: usize,
    transitions: u64,
    max_bfs_depth: usize,
    completed_full_graph: bool,
    crash_free_settled_goals: usize,
    crash_free_unrecoverable: usize,
    crash_recovery_settled_goals: usize,
    crash_recovery_unrecoverable: usize,
    invariants: &'a [InvariantVerdict],
    protocol_contracts: &'a [InvariantVerdict],
    production_refinement: &'a ProductionRefinementReport,
    total_mutants: usize,
    killed_mutants: usize,
    mutant_traces: Vec<MutantTraceProjection<'a>>,
}

/// Builds per-invariant verdicts from a `BfsReport`.
///
/// If exploration aborted early on a safety/contract violation (`!report.completed_full_graph`),
/// only the violating invariant is marked `Failed`; all remaining invariants are marked
/// `UncheckedAfterAbort` (`passed: false`) rather than falsely reporting `Passed`.
pub fn build_verdicts(list: &[InvariantId], report: &BfsReport) -> Vec<InvariantVerdict> {
    let aborted_on = if report.completed_full_graph {
        None
    } else {
        report
            .counterexample
            .as_ref()
            .map(|ce| ce.violated_invariant)
    };

    list.iter()
        .map(|&inv| {
            let (status, violations) = if let Some(failed_inv) = aborted_on {
                if inv == failed_inv {
                    (VerdictStatus::Failed, 1)
                } else {
                    (VerdictStatus::UncheckedAfterAbort, 0)
                }
            } else {
                match inv {
                    InvariantId::Inv8LivenessZeroDeadlocks => match report.liveness.as_ref() {
                        Some(dual) => {
                            let bad = dual.crash_free.deadlocked_states
                                + dual.crash_free.unrecoverable_states
                                + dual.crash_recovery.deadlocked_states
                                + dual.crash_recovery.unrecoverable_states;
                            if dual.passed && bad == 0 {
                                (VerdictStatus::Passed, 0)
                            } else {
                                (VerdictStatus::Failed, bad.max(1))
                            }
                        }
                        None => (VerdictStatus::UncheckedAfterAbort, 0),
                    },
                    _ => {
                        let violated = usize::from(
                            report
                                .counterexample
                                .as_ref()
                                .is_some_and(|ce| ce.violated_invariant == inv),
                        );
                        if violated == 0 {
                            (VerdictStatus::Passed, 0)
                        } else {
                            (VerdictStatus::Failed, violated)
                        }
                    }
                }
            };

            InvariantVerdict {
                id: inv.code().to_owned(),
                name: inv.name().to_owned(),
                category: inv.category().to_owned(),
                description: inv.description().to_owned(),
                status,
                passed: status == VerdictStatus::Passed,
                checked_states: report.distinct_states,
                violations,
            }
        })
        .collect()
}

/// Runs the complete clean exhaustive BFS (with dual Crash-Free + Crash-Recovery liveness),
/// real production coupling/trace refinement, and the 24-mutant structural kill suite.
pub fn run_full_verification(cfg: ModelConfig) -> ModelCheckReceipt {
    let verifier = BfsVerifier::new(cfg);
    let clean = verifier.explore(None, true);
    let production_refinement = run_production_refinement(cfg);
    let mutation_suite = run_mutation_suite(cfg);

    let state_space = match clean.liveness.as_ref() {
        Some(dual) => StateSpaceSummary {
            distinct_states: clean.distinct_states,
            transitions: clean.transitions,
            max_bfs_depth: clean.max_depth,
            completed_full_graph: clean.completed_full_graph,
            crash_free_evaluated_states: dual.crash_free.evaluated_states,
            crash_free_settled_goals: dual.crash_free.settled_goal_states,
            crash_free_deadlocks: dual.crash_free.deadlocked_states,
            crash_free_unrecoverable: dual.crash_free.unrecoverable_states,
            crash_free_reachable_ratio: dual.crash_free.reachable_ratio,
            crash_recovery_evaluated_states: dual.crash_recovery.evaluated_states,
            crash_recovery_settled_goals: dual.crash_recovery.settled_goal_states,
            crash_recovery_deadlocks: dual.crash_recovery.deadlocked_states,
            crash_recovery_unrecoverable: dual.crash_recovery.unrecoverable_states,
            crash_recovery_reachable_ratio: dual.crash_recovery.reachable_ratio,
            elapsed_ms: clean.elapsed_ms,
        },
        None => StateSpaceSummary {
            distinct_states: clean.distinct_states,
            transitions: clean.transitions,
            max_bfs_depth: clean.max_depth,
            completed_full_graph: clean.completed_full_graph,
            crash_free_evaluated_states: 0,
            crash_free_settled_goals: 0,
            crash_free_deadlocks: 0,
            crash_free_unrecoverable: 0,
            crash_free_reachable_ratio: 0.0,
            crash_recovery_evaluated_states: 0,
            crash_recovery_settled_goals: 0,
            crash_recovery_deadlocks: 0,
            crash_recovery_unrecoverable: 0,
            crash_recovery_reachable_ratio: 0.0,
            elapsed_ms: clean.elapsed_ms,
        },
    };

    let invariants = build_verdicts(&InvariantId::CORE_EIGHT, &clean);
    let protocol_contracts = build_verdicts(&InvariantId::PROTOCOL_CONTRACTS, &clean);

    let all_invariants_ok = invariants.iter().all(|v| v.passed)
        && protocol_contracts.iter().all(|v| v.passed);

    let passed = clean.passed()
        && all_invariants_ok
        && production_refinement.all_passed
        && mutation_suite.all_killed;

    let projection = DeterministicProjection {
        schema_version: MODEL_CHECK_SCHEMA_VERSION,
        model_name: MODEL_NAME,
        passed,
        config: cfg,
        distinct_states: state_space.distinct_states,
        transitions: state_space.transitions,
        max_bfs_depth: state_space.max_bfs_depth,
        completed_full_graph: state_space.completed_full_graph,
        crash_free_settled_goals: state_space.crash_free_settled_goals,
        crash_free_unrecoverable: state_space.crash_free_unrecoverable,
        crash_recovery_settled_goals: state_space.crash_recovery_settled_goals,
        crash_recovery_unrecoverable: state_space.crash_recovery_unrecoverable,
        invariants: &invariants,
        protocol_contracts: &protocol_contracts,
        production_refinement: &production_refinement,
        total_mutants: mutation_suite.total_mutants,
        killed_mutants: mutation_suite.killed_mutants,
        mutant_traces: mutation_suite
            .mutants
            .iter()
            .map(|m| MutantTraceProjection {
                code: m.code.as_str(),
                violated_invariant: m.violated_invariant.as_deref(),
                killed_and_replayed: m.killed && m.trace_replayed,
                states_explored: m.states_explored,
                transitions_explored: m.transitions_explored,
                counterexample_depth: m.counterexample_depth,
                counterexample_actions: m.counterexample_actions.as_slice(),
            })
            .collect(),
    };
    let canonical_bytes = serde_json::to_vec(&projection)
        .expect("deterministic projection serialization is infallible");
    let digest = hex::encode(Sha256::digest(&canonical_bytes));

    ModelCheckReceipt {
        schema_version: MODEL_CHECK_SCHEMA_VERSION.to_owned(),
        model_name: MODEL_NAME.to_owned(),
        passed,
        config: cfg,
        state_space,
        liveness: clean.liveness,
        invariants,
        protocol_contracts,
        production_refinement,
        mutation_suite,
        deterministic_digest_sha256: digest,
    }
}

/// Writes the canonical `ModelCheckReceipt` JSON file with LF line endings.
pub fn write_receipt_json(path: &Path, receipt: &ModelCheckReceipt) -> Result<(), ModelError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut json = serde_json::to_string_pretty(receipt)?;
    json.push('\n');
    std::fs::write(path, json.as_bytes())?;
    Ok(())
}
