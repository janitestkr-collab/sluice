#![forbid(unsafe_code)]

//! Exhaustive BFS formal state-space verifier and 20-mutant fault-injection suite for Sluice.
//!
//! Models Sluice's atomic `ArcSwap` cutovers, HTTP/gRPC/WebSocket RAII draining, single-flight
//! `HoldGate` wakes, Virtax Raft `phase/wanted` settlements, golden Point lifecycle, and
//! `SIGKILL` + SQLite WAL crash recovery across `>= 250,000` reachable states and
//! `>= 1,000,000` transitions.

pub mod bfs;
pub mod model;
pub mod mutants;

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::bfs::{BfsReport, BfsVerifier};
use crate::model::{InvariantId, ModelConfig};
use crate::mutants::{ALL_MUTANTS, MutationSuiteReport, run_mutation_suite};

pub const MODEL_CHECK_SCHEMA_VERSION: &str = "sluice.model_check.v1";
pub const MODEL_NAME: &str = "sluice-cutover-drain-holdgate-virtax-wal";
pub const MIN_REQUIRED_STATES: usize = 250_000;
pub const MIN_REQUIRED_TRANSITIONS: u64 = 1_000_000;
pub const REQUIRED_MUTANTS: usize = ALL_MUTANTS.len();

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("I/O error writing model-check receipt: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Verdict for one formally verified safety, liveness, or protocol contract invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantVerdict {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub passed: bool,
    pub checked_states: usize,
    pub violations: usize,
}

/// Summary metrics of the exhaustive BFS exploration on the clean Sluice model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateSpaceSummary {
    pub distinct_states: usize,
    pub transitions: u64,
    pub max_bfs_depth: usize,
    pub settled_goal_states: usize,
    pub deadlocked_states: usize,
    pub unrecoverable_states: usize,
    pub liveness_reachable_ratio: f64,
    pub meets_state_threshold: bool,
    pub meets_transition_threshold: bool,
    pub elapsed_ms: u64,
}

/// Canonical JSON receipt emitted by `sluice-model` (`results/model-check.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCheckReceipt {
    pub schema_version: String,
    pub model_name: String,
    pub passed: bool,
    pub config: ModelConfig,
    pub state_space: StateSpaceSummary,
    pub invariants: Vec<InvariantVerdict>,
    pub protocol_contracts: Vec<InvariantVerdict>,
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
    settled_goal_states: usize,
    deadlocked_states: usize,
    unrecoverable_states: usize,
    invariants: &'a [InvariantVerdict],
    protocol_contracts: &'a [InvariantVerdict],
    total_mutants: usize,
    killed_mutants: usize,
    mutant_traces: Vec<MutantTraceProjection<'a>>,
}

fn build_verdicts(list: &[InvariantId], clean: &BfsReport) -> Vec<InvariantVerdict> {
    list.iter()
        .map(|&inv| {
            let violated = match inv {
                InvariantId::Inv8LivenessZeroDeadlocks => clean
                    .liveness
                    .as_ref()
                    .map_or(0, |l| l.deadlocked_states + l.unrecoverable_states),
                _ => usize::from(
                    clean
                        .counterexample
                        .as_ref()
                        .is_some_and(|ce| ce.violated_invariant == inv),
                ),
            };
            InvariantVerdict {
                id: inv.code().to_owned(),
                name: inv.name().to_owned(),
                category: inv.category().to_owned(),
                description: inv.description().to_owned(),
                passed: violated == 0,
                checked_states: clean.distinct_states,
                violations: violated,
            }
        })
        .collect()
}

/// Runs the complete clean exhaustive BFS (with CTL liveness proof) and the 20-mutant kill suite,
/// returning a canonical `ModelCheckReceipt`.
pub fn run_full_verification(cfg: ModelConfig) -> ModelCheckReceipt {
    let verifier = BfsVerifier::new(cfg);
    let clean = verifier.explore(None, true);
    let mutation_suite = run_mutation_suite(cfg);

    let (settled_goal_states, deadlocked_states, unrecoverable_states, liveness_reachable_ratio) =
        clean.liveness.as_ref().map_or((0, 0, 0, 0.0), |live| {
            (
                live.settled_goal_states,
                live.deadlocked_states,
                live.unrecoverable_states,
                live.reachable_ratio,
            )
        });

    let meets_state_threshold = clean.distinct_states >= MIN_REQUIRED_STATES;
    let meets_transition_threshold = clean.transitions >= MIN_REQUIRED_TRANSITIONS;

    let invariants = build_verdicts(&InvariantId::CORE_EIGHT, &clean);
    let protocol_contracts = build_verdicts(&InvariantId::PROTOCOL_CONTRACTS, &clean);

    let all_invariants_ok = invariants.iter().all(|v| v.passed)
        && protocol_contracts.iter().all(|v| v.passed);

    let passed = clean.passed()
        && all_invariants_ok
        && meets_state_threshold
        && meets_transition_threshold
        && mutation_suite.all_killed;

    let state_space = StateSpaceSummary {
        distinct_states: clean.distinct_states,
        transitions: clean.transitions,
        max_bfs_depth: clean.max_depth,
        settled_goal_states,
        deadlocked_states,
        unrecoverable_states,
        liveness_reachable_ratio,
        meets_state_threshold,
        meets_transition_threshold,
        elapsed_ms: clean.elapsed_ms,
    };

    let projection = DeterministicProjection {
        schema_version: MODEL_CHECK_SCHEMA_VERSION,
        model_name: MODEL_NAME,
        passed,
        config: cfg,
        distinct_states: state_space.distinct_states,
        transitions: state_space.transitions,
        max_bfs_depth: state_space.max_bfs_depth,
        settled_goal_states: state_space.settled_goal_states,
        deadlocked_states: state_space.deadlocked_states,
        unrecoverable_states: state_space.unrecoverable_states,
        invariants: &invariants,
        protocol_contracts: &protocol_contracts,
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
        invariants,
        protocol_contracts,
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
