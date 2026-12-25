use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::model::{
    Action, CompactState, DecodedState, InvariantId, ModelConfig, MutantId,
    check_state_invariants, check_transition_invariants, next_transitions,
};

const EMPTY_SLOT: u32 = u32::MAX;
const ROOT_PARENT: u32 = u32::MAX;

/// Fast, 100%-safe open-addressed flat hash map from canonical `u64` state to dense `u32` ID.
struct StateIndexTable {
    keys: Vec<u64>,
    ids: Vec<u32>,
    mask: usize,
    len: usize,
}

impl StateIndexTable {
    fn with_capacity(min_entries: usize) -> Self {
        let cap = (min_entries.saturating_mul(2).max(1024)).next_power_of_two();
        Self {
            keys: vec![0; cap],
            ids: vec![EMPTY_SLOT; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn hash_u64(mut x: u64) -> usize {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) as usize
    }

    fn grow(&mut self) {
        let new_cap = self.keys.len() * 2;
        let new_mask = new_cap - 1;
        let mut new_keys = vec![0u64; new_cap];
        let mut new_ids = vec![EMPTY_SLOT; new_cap];

        for (&k, &id) in self.keys.iter().zip(self.ids.iter()) {
            if id == EMPTY_SLOT {
                continue;
            }
            let mut idx = Self::hash_u64(k) & new_mask;
            while new_ids[idx] != EMPTY_SLOT {
                idx = (idx + 1) & new_mask;
            }
            new_keys[idx] = k;
            new_ids[idx] = id;
        }

        self.keys = new_keys;
        self.ids = new_ids;
        self.mask = new_mask;
    }

    /// Inserts `key -> next_id` if absent. Returns `(id, inserted)`.
    #[inline]
    fn get_or_insert(&mut self, key: u64, next_id: u32) -> (u32, bool) {
        if (self.len + 1) * 10 >= self.keys.len() * 7 {
            self.grow();
        }
        let mut idx = Self::hash_u64(key) & self.mask;
        loop {
            let cur_id = self.ids[idx];
            if cur_id == EMPTY_SLOT {
                self.keys[idx] = key;
                self.ids[idx] = next_id;
                self.len += 1;
                return (next_id, true);
            }
            if self.keys[idx] == key {
                return (cur_id, false);
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

#[derive(Clone, Copy)]
struct ParentLink {
    parent_id: u32,
    action: Action,
    depth: u16,
}

/// Scope of backward-BFS CTL liveness verification (`AG EF SettledGoal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivenessScope {
    /// Excludes `SigkillSluiced` — proves normal-operation deadlock freedom without crash escape.
    CrashFree,
    /// Full graph including `SigkillSluiced` + `RestartSluiced` — proves crash recoverability.
    CrashRecovery,
}

/// One step in a minimal BFS counterexample or refinement trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub step: usize,
    pub action: String,
    pub action_kind: Action,
    pub state: DecodedState,
}

/// Shortest BFS counterexample witness proving a safety, contract, or liveness violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterexample {
    pub violated_invariant: InvariantId,
    pub invariant_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness_scope: Option<LivenessScope>,
    pub depth: usize,
    pub reason: String,
    pub steps: Vec<TraceStep>,
}

/// Exact CTL `AG EF SettledGoal` backward-BFS liveness proof summary for one graph scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LivenessReport {
    pub scope: LivenessScope,
    pub evaluated_states: usize,
    pub settled_goal_states: usize,
    pub deadlocked_states: usize,
    pub unrecoverable_states: usize,
    pub reachable_ratio: f64,
    pub passed: bool,
}

/// Combined dual backward-BFS liveness proof: Crash-Free AND Crash-Recovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DualLivenessReport {
    pub crash_free: LivenessReport,
    pub crash_recovery: LivenessReport,
    pub passed: bool,
}

/// Complete output of an exhaustive BFS exploration run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BfsReport {
    pub distinct_states: usize,
    pub transitions: u64,
    pub max_depth: usize,
    pub elapsed_ms: u64,
    pub completed_full_graph: bool,
    pub liveness: Option<DualLivenessReport>,
    pub counterexample: Option<Counterexample>,
}

impl BfsReport {
    pub fn passed(&self) -> bool {
        self.completed_full_graph
            && self.counterexample.is_none()
            && self.liveness.as_ref().is_none_or(|live| live.passed)
    }
}

/// Directed edge stored for dual backward-BFS liveness analysis.
#[derive(Clone, Copy)]
struct DirectedEdge {
    src: u32,
    dst: u32,
    crash_free: bool,
}

/// Named predicate specifying a target state for shortest BFS trace extraction.
pub type TraceTarget = (&'static str, fn(CompactState) -> bool);

/// Exhaustive BFS state-space verifier with transition-structural invariant checks,
/// shortest counterexample extraction, and dual backward-BFS liveness proofs.
pub struct BfsVerifier {
    cfg: ModelConfig,
}

impl BfsVerifier {
    pub const fn new(cfg: ModelConfig) -> Self {
        Self { cfg }
    }

    /// Runs exhaustive BFS from `CompactState::initial()`.
    ///
    /// - Checks `check_transition_invariants(prev, action, next)` on EVERY explored transition
    ///   (including edges targeting already-visited states) and `check_state_invariants(next)`
    ///   on every newly discovered state.
    /// - Stops immediately on the first violation (minimal BFS depth) and sets
    ///   `completed_full_graph = false` so callers never misreport unchecked invariants as passed.
    /// - When `verify_liveness` is `true` and zero safety/contract violations occur, runs BOTH:
    ///   1. **Crash-Free Backward BFS** (excluding `SigkillSluiced`, over all `sluiced_alive` states)
    ///   2. **Crash-Recovery Backward BFS** (full graph including `SigkillSluiced` + `RestartSluiced`)
    pub fn explore(&self, mutant: Option<MutantId>, verify_liveness: bool) -> BfsReport {
        let started = Instant::now();
        let initial_cap = if mutant.is_none()
            || matches!(
                mutant,
                Some(
                    MutantId::M15LeakStreamGuardOnRelease
                        | MutantId::M16LeakWsGuardOnWsClose
                        | MutantId::M17DeadlockMissingSigkillReconcile
                        | MutantId::M24NotifyWakeFailedKeepsLatch
                )
            ) {
            131_072
        } else {
            4_096
        };

        let mut table = StateIndexTable::with_capacity(initial_cap);
        let mut states: Vec<CompactState> = Vec::with_capacity(initial_cap);
        let mut parents: Vec<ParentLink> = Vec::with_capacity(initial_cap);
        let mut all_out_degrees: Vec<u16> = if verify_liveness {
            Vec::with_capacity(initial_cap)
        } else {
            Vec::new()
        };
        let mut crash_free_out_degrees: Vec<u16> = if verify_liveness {
            Vec::with_capacity(initial_cap)
        } else {
            Vec::new()
        };
        let mut edges: Vec<DirectedEdge> = if verify_liveness {
            Vec::with_capacity(initial_cap.saturating_mul(6))
        } else {
            Vec::new()
        };

        let init = CompactState::initial();
        let (init_id, _) = table.get_or_insert(init.raw(), 0);
        debug_assert_eq!(init_id, 0);
        states.push(init);
        parents.push(ParentLink {
            parent_id: ROOT_PARENT,
            action: Action::Initial,
            depth: 0,
        });
        if verify_liveness {
            all_out_degrees.push(0);
            crash_free_out_degrees.push(0);
        }

        if let Some(inv) = check_state_invariants(init, self.cfg) {
            let ce = build_counterexample(
                &states,
                &parents,
                0,
                None,
                inv,
                None,
                "initial state violated invariant",
            );
            return BfsReport {
                distinct_states: 1,
                transitions: 0,
                max_depth: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                completed_full_graph: false,
                liveness: None,
                counterexample: Some(ce),
            };
        }

        let mut scratch: Vec<(Action, CompactState)> = Vec::with_capacity(64);
        let mut transitions: u64 = 0;
        let mut max_depth: usize = 0;
        let mut head: usize = 0;

        while head < states.len() {
            let cur_state = states[head];
            let cur_depth = parents[head].depth;
            if usize::from(cur_depth) > max_depth {
                max_depth = usize::from(cur_depth);
            }

            next_transitions(cur_state, self.cfg, mutant, &mut scratch);
            if verify_liveness {
                all_out_degrees[head] = scratch.len().min(u16::MAX as usize) as u16;
                let cf_deg = if cur_state.sluiced_alive() {
                    scratch
                        .iter()
                        .filter(|&&(act, dst)| !act.is_sigkill() && dst.sluiced_alive())
                        .count()
                } else {
                    0
                };
                crash_free_out_degrees[head] = cf_deg.min(u16::MAX as usize) as u16;
            }

            for &(action, next_state) in &scratch {
                transitions += 1;

                // Check transition-structural invariants on EVERY edge (even edges targeting
                // already-visited states, e.g. a spurious Machine.Start or wrong-phase RPC).
                if let Some(inv) =
                    check_transition_invariants(cur_state, action, next_state, self.cfg)
                {
                    let ce = build_counterexample(
                        &states,
                        &parents,
                        head,
                        Some((action, next_state)),
                        inv,
                        None,
                        inv.description(),
                    );
                    return BfsReport {
                        distinct_states: states.len(),
                        transitions,
                        max_depth: max_depth.max(usize::from(cur_depth) + 1),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        completed_full_graph: false,
                        liveness: None,
                        counterexample: Some(ce),
                    };
                }

                let candidate_id = states.len() as u32;
                let (dst_id, inserted) = table.get_or_insert(next_state.raw(), candidate_id);
                if inserted {
                    states.push(next_state);
                    parents.push(ParentLink {
                        parent_id: head as u32,
                        action,
                        depth: cur_depth.saturating_add(1),
                    });
                    if verify_liveness {
                        all_out_degrees.push(0);
                        crash_free_out_degrees.push(0);
                    }

                    if let Some(inv) = check_state_invariants(next_state, self.cfg) {
                        let ce = build_counterexample(
                            &states,
                            &parents,
                            dst_id as usize,
                            None,
                            inv,
                            None,
                            inv.description(),
                        );
                        return BfsReport {
                            distinct_states: states.len(),
                            transitions,
                            max_depth: max_depth.max(usize::from(cur_depth) + 1),
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            completed_full_graph: false,
                            liveness: None,
                            counterexample: Some(ce),
                        };
                    }
                }
                if verify_liveness {
                    edges.push(DirectedEdge {
                        src: head as u32,
                        dst: dst_id,
                        crash_free: cur_state.sluiced_alive()
                            && next_state.sluiced_alive()
                            && !action.is_sigkill(),
                    });
                }
            }

            head += 1;
        }

        let (liveness, counterexample) = if verify_liveness {
            let (report, first_bad) = verify_dual_backward_liveness(
                &states,
                &all_out_degrees,
                &crash_free_out_degrees,
                &edges,
            );
            let ce = first_bad.map(|(sid, scope)| {
                let deg = match scope {
                    LivenessScope::CrashFree => crash_free_out_degrees[sid],
                    LivenessScope::CrashRecovery => all_out_degrees[sid],
                };
                let reason = match (scope, deg == 0) {
                    (LivenessScope::CrashFree, true) => {
                        "crash-free deadlock sink state with zero live outgoing recovery transitions"
                    }
                    (LivenessScope::CrashFree, false) => {
                        "crash-free unrecoverable trap state: no live path without SIGKILL reaches any settled goal"
                    }
                    (LivenessScope::CrashRecovery, true) => {
                        "crash-recovery absorbing deadlock sink with zero outgoing transitions"
                    }
                    (LivenessScope::CrashRecovery, false) => {
                        "crash-recovery unrecoverable trap state: even SIGKILL + restart cannot reach any settled goal"
                    }
                };
                build_counterexample(
                    &states,
                    &parents,
                    sid,
                    None,
                    InvariantId::Inv8LivenessZeroDeadlocks,
                    Some(scope),
                    reason,
                )
            });
            (Some(report), ce)
        } else {
            (None, None)
        };

        BfsReport {
            distinct_states: states.len(),
            transitions,
            max_depth,
            elapsed_ms: started.elapsed().as_millis() as u64,
            completed_full_graph: true,
            liveness,
            counterexample,
        }
    }

    /// Explores the clean state space and extracts the shortest BFS trace from `CompactState::initial()`
    /// to the first reachable state satisfying each named predicate (used for production trace replay).
    pub fn extract_shortest_traces(
        &self,
        targets: &[TraceTarget],
    ) -> Vec<(String, Vec<(Action, CompactState)>)> {
        let mut table = StateIndexTable::with_capacity(65_536);
        let mut states: Vec<CompactState> = Vec::with_capacity(65_536);
        let mut parents: Vec<ParentLink> = Vec::with_capacity(65_536);

        let init = CompactState::initial();
        let _ = table.get_or_insert(init.raw(), 0);
        states.push(init);
        parents.push(ParentLink {
            parent_id: ROOT_PARENT,
            action: Action::Initial,
            depth: 0,
        });

        let mut found: Vec<Option<usize>> = vec![None; targets.len()];
        let mut remaining = targets.len();
        for (idx, &(_, pred)) in targets.iter().enumerate() {
            if pred(init) {
                found[idx] = Some(0);
                remaining -= 1;
            }
        }

        let mut scratch = Vec::with_capacity(64);
        let mut head = 0usize;
        while head < states.len() && remaining > 0 {
            let cur_state = states[head];
            let cur_depth = parents[head].depth;
            next_transitions(cur_state, self.cfg, None, &mut scratch);
            for &(action, next_state) in &scratch {
                let candidate_id = states.len() as u32;
                let (dst_id, inserted) = table.get_or_insert(next_state.raw(), candidate_id);
                if inserted {
                    states.push(next_state);
                    parents.push(ParentLink {
                        parent_id: head as u32,
                        action,
                        depth: cur_depth.saturating_add(1),
                    });
                    for (idx, &(_, pred)) in targets.iter().enumerate() {
                        if found[idx].is_none() && pred(next_state) {
                            found[idx] = Some(dst_id as usize);
                            remaining -= 1;
                        }
                    }
                    if remaining == 0 {
                        break;
                    }
                }
            }
            head += 1;
        }

        let mut out = Vec::with_capacity(targets.len());
        for (idx, &(name, _)) in targets.iter().enumerate() {
            if let Some(sid) = found[idx] {
                let mut chain = Vec::new();
                let mut cur = sid;
                loop {
                    let link = parents[cur];
                    chain.push((link.action, states[cur]));
                    if link.parent_id == ROOT_PARENT {
                        break;
                    }
                    cur = link.parent_id as usize;
                }
                chain.reverse();
                out.push((name.to_owned(), chain));
            }
        }
        out
    }

    /// Collects all reachable states of the clean model (used by anti-padding and edge audits).
    pub fn collect_reachable_states(&self) -> Vec<CompactState> {
        let mut table = StateIndexTable::with_capacity(65_536);
        let mut states: Vec<CompactState> = Vec::with_capacity(65_536);

        let init = CompactState::initial();
        let _ = table.get_or_insert(init.raw(), 0);
        states.push(init);

        let mut scratch = Vec::with_capacity(64);
        let mut head = 0usize;
        while head < states.len() {
            let cur = states[head];
            next_transitions(cur, self.cfg, None, &mut scratch);
            for &(_, next) in &scratch {
                let candidate_id = states.len() as u32;
                let (_, inserted) = table.get_or_insert(next.raw(), candidate_id);
                if inserted {
                    states.push(next);
                }
            }
            head += 1;
        }
        states
    }
}

/// Runs linear-time `O(|V| + |E|)` CSR backward BFS for one graph scope (`CrashFree` or `CrashRecovery`).
fn run_scoped_backward_bfs(
    states: &[CompactState],
    out_degrees: &[u16],
    edges: &[DirectedEdge],
    scope: LivenessScope,
) -> (LivenessReport, Option<usize>) {
    let n = states.len();
    let crash_free_only = scope == LivenessScope::CrashFree;

    let mut rev_deg = vec![0u32; n];
    let mut edge_count = 0usize;
    for edge in edges {
        if crash_free_only && !edge.crash_free {
            continue;
        }
        rev_deg[edge.dst as usize] += 1;
        edge_count += 1;
    }

    let mut rev_head = vec![0usize; n + 1];
    for i in 0..n {
        rev_head[i + 1] = rev_head[i] + (rev_deg[i] as usize);
    }

    let mut cursor = rev_head[..n].to_vec();
    let mut rev_src = vec![0u32; edge_count];
    for edge in edges {
        if crash_free_only && !edge.crash_free {
            continue;
        }
        let pos = cursor[edge.dst as usize];
        rev_src[pos] = edge.src;
        cursor[edge.dst as usize] = pos + 1;
    }

    let mut can_reach_goal = vec![false; n];
    let mut queue: Vec<u32> = Vec::with_capacity(n);
    let mut evaluated_states = 0usize;
    let mut settled_goal_states = 0usize;
    let mut deadlocked_states = 0usize;

    for (idx, &st) in states.iter().enumerate() {
        if crash_free_only && !st.sluiced_alive() {
            continue;
        }
        evaluated_states += 1;
        if st.is_settled_goal() {
            can_reach_goal[idx] = true;
            settled_goal_states += 1;
            queue.push(idx as u32);
        } else if out_degrees[idx] == 0 {
            deadlocked_states += 1;
        }
    }

    let mut qhead = 0usize;
    while qhead < queue.len() {
        let dst = queue[qhead] as usize;
        qhead += 1;
        let start = rev_head[dst];
        let end = rev_head[dst + 1];
        for &src in &rev_src[start..end] {
            let s = src as usize;
            if crash_free_only && !states[s].sluiced_alive() {
                continue;
            }
            if !can_reach_goal[s] {
                can_reach_goal[s] = true;
                queue.push(src);
            }
        }
    }

    let mut unrecoverable_states = 0usize;
    let mut first_unrecoverable: Option<usize> = None;
    for (idx, &st) in states.iter().enumerate() {
        if crash_free_only && !st.sluiced_alive() {
            continue;
        }
        if !can_reach_goal[idx] {
            unrecoverable_states += 1;
            if first_unrecoverable.is_none() {
                first_unrecoverable = Some(idx);
            }
        }
    }

    let reachable_ratio = if evaluated_states == 0 {
        1.0
    } else {
        (evaluated_states - unrecoverable_states) as f64 / (evaluated_states as f64)
    };

    let report = LivenessReport {
        scope,
        evaluated_states,
        settled_goal_states,
        deadlocked_states,
        unrecoverable_states,
        reachable_ratio,
        passed: deadlocked_states == 0 && unrecoverable_states == 0 && settled_goal_states > 0,
    };

    (report, first_unrecoverable)
}

/// Runs BOTH Crash-Free Liveness (excluding `SigkillSluiced`) AND Crash-Recovery Liveness.
fn verify_dual_backward_liveness(
    states: &[CompactState],
    all_out_degrees: &[u16],
    crash_free_out_degrees: &[u16],
    edges: &[DirectedEdge],
) -> (DualLivenessReport, Option<(usize, LivenessScope)>) {
    let (crash_free, cf_bad) =
        run_scoped_backward_bfs(states, crash_free_out_degrees, edges, LivenessScope::CrashFree);
    let (crash_recovery, cr_bad) =
        run_scoped_backward_bfs(states, all_out_degrees, edges, LivenessScope::CrashRecovery);

    let passed = crash_free.passed && crash_recovery.passed;
    // Prefer reporting CrashRecovery when it fails (e.g. SIGKILL reconcile bug M17 where even
    // crash recovery cannot escape); otherwise report CrashFree (e.g. live guard leak M15/M16/M24).
    let first_bad = cr_bad
        .map(|sid| (sid, LivenessScope::CrashRecovery))
        .or_else(|| cf_bad.map(|sid| (sid, LivenessScope::CrashFree)));

    (
        DualLivenessReport {
            crash_free,
            crash_recovery,
            passed,
        },
        first_bad,
    )
}

fn build_counterexample(
    states: &[CompactState],
    parents: &[ParentLink],
    anchor_id: usize,
    extra_step: Option<(Action, CompactState)>,
    violated_invariant: InvariantId,
    liveness_scope: Option<LivenessScope>,
    reason: &str,
) -> Counterexample {
    let mut chain: Vec<(Action, CompactState)> = Vec::new();
    let mut cur = anchor_id;
    loop {
        let link = parents[cur];
        chain.push((link.action, states[cur]));
        if link.parent_id == ROOT_PARENT {
            break;
        }
        cur = link.parent_id as usize;
    }
    chain.reverse();
    if let Some(extra) = extra_step {
        chain.push(extra);
    }

    let depth = chain.len().saturating_sub(1);
    let steps = chain
        .into_iter()
        .enumerate()
        .map(|(step, (action, st))| TraceStep {
            step,
            action: action.label(),
            action_kind: action,
            state: st.decode(),
        })
        .collect();

    Counterexample {
        violated_invariant,
        invariant_code: violated_invariant.code().to_owned(),
        liveness_scope,
        depth,
        reason: reason.to_owned(),
        steps,
    }
}

/// Independently replays a counterexample trace from `CompactState::initial()` through
/// `next_transitions` and verifies:
/// - Every step is an enabled transition producing the exact recorded state.
/// - Safety/contract counterexamples violate `ce.violated_invariant` on the final transition/state.
/// - Liveness (`INV-8`) counterexamples genuinely cannot reach ANY `is_settled_goal()` state via
///   an independent forward reachability search under `ce.liveness_scope` (`CrashFree` or `CrashRecovery`).
pub fn replay_counterexample(
    ce: &Counterexample,
    cfg: ModelConfig,
    mutant: Option<MutantId>,
) -> Result<CompactState, String> {
    if ce.steps.is_empty() {
        return Err("counterexample trace is empty".to_owned());
    }
    let mut cur = CompactState::initial();
    if ce.steps[0].state != cur.decode() {
        return Err("counterexample step 0 does not match initial state".to_owned());
    }

    let mut prev = cur;
    let mut last_action = Action::Initial;
    let mut scratch = Vec::with_capacity(64);

    for step in &ce.steps[1..] {
        next_transitions(cur, cfg, mutant, &mut scratch);
        let matched = scratch
            .iter()
            .find(|(act, st)| *act == step.action_kind && st.decode() == step.state)
            .map(|(_, st)| *st);
        let Some(next) = matched else {
            return Err(format!(
                "step {} action {} is not enabled or produced mismatched state",
                step.step, step.action
            ));
        };
        prev = cur;
        last_action = step.action_kind;
        cur = next;
    }

    if ce.violated_invariant == InvariantId::Inv8LivenessZeroDeadlocks {
        let scope = ce.liveness_scope.ok_or_else(|| {
            "INV-8 counterexample is missing liveness_scope (crash_free or crash_recovery)"
                .to_owned()
        })?;
        if cur.is_settled_goal() {
            return Err("INV-8 counterexample final state is already a settled goal".to_owned());
        }
        verify_unrecoverable_from(cur, cfg, mutant, scope)?;
        return Ok(cur);
    }

    let found = check_transition_invariants(prev, last_action, cur, cfg)
        .or_else(|| check_state_invariants(cur, cfg));
    match found {
        Some(inv) if inv == ce.violated_invariant => Ok(cur),
        other => Err(format!(
            "final replayed transition/state yielded {:?}, expected {:?}",
            other, ce.violated_invariant
        )),
    }
}

/// Independent forward reachability check proving `start` has ZERO path to any `is_settled_goal()`
/// state within `scope` (`CrashFree` excludes `SigkillSluiced`; `CrashRecovery` allows all edges).
fn verify_unrecoverable_from(
    start: CompactState,
    cfg: ModelConfig,
    mutant: Option<MutantId>,
    scope: LivenessScope,
) -> Result<(), String> {
    let crash_free_only = scope == LivenessScope::CrashFree;
    if crash_free_only && !start.sluiced_alive() {
        return Err("crash-free liveness counterexample ended in a crashed state".to_owned());
    }

    let mut seen = StateIndexTable::with_capacity(16_384);
    let mut queue = Vec::with_capacity(16_384);
    let _ = seen.get_or_insert(start.raw(), 0);
    queue.push(start);

    let mut scratch = Vec::with_capacity(64);
    let mut head = 0usize;
    while head < queue.len() {
        let cur = queue[head];
        head += 1;

        if cur.is_settled_goal() {
            return Err(format!(
                "INV-8 replay FAILED: settled goal {:?} IS reachable from supposed trap state under {:?}",
                cur.decode(),
                scope
            ));
        }

        next_transitions(cur, cfg, mutant, &mut scratch);
        for &(action, next) in &scratch {
            if crash_free_only && (action.is_sigkill() || !next.sluiced_alive()) {
                continue;
            }
            let next_id = queue.len() as u32;
            let (_, inserted) = seen.get_or_insert(next.raw(), next_id);
            if inserted {
                queue.push(next);
            }
        }
    }

    Ok(())
}
