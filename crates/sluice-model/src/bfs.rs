use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::model::{
    Action, CompactState, DecodedState, InvariantId, ModelConfig, MutantId,
    check_safety_invariants, next_transitions,
};

const EMPTY_SLOT: u32 = u32::MAX;
const ROOT_PARENT: u32 = u32::MAX;

/// Fast, 100%-safe open-addressed flat hash map from canonical `u64` state to dense `u32` ID.
///
/// Avoids `SipHash` overhead and per-bucket allocations during multi-million-transition BFS.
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

/// One step in a minimal BFS counterexample trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub step: usize,
    pub action: String,
    pub action_kind: Action,
    pub state: DecodedState,
}

/// Shortest BFS counterexample witness proving an invariant or liveness violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterexample {
    pub violated_invariant: InvariantId,
    pub invariant_code: String,
    pub depth: usize,
    pub reason: String,
    pub steps: Vec<TraceStep>,
}

/// Exact CTL `AG EF SettledGoal` backward-BFS liveness proof summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LivenessReport {
    pub settled_goal_states: usize,
    pub deadlocked_states: usize,
    pub unrecoverable_states: usize,
    pub reachable_ratio: f64,
    pub passed: bool,
}

/// Complete output of an exhaustive BFS exploration run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BfsReport {
    pub distinct_states: usize,
    pub transitions: u64,
    pub max_depth: usize,
    pub elapsed_ms: u64,
    pub liveness: Option<LivenessReport>,
    pub counterexample: Option<Counterexample>,
}

impl BfsReport {
    pub fn passed(&self) -> bool {
        self.counterexample.is_none()
            && self.liveness.as_ref().is_none_or(|live| live.passed)
    }
}

/// Exhaustive BFS state-space verifier with shortest counterexample extraction
/// and exact backward-BFS liveness / deadlock verification.
pub struct BfsVerifier {
    cfg: ModelConfig,
}

impl BfsVerifier {
    pub const fn new(cfg: ModelConfig) -> Self {
        Self { cfg }
    }

    /// Runs exhaustive BFS from `CompactState::initial()`.
    ///
    /// - Stops immediately on the first safety or contract invariant violation (guaranteed
    ///   minimal-depth counterexample due to BFS level-order exploration).
    /// - When `verify_liveness` is `true` and zero safety violations occur, executes a
    ///   linear-time backward BFS from every settled healthy/quiesced goal state across the
    ///   entire reachable transition graph to prove zero deadlocks and universal recoverability.
    pub fn explore(&self, mutant: Option<MutantId>, verify_liveness: bool) -> BfsReport {
        let started = Instant::now();
        let initial_cap = if mutant.is_none() || matches!(mutant, Some(MutantId::M17DeadlockMissingSigkillReconcile)) {
            512_000
        } else {
            4_096
        };

        let mut table = StateIndexTable::with_capacity(initial_cap);
        let mut states: Vec<CompactState> = Vec::with_capacity(initial_cap);
        let mut parents: Vec<ParentLink> = Vec::with_capacity(initial_cap);
        let mut out_degrees: Vec<u16> = if verify_liveness {
            Vec::with_capacity(initial_cap)
        } else {
            Vec::new()
        };
        let mut edges: Vec<(u32, u32)> = if verify_liveness {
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
            out_degrees.push(0);
        }

        if let Some(inv) = check_safety_invariants(init, self.cfg) {
            let ce = build_counterexample(&states, &parents, 0, inv, "initial state violated invariant");
            return BfsReport {
                distinct_states: 1,
                transitions: 0,
                max_depth: 0,
                elapsed_ms: started.elapsed().as_millis() as u64,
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
                out_degrees[head] = scratch.len().min(u16::MAX as usize) as u16;
            }

            for &(action, next_state) in &scratch {
                transitions += 1;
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
                        out_degrees.push(0);
                    }

                    if let Some(inv) = check_safety_invariants(next_state, self.cfg) {
                        let ce = build_counterexample(
                            &states,
                            &parents,
                            dst_id as usize,
                            inv,
                            inv.description(),
                        );
                        return BfsReport {
                            distinct_states: states.len(),
                            transitions,
                            max_depth: max_depth.max(usize::from(cur_depth) + 1),
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            liveness: None,
                            counterexample: Some(ce),
                        };
                    }
                }
                if verify_liveness {
                    edges.push((head as u32, dst_id));
                }
            }

            head += 1;
        }

        let (liveness, counterexample) = if verify_liveness {
            let (report, bad_state_id) = verify_backward_liveness(&states, &out_degrees, &edges);
            let ce = bad_state_id.map(|sid| {
                let reason = if out_degrees[sid] == 0 {
                    "absorbing deadlock sink state with zero outgoing recovery transitions"
                } else {
                    "unrecoverable trap state with no path to any settled healthy or quiesced state"
                };
                build_counterexample(
                    &states,
                    &parents,
                    sid,
                    InvariantId::Inv8LivenessZeroDeadlocks,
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
            liveness,
            counterexample,
        }
    }
}

/// Linear-time `O(|V| + |E|)` CSR backward BFS proving `AG EF SettledGoal`.
fn verify_backward_liveness(
    states: &[CompactState],
    out_degrees: &[u16],
    edges: &[(u32, u32)],
) -> (LivenessReport, Option<usize>) {
    let n = states.len();
    let mut rev_deg = vec![0u32; n];
    for &(_, dst) in edges {
        rev_deg[dst as usize] += 1;
    }

    let mut rev_head = vec![0usize; n + 1];
    for i in 0..n {
        rev_head[i + 1] = rev_head[i] + (rev_deg[i] as usize);
    }

    let mut cursor = rev_head[..n].to_vec();
    let mut rev_src = vec![0u32; edges.len()];
    for &(src, dst) in edges {
        let pos = cursor[dst as usize];
        rev_src[pos] = src;
        cursor[dst as usize] = pos + 1;
    }

    let mut can_reach_goal = vec![false; n];
    let mut queue: Vec<u32> = Vec::with_capacity(n);
    let mut settled_goal_states = 0usize;
    let mut deadlocked_states = 0usize;

    for (idx, &st) in states.iter().enumerate() {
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
            if !can_reach_goal[s] {
                can_reach_goal[s] = true;
                queue.push(src);
            }
        }
    }

    let mut unrecoverable_states = 0usize;
    let mut first_unrecoverable: Option<usize> = None;
    for (idx, &ok) in can_reach_goal.iter().enumerate() {
        if !ok {
            unrecoverable_states += 1;
            if first_unrecoverable.is_none() {
                first_unrecoverable = Some(idx);
            }
        }
    }

    let reachable_ratio = if n == 0 {
        1.0
    } else {
        (n - unrecoverable_states) as f64 / (n as f64)
    };

    let report = LivenessReport {
        settled_goal_states,
        deadlocked_states,
        unrecoverable_states,
        reachable_ratio,
        passed: deadlocked_states == 0 && unrecoverable_states == 0 && settled_goal_states > 0,
    };

    (report, first_unrecoverable)
}

fn build_counterexample(
    states: &[CompactState],
    parents: &[ParentLink],
    target_id: usize,
    violated_invariant: InvariantId,
    reason: &str,
) -> Counterexample {
    let mut chain: Vec<(Action, CompactState)> = Vec::new();
    let mut cur = target_id;
    loop {
        let link = parents[cur];
        chain.push((link.action, states[cur]));
        if link.parent_id == ROOT_PARENT {
            break;
        }
        cur = link.parent_id as usize;
    }
    chain.reverse();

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
        depth,
        reason: reason.to_owned(),
        steps,
    }
}

/// Independently replays a counterexample trace from `CompactState::initial()` through
/// `next_transitions` to prove that every transition in the trace is valid and reaches
/// the exact final violating state.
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
        cur = next;
    }

    if ce.violated_invariant != InvariantId::Inv8LivenessZeroDeadlocks {
        match check_safety_invariants(cur, cfg) {
            Some(found) if found == ce.violated_invariant => Ok(cur),
            other => Err(format!(
                "final replayed state yielded {:?}, expected {:?}",
                other, ce.violated_invariant
            )),
        }
    } else {
        Ok(cur)
    }
}
