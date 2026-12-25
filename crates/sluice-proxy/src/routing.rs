use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use http::{HeaderMap, Uri};
use sluice_proto::{MatchRule, ReplicaPhase, ServiceSpec};

use crate::drain::{ReplicaState, StreamGuard};
use crate::hold_gate::HoldGate;
use crate::slo::SloTracker;

/// Sticky routing mode when matching a configured affinity header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickyMode {
    /// Routes directly to the pool whose `revision_id` equals the header value.
    ExactRevision,
    /// Hashes the header value deterministically into the weighted canary distribution.
    ConsistentHash,
}

/// Optional sticky header affinity attached to a `ServiceRoute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickyAffinity {
    pub header_name: String,
    pub mode: StickyMode,
}

/// A weighted revision pool (e.g. primary `v1` or canary `v2`) for a service.
#[derive(Debug, Clone)]
pub struct RevisionPool {
    pub revision_id: String,
    pub weight: u32,
    pub is_canary: bool,
    pub replicas: Vec<Arc<ReplicaState>>,
    pub slo: Arc<SloTracker>,
}

/// Immutable per-service routing configuration stored inside `RoutingSnapshot`.
#[derive(Debug, Clone)]
pub struct ServiceRoute {
    pub spec: ServiceSpec,
    pub pools: Vec<RevisionPool>,
    pub sticky: Option<StickyAffinity>,
    pub hold_gate: Arc<HoldGate>,
}

/// Immutable routing snapshot swapped atomically via `ArcSwap<RoutingSnapshot>`.
#[derive(Debug, Clone, Default)]
pub struct RoutingSnapshot {
    pub generation: u64,
    pub services: Vec<ServiceRoute>,
}

/// Selected upstream destination together with an already-acquired `StreamGuard`.
#[derive(Debug)]
pub struct RouteDecision {
    pub service_name: String,
    pub revision_id: String,
    pub is_canary: bool,
    pub replica: Arc<ReplicaState>,
    pub guard: StreamGuard,
    pub slo: Arc<SloTracker>,
}

/// Result of resolving an incoming request against the current `RoutingSnapshot`.
#[derive(Debug)]
pub enum RouteResolution {
    Selected(RouteDecision),
    NeedsHold {
        service_name: String,
        hold_gate: Arc<HoldGate>,
    },
    NotFound,
}

/// Outcome returned when a canary revision is automatically rolled back to primary.
#[derive(Debug)]
pub struct RollbackResult {
    pub fallback_revision: String,
    pub drained_replicas: Vec<Arc<ReplicaState>>,
}

/// Lock-free hot-path routing table backed by `ArcSwap<RoutingSnapshot>`.
#[derive(Debug)]
pub struct RoutingTable {
    snapshot: ArcSwap<RoutingSnapshot>,
    write_lock: Mutex<()>,
    pool_counter: AtomicU64,
    replica_counter: AtomicU64,
}

impl RoutingTable {
    pub fn new(initial: RoutingSnapshot) -> Arc<Self> {
        Arc::new(Self {
            snapshot: ArcSwap::from_pointee(initial),
            write_lock: Mutex::new(()),
            pool_counter: AtomicU64::new(0),
            replica_counter: AtomicU64::new(0),
        })
    }

    pub fn load_full(&self) -> Arc<RoutingSnapshot> {
        self.snapshot.load_full()
    }

    pub fn store(&self, mut next: RoutingSnapshot) -> Arc<RoutingSnapshot> {
        let _guard = self.write_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.snapshot.load();
        if next.generation <= cur.generation {
            next.generation = cur.generation.saturating_add(1);
        }
        let arc = Arc::new(next);
        self.snapshot.store(Arc::clone(&arc));
        arc
    }

    pub fn update(
        &self,
        f: impl FnOnce(&RoutingSnapshot) -> RoutingSnapshot,
    ) -> Arc<RoutingSnapshot> {
        let _guard = self.write_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.snapshot.load();
        let mut next = f(&cur);
        if next.generation <= cur.generation {
            next.generation = cur.generation.saturating_add(1);
        }
        let arc = Arc::new(next);
        self.snapshot.store(Arc::clone(&arc));
        arc
    }

    /// Lock-free lookup that selects a healthy replica and acquires its `StreamGuard`.
    ///
    /// Automatically retries across snapshot boundaries if a replica transitions to `Draining`
    /// concurrently during an atomic cutover.
    pub fn resolve(&self, listen_port: u16, uri: &Uri, headers: &HeaderMap) -> RouteResolution {
        for _ in 0..8 {
            let snap = self.snapshot.load();
            let snapshot_gen = snap.generation;
            let Some(route) = match_service(&snap.services, listen_port, uri, headers) else {
                return RouteResolution::NotFound;
            };

            match self.select_from_route(route, headers) {
                SelectionAttempt::Selected(decision) => {
                    return RouteResolution::Selected(decision);
                }
                SelectionAttempt::RaceRetry => continue,
                SelectionAttempt::NoHealthy => {
                    // If a concurrent cutover swapped the snapshot before marking old replicas
                    // Draining, reload immediately instead of transiently reporting NeedsHold.
                    if self.snapshot.load().generation != snapshot_gen {
                        continue;
                    }
                    return RouteResolution::NeedsHold {
                        service_name: route.spec.name.clone(),
                        hold_gate: Arc::clone(&route.hold_gate),
                    };
                }
            }
        }

        // Final deterministic pass after rapid concurrent flips.
        let snap = self.snapshot.load();
        match match_service(&snap.services, listen_port, uri, headers) {
            Some(route) => match self.select_from_route(route, headers) {
                SelectionAttempt::Selected(decision) => RouteResolution::Selected(decision),
                SelectionAttempt::RaceRetry | SelectionAttempt::NoHealthy => {
                    RouteResolution::NeedsHold {
                        service_name: route.spec.name.clone(),
                        hold_gate: Arc::clone(&route.hold_gate),
                    }
                }
            },
            None => RouteResolution::NotFound,
        }
    }

    /// Atomically replaces a service's pools via `ArcSwap::store` FIRST and ONLY THEN marks
    /// replaced replicas `Draining`, ensuring zero gap for concurrent readers.
    pub fn cutover_pools(
        &self,
        service_name: &str,
        new_pools: Vec<RevisionPool>,
    ) -> Option<Vec<Arc<ReplicaState>>> {
        let _guard = self.write_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.snapshot.load();
        let mut next = (**cur).clone();

        let svc = next
            .services
            .iter_mut()
            .find(|s| s.spec.name == service_name)?;

        let mut old_replicas = Vec::new();
        for pool in &svc.pools {
            for replica in &pool.replicas {
                let retained = new_pools
                    .iter()
                    .any(|np| np.replicas.iter().any(|nr| nr.id == replica.id));
                if !retained {
                    old_replicas.push(Arc::clone(replica));
                }
            }
        }

        let hold_gate = Arc::clone(&svc.hold_gate);
        svc.pools = new_pools;
        next.generation = cur.generation.saturating_add(1);

        // Publish new snapshot BEFORE marking old replicas Draining so concurrent readers
        // never observe a window with zero healthy replicas.
        self.snapshot.store(Arc::new(next));
        for replica in &old_replicas {
            replica.begin_drain();
        }
        hold_gate.notify_ready();

        Some(old_replicas)
    }

    /// Returns true if the named service currently has at least one healthy routable replica.
    pub fn has_healthy_replica(&self, service_name: &str) -> bool {
        let snap = self.snapshot.load();
        snap.services
            .iter()
            .find(|svc| svc.spec.name == service_name)
            .is_some_and(|svc| {
                svc.pools.iter().any(|pool| {
                    pool.weight > 0
                        && pool
                            .replicas
                            .iter()
                            .any(|r| r.phase() == ReplicaPhase::Healthy)
                })
            })
    }

    /// Atomically rolls back a canary revision to 0% weight, restores primary traffic to 100%,
    /// and marks all canary replicas `Draining` so in-flight canary streams finish cleanly.
    pub fn rollback_canary(
        &self,
        service_name: &str,
        canary_revision: &str,
    ) -> Option<RollbackResult> {
        let _guard = self.write_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.snapshot.load();
        let mut next = (**cur).clone();

        let service = next
            .services
            .iter_mut()
            .find(|svc| svc.spec.name == service_name)?;

        let mut drained_replicas = Vec::new();
        let mut canary_weight = 0u32;
        let mut found_canary = false;

        for pool in &mut service.pools {
            if pool.revision_id == canary_revision {
                found_canary = true;
                canary_weight = canary_weight.saturating_add(pool.weight);
                pool.weight = 0;
                for replica in &pool.replicas {
                    drained_replicas.push(Arc::clone(replica));
                }
            }
        }
        if !found_canary {
            return None;
        }

        let fallback = service
            .pools
            .iter_mut()
            .filter(|pool| pool.revision_id != canary_revision)
            .max_by_key(|pool| {
                let has_healthy = pool
                    .replicas
                    .iter()
                    .any(|r| r.phase() == ReplicaPhase::Healthy);
                (!pool.is_canary, has_healthy, pool.weight)
            })?;

        fallback.weight = fallback.weight.saturating_add(canary_weight).max(100);
        let fallback_revision = fallback.revision_id.clone();

        next.generation = cur.generation.saturating_add(1);
        // Publish rolled-back snapshot BEFORE marking canary replicas Draining.
        self.snapshot.store(Arc::new(next));
        for replica in &drained_replicas {
            replica.begin_drain();
        }

        Some(RollbackResult {
            fallback_revision,
            drained_replicas,
        })
    }

    fn select_from_route(&self, route: &ServiceRoute, headers: &HeaderMap) -> SelectionAttempt {
        // 1) ExactRevision sticky override, if configured and header is present.
        if let Some(sticky) = &route.sticky
            && sticky.mode == StickyMode::ExactRevision
            && let Some(val) = header_str(headers, &sticky.header_name)
            && let Some(pool) = route.pools.iter().find(|p| p.revision_id == val)
        {
            match self.acquire_from_pool(route, pool) {
                SelectionAttempt::Selected(dec) => return SelectionAttempt::Selected(dec),
                SelectionAttempt::RaceRetry => return SelectionAttempt::RaceRetry,
                SelectionAttempt::NoHealthy => {}
            }
        }

        // 2) Candidate weighted pools that have at least one healthy replica.
        let mut eligible: Vec<&RevisionPool> = Vec::with_capacity(route.pools.len());
        let mut total_weight: u64 = 0;
        for pool in &route.pools {
            if pool.weight == 0 {
                continue;
            }
            if pool
                .replicas
                .iter()
                .any(|r| r.phase() == ReplicaPhase::Healthy)
            {
                eligible.push(pool);
                total_weight += u64::from(pool.weight);
            }
        }

        if eligible.is_empty() || total_weight == 0 {
            return SelectionAttempt::NoHealthy;
        }

        let ticket = if let Some(sticky) = &route.sticky
            && sticky.mode == StickyMode::ConsistentHash
            && let Some(val) = header_str(headers, &sticky.header_name)
        {
            fnv1a64(val.as_bytes()) % total_weight
        } else {
            let mut weight_gcd = 0u64;
            for pool in &eligible {
                weight_gcd = gcd_u64(weight_gcd, u64::from(pool.weight));
            }
            let weight_gcd = weight_gcd.max(1);
            let reduced_total = total_weight / weight_gcd;
            let stride = golden_coprime_stride(reduced_total);
            let seq = self.pool_counter.fetch_add(1, Ordering::Relaxed);
            let reduced_ticket = (seq.wrapping_mul(stride)) % reduced_total;
            reduced_ticket * weight_gcd
        };

        let mut cursor = 0u64;
        let mut chosen_idx = eligible.len() - 1;
        for (idx, pool) in eligible.iter().enumerate() {
            cursor += u64::from(pool.weight);
            if ticket < cursor {
                chosen_idx = idx;
                break;
            }
        }

        // Try the selected pool first, then fail over across other eligible pools on drain races.
        let mut saw_race = false;
        for offset in 0..eligible.len() {
            let pool = eligible[(chosen_idx + offset) % eligible.len()];
            match self.acquire_from_pool(route, pool) {
                SelectionAttempt::Selected(dec) => return SelectionAttempt::Selected(dec),
                SelectionAttempt::RaceRetry => saw_race = true,
                SelectionAttempt::NoHealthy => {}
            }
        }

        if saw_race {
            SelectionAttempt::RaceRetry
        } else {
            SelectionAttempt::NoHealthy
        }
    }

    fn acquire_from_pool(&self, route: &ServiceRoute, pool: &RevisionPool) -> SelectionAttempt {
        let len = pool.replicas.len();
        if len == 0 {
            return SelectionAttempt::NoHealthy;
        }

        let start = (self.replica_counter.fetch_add(1, Ordering::Relaxed) as usize) % len;
        let mut ordered: Vec<(usize, usize)> = Vec::with_capacity(len);
        for offset in 0..len {
            let idx = (start + offset) % len;
            let replica = &pool.replicas[idx];
            if replica.phase() == ReplicaPhase::Healthy {
                ordered.push((replica.total_active(), idx));
            }
        }
        if ordered.is_empty() {
            return SelectionAttempt::NoHealthy;
        }

        // Least-active selection with round-robin tie-breaking (stable sort preserves start order).
        ordered.sort_by_key(|&(active, _)| active);

        for &(_, idx) in &ordered {
            let replica = &pool.replicas[idx];
            if let Some(guard) = replica.try_acquire_stream() {
                return SelectionAttempt::Selected(RouteDecision {
                    service_name: route.spec.name.clone(),
                    revision_id: pool.revision_id.clone(),
                    is_canary: pool.is_canary,
                    replica: Arc::clone(replica),
                    guard,
                    slo: Arc::clone(&pool.slo),
                });
            }
        }

        SelectionAttempt::RaceRetry
    }
}

enum SelectionAttempt {
    Selected(RouteDecision),
    RaceRetry,
    NoHealthy,
}

fn match_service<'a>(
    services: &'a [ServiceRoute],
    listen_port: u16,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<&'a ServiceRoute> {
    let req_host = extract_request_host(uri, headers);
    let req_path = uri.path();

    let mut best: Option<((u8, usize), &'a ServiceRoute)> = None;
    for svc in services {
        let score = match &svc.spec.match_rule {
            MatchRule::HostAndPath { host, prefix } => {
                if req_host.is_some_and(|h| host_matches(h, host)) && path_matches(req_path, prefix)
                {
                    Some((3, prefix.len()))
                } else {
                    None
                }
            }
            MatchRule::Host { host } => {
                if req_host.is_some_and(|h| host_matches(h, host)) {
                    Some((2, host.len()))
                } else {
                    None
                }
            }
            MatchRule::PathPrefix { prefix } => {
                if path_matches(req_path, prefix) {
                    Some((1, prefix.len()))
                } else {
                    None
                }
            }
            MatchRule::ListenPort { port } => (*port == listen_port).then_some((0, 1)),
        };

        if let Some(score) = score
            && best.is_none_or(|(best_score, _)| score > best_score)
        {
            best = Some((score, svc));
        }
    }

    best.map(|(_, svc)| svc)
}

fn extract_request_host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<&'a str> {
    headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
}

fn host_matches(req_host: &str, rule_host: &str) -> bool {
    if rule_host.contains(':') {
        return req_host.eq_ignore_ascii_case(rule_host);
    }
    let stripped = strip_host_port(req_host);
    stripped.eq_ignore_ascii_case(rule_host)
}

fn strip_host_port(host: &str) -> &str {
    if let Some(bracketed) = host.strip_prefix('[') {
        if let Some(end) = bracketed.find(']') {
            return &host[..=end + 1];
        }
        return host;
    }
    host.split(':').next().unwrap_or(host)
}

fn path_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" || prefix.is_empty() {
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    prefix.ends_with('/')
        || path.len() == prefix.len()
        || path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Returns a stride coprime to `modulus` near the golden ratio so weighted selection
/// visits every slot exactly once per period while smoothly interleaving canary pools.
fn golden_coprime_stride(modulus: u64) -> u64 {
    if modulus <= 2 {
        return 1;
    }
    let approx = ((modulus as f64) * 0.618_033_988_75).round() as u64;
    let mut candidate = approx.clamp(1, modulus - 1);
    for _ in 0..modulus {
        if gcd_u64(candidate, modulus) == 1 {
            return candidate;
        }
        candidate = (candidate + 1) % modulus;
        if candidate == 0 {
            candidate = 1;
        }
    }
    1
}
