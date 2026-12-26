use std::borrow::Cow;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use http::{HeaderMap, Uri, Version};
use sluice_proto::{MatchRule, ReplicaPhase, ServiceSpec};

use crate::crypto::{constant_time_eq_32, hex_decode_32, hex_encode, hmac_sha256};
use crate::drain::{CachePadded, ReplicaState, StreamGuard};
use crate::error::ProxyError;
use crate::hold_gate::HoldGate;
use crate::slo::SloTracker;

/// Minimum required length (bytes) for an `ExactRevisionPolicy::HmacSha256` signing secret.
pub const MIN_EXACT_REVISION_HMAC_SECRET_LEN: usize = 32;

/// Trust policy governing `StickyMode::ExactRevision` header routing overrides.
///
/// Defaults to [`ExactRevisionPolicy::Disabled`] (fail-closed) so untrusted external clients
/// cannot pin 100% of requests directly onto a canary pool via a raw revision header.
#[derive(Clone, Default)]
pub enum ExactRevisionPolicy {
    /// Fail-closed default: ignore `StickyMode::ExactRevision` header overrides and fall
    /// through to normal weighted pool selection.
    #[default]
    Disabled,
    /// Accept `StickyMode::ExactRevision` only when the header carries a valid constant-time
    /// HMAC-SHA256 token formatted as `<revision_id>.<hex_hmac_sha256(secret, "<service>:<revision_id>")>`.
    HmacSha256 { secret: Vec<u8> },
    /// Explicitly trust raw `<revision_id>` headers (only safe behind a trusted internal
    /// ingress that authenticates or strips external override headers).
    TrustedInternal,
}

impl ExactRevisionPolicy {
    /// Builds an HMAC-SHA256 verification policy, rejecting secrets shorter than 32 bytes.
    pub fn hmac_sha256(secret: impl Into<Vec<u8>>) -> Result<Self, ProxyError> {
        let secret = secret.into();
        if secret.len() < MIN_EXACT_REVISION_HMAC_SECRET_LEN {
            return Err(ProxyError::InvalidHttp(format!(
                "exact-revision HMAC secret must be at least {MIN_EXACT_REVISION_HMAC_SECRET_LEN} bytes"
            )));
        }
        Ok(Self::HmacSha256 { secret })
    }
}

impl fmt::Debug for ExactRevisionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("ExactRevisionPolicy::Disabled"),
            Self::HmacSha256 { .. } => {
                f.write_str("ExactRevisionPolicy::HmacSha256 { secret: [REDACTED] }")
            }
            Self::TrustedInternal => f.write_str("ExactRevisionPolicy::TrustedInternal"),
        }
    }
}

/// Signs an authenticated `StickyMode::ExactRevision` header token bound to `(service_name, revision_id)`.
pub fn sign_exact_revision_token(secret: &[u8], service_name: &str, revision_id: &str) -> String {
    let payload = exact_revision_mac_payload(service_name, revision_id);
    let mac = hmac_sha256(secret, payload.as_bytes());
    format!("{revision_id}.{}", hex_encode(&mac))
}

/// Verifies an HMAC-SHA256 signed `StickyMode::ExactRevision` header value in constant time
/// and returns the authenticated `revision_id` on success.
pub fn verify_exact_revision_token<'a>(
    secret: &[u8],
    service_name: &str,
    header_value: &'a str,
) -> Option<&'a str> {
    if secret.len() < MIN_EXACT_REVISION_HMAC_SECRET_LEN {
        return None;
    }
    let (revision_id, mac_hex) = header_value.trim().rsplit_once('.')?;
    if revision_id.is_empty() {
        return None;
    }
    let supplied_mac = hex_decode_32(mac_hex)?;
    let payload = exact_revision_mac_payload(service_name, revision_id);
    let expected_mac = hmac_sha256(secret, payload.as_bytes());
    if constant_time_eq_32(&supplied_mac, &expected_mac) {
        Some(revision_id)
    } else {
        None
    }
}

fn exact_revision_mac_payload(service_name: &str, revision_id: &str) -> String {
    format!("sluice-exact-rev:v1:{service_name}:{revision_id}")
}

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
    exact_revision_policy: ArcSwap<ExactRevisionPolicy>,
    write_lock: Mutex<()>,
    pool_counter: CachePadded<AtomicU64>,
    replica_counter: CachePadded<AtomicU64>,
}

impl RoutingTable {
    pub fn new(initial: RoutingSnapshot) -> Arc<Self> {
        Arc::new(Self {
            snapshot: ArcSwap::from_pointee(initial),
            exact_revision_policy: ArcSwap::from_pointee(ExactRevisionPolicy::Disabled),
            write_lock: Mutex::new(()),
            pool_counter: CachePadded::new(AtomicU64::new(0)),
            replica_counter: CachePadded::new(AtomicU64::new(0)),
        })
    }

    /// Configures the trust policy applied to `StickyMode::ExactRevision` headers.
    pub fn set_exact_revision_policy(&self, policy: ExactRevisionPolicy) {
        self.exact_revision_policy.store(Arc::new(policy));
    }

    /// Returns a clone of the active `ExactRevisionPolicy`.
    pub fn exact_revision_policy(&self) -> ExactRevisionPolicy {
        (**self.exact_revision_policy.load()).clone()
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
        let Ok(normalized_path) = validate_and_normalize_path(uri.path()) else {
            return RouteResolution::NotFound;
        };
        let Some(req_host) = extract_request_host(uri, headers) else {
            return RouteResolution::NotFound;
        };
        self.resolve_validated(listen_port, normalized_path.as_ref(), req_host, headers)
    }

    /// Hot-path lock-free lookup when path and host/:authority have already been validated
    /// and canonicalized by the caller (`SluiceProxy`), avoiding redundant path scans.
    pub(crate) fn resolve_validated(
        &self,
        listen_port: u16,
        req_path: &str,
        req_host: Option<&str>,
        headers: &HeaderMap,
    ) -> RouteResolution {
        for _ in 0..8 {
            let snap = self.snapshot.load();
            let snapshot_gen = snap.generation;
            let Some(route) =
                match_service_validated(&snap.services, listen_port, req_path, req_host)
            else {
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
        match match_service_validated(&snap.services, listen_port, req_path, req_host) {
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
        // 1) ExactRevision sticky override, strictly gated by `exact_revision_policy` so
        //    untrusted external headers cannot pin traffic onto canary pools.
        if let Some(sticky) = &route.sticky
            && sticky.mode == StickyMode::ExactRevision
            && let Some(val) = header_str(headers, &sticky.header_name)
        {
            let policy = self.exact_revision_policy.load();
            let authorized_revision = match policy.as_ref() {
                ExactRevisionPolicy::Disabled => None,
                ExactRevisionPolicy::HmacSha256 { secret } => {
                    verify_exact_revision_token(secret, &route.spec.name, val)
                }
                ExactRevisionPolicy::TrustedInternal => Some(val),
            };
            if let Some(rev) = authorized_revision
                && let Some(pool) = route.pools.iter().find(|p| p.revision_id == rev)
            {
                match self.acquire_from_pool(route, pool) {
                    SelectionAttempt::Selected(dec) => return SelectionAttempt::Selected(dec),
                    SelectionAttempt::RaceRetry => return SelectionAttempt::RaceRetry,
                    SelectionAttempt::NoHealthy => {}
                }
            }
        }

        // Fast path for the common single-pool route (zero heap allocation, zero counter RMW).
        if route.pools.len() == 1 {
            let pool = &route.pools[0];
            if pool.weight == 0 {
                return SelectionAttempt::NoHealthy;
            }
            return self.acquire_from_pool(route, pool);
        }

        // 2) Candidate weighted pools that have at least one healthy replica.
        // Avoid heap allocation for routes with <= 8 revision pools.
        if route.pools.len() <= 8 {
            let mut stack_eligible: [Option<&RevisionPool>; 8] = [None; 8];
            let mut count = 0usize;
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
                    stack_eligible[count] = Some(pool);
                    count += 1;
                    total_weight += u64::from(pool.weight);
                }
            }
            if count == 0 || total_weight == 0 {
                return SelectionAttempt::NoHealthy;
            }
            if count == 1 {
                return self.acquire_from_pool(route, stack_eligible[0].expect("checked count"));
            }
            let ticket = self.weighted_pool_ticket_iter(
                route,
                headers,
                stack_eligible[..count].iter().flatten().copied(),
                total_weight,
            );
            let mut cursor = 0u64;
            let mut chosen_idx = count - 1;
            for (idx, pool) in stack_eligible[..count].iter().flatten().enumerate() {
                cursor += u64::from(pool.weight);
                if ticket < cursor {
                    chosen_idx = idx;
                    break;
                }
            }
            let mut saw_race = false;
            for offset in 0..count {
                let pool = stack_eligible[(chosen_idx + offset) % count].expect("valid pool slot");
                match self.acquire_from_pool(route, pool) {
                    SelectionAttempt::Selected(dec) => return SelectionAttempt::Selected(dec),
                    SelectionAttempt::RaceRetry => saw_race = true,
                    SelectionAttempt::NoHealthy => {}
                }
            }
            return if saw_race {
                SelectionAttempt::RaceRetry
            } else {
                SelectionAttempt::NoHealthy
            };
        }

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

        let ticket = self.weighted_pool_ticket_iter(
            route,
            headers,
            eligible.iter().copied(),
            total_weight,
        );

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

    fn weighted_pool_ticket_iter<'a>(
        &self,
        route: &ServiceRoute,
        headers: &HeaderMap,
        eligible: impl Iterator<Item = &'a RevisionPool>,
        total_weight: u64,
    ) -> u64 {
        if let Some(sticky) = &route.sticky
            && sticky.mode == StickyMode::ConsistentHash
            && let Some(val) = header_str(headers, &sticky.header_name)
        {
            return fnv1a64(val.as_bytes()) % total_weight;
        }
        let mut weight_gcd = 0u64;
        for pool in eligible {
            weight_gcd = gcd_u64(weight_gcd, u64::from(pool.weight));
        }
        let weight_gcd = weight_gcd.max(1);
        let reduced_total = total_weight / weight_gcd;
        let stride = golden_coprime_stride(reduced_total);
        let seq = self.pool_counter.fetch_add(1, Ordering::Relaxed);
        let reduced_ticket = (seq.wrapping_mul(stride)) % reduced_total;
        reduced_ticket * weight_gcd
    }

    fn acquire_from_pool(&self, route: &ServiceRoute, pool: &RevisionPool) -> SelectionAttempt {
        let len = pool.replicas.len();
        if len == 0 {
            return SelectionAttempt::NoHealthy;
        }
        // Fast path for single-replica pool: zero heap allocation, zero counter RMW.
        if len == 1 {
            let replica = &pool.replicas[0];
            if replica.phase() != ReplicaPhase::Healthy {
                return SelectionAttempt::NoHealthy;
            }
            return match replica.try_acquire_stream() {
                Some(guard) => SelectionAttempt::Selected(RouteDecision {
                    service_name: route.spec.name.clone(),
                    revision_id: pool.revision_id.clone(),
                    is_canary: pool.is_canary,
                    replica: Arc::clone(replica),
                    guard,
                    slo: Arc::clone(&pool.slo),
                }),
                None => SelectionAttempt::RaceRetry,
            };
        }

        let start = (self.replica_counter.fetch_add(1, Ordering::Relaxed) as usize) % len;
        if len <= 16 {
            let mut stack_ordered = [(0usize, 0usize); 16];
            let mut count = 0usize;
            for offset in 0..len {
                let idx = (start + offset) % len;
                let replica = &pool.replicas[idx];
                if replica.phase() == ReplicaPhase::Healthy {
                    stack_ordered[count] = (replica.total_active(), idx);
                    count += 1;
                }
            }
            if count == 0 {
                return SelectionAttempt::NoHealthy;
            }
            // Least-active selection with round-robin tie-breaking (stable sort preserves start order).
            stack_ordered[..count].sort_by_key(|&(active, _)| active);
            for &(_, idx) in &stack_ordered[..count] {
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
            return SelectionAttempt::RaceRetry;
        }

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

/// Validates and canonicalizes an incoming URI path before route matching and upstream
/// forwarding.
///
/// Uses a single-pass zero-allocation `Cow::Borrowed` fast path for clean canonical paths.
/// Rejects path-traversal and smuggling sequences including `..`, `.`, `%2e%2e`, `%2e`, `%2f`,
/// `//`, backslashes (`\` / `%5c`), control/NUL bytes, malformed percent-encoding, and
/// matrix-parameter dot segments (`..;` / `.;`). Decodes RFC 3986 §2.3 unreserved
/// percent-encoded ASCII bytes so `/%61dmin` and `/admin` route identically.
pub fn validate_and_normalize_path(raw_path: &str) -> Result<Cow<'_, str>, ProxyError> {
    let bytes = raw_path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(ProxyError::InvalidHttp(
            "request path must begin with '/'".to_owned(),
        ));
    }

    // Single-pass zero-allocation fast path for canonical paths without `%`.
    let mut prev_slash = false;
    let mut seg_start = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' {
            if prev_slash {
                return Err(ProxyError::InvalidHttp(
                    "empty path segment ('//') is not permitted".to_owned(),
                ));
            }
            if i > 0 {
                validate_path_segment(&bytes[seg_start..i])?;
                seg_start = i + 1;
            }
            prev_slash = true;
            i += 1;
            continue;
        }
        prev_slash = false;

        if b == b'\\' {
            return Err(ProxyError::InvalidHttp(
                "backslash in request path is not permitted".to_owned(),
            ));
        }
        if !(0x20..0x7f).contains(&b) {
            return Err(ProxyError::InvalidHttp(
                "control or non-ASCII byte in request path is not permitted".to_owned(),
            ));
        }
        if b == b'%' {
            return validate_and_normalize_path_with_percent(raw_path, bytes, i);
        }
        i += 1;
    }

    if seg_start <= bytes.len() {
        validate_path_segment(&bytes[seg_start..])?;
    }

    Ok(Cow::Borrowed(raw_path))
}

fn validate_and_normalize_path_with_percent<'a>(
    raw_path: &'a str,
    bytes: &[u8],
    first_pct: usize,
) -> Result<Cow<'a, str>, ProxyError> {
    if raw_path.contains("//") {
        return Err(ProxyError::InvalidHttp(
            "empty path segment ('//') is not permitted".to_owned(),
        ));
    }

    let mut owned: Option<String> = None;
    let mut i = first_pct;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            return Err(ProxyError::InvalidHttp(
                "backslash in request path is not permitted".to_owned(),
            ));
        }
        if !(0x20..0x7f).contains(&b) {
            return Err(ProxyError::InvalidHttp(
                "control or non-ASCII byte in request path is not permitted".to_owned(),
            ));
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProxyError::InvalidHttp(
                    "truncated percent-encoding in request path".to_owned(),
                ));
            }
            let Some(hi) = decode_hex_nibble(bytes[i + 1]) else {
                return Err(ProxyError::InvalidHttp(
                    "invalid percent-encoding in request path".to_owned(),
                ));
            };
            let Some(lo) = decode_hex_nibble(bytes[i + 2]) else {
                return Err(ProxyError::InvalidHttp(
                    "invalid percent-encoding in request path".to_owned(),
                ));
            };
            let decoded = (hi << 4) | lo;
            if decoded == b'/' {
                return Err(ProxyError::InvalidHttp(
                    "percent-encoded slash ('%2f') in request path is not permitted".to_owned(),
                ));
            }
            if decoded == b'\\' {
                return Err(ProxyError::InvalidHttp(
                    "percent-encoded backslash ('%5c') in request path is not permitted".to_owned(),
                ));
            }
            if decoded < 0x20 || decoded == 0x7f {
                return Err(ProxyError::InvalidHttp(
                    "percent-encoded control byte in request path is not permitted".to_owned(),
                ));
            }
            if is_rfc3986_unreserved(decoded) {
                let buf = owned.get_or_insert_with(|| {
                    let mut s = String::with_capacity(bytes.len());
                    s.push_str(&raw_path[..i]);
                    s
                });
                buf.push(decoded as char);
            } else {
                let hi_char = upper_hex_byte(hi);
                let lo_char = upper_hex_byte(lo);
                if bytes[i + 1] != hi_char || bytes[i + 2] != lo_char {
                    let buf = owned.get_or_insert_with(|| {
                        let mut s = String::with_capacity(bytes.len());
                        s.push_str(&raw_path[..i]);
                        s
                    });
                    buf.push('%');
                    buf.push(hi_char as char);
                    buf.push(lo_char as char);
                } else if let Some(buf) = owned.as_mut() {
                    buf.push('%');
                    buf.push(hi_char as char);
                    buf.push(lo_char as char);
                }
            }
            i += 3;
        } else {
            if let Some(buf) = owned.as_mut() {
                buf.push(b as char);
            }
            i += 1;
        }
    }

    let final_path: Cow<'a, str> = match owned {
        Some(s) => Cow::Owned(s),
        None => Cow::Borrowed(raw_path),
    };

    if final_path.contains("//") {
        return Err(ProxyError::InvalidHttp(
            "empty path segment ('//') is not permitted".to_owned(),
        ));
    }

    for seg in final_path[1..].split('/') {
        validate_path_segment(seg.as_bytes())?;
    }

    Ok(final_path)
}

#[inline]
fn validate_path_segment(seg: &[u8]) -> Result<(), ProxyError> {
    if seg == b"." || seg == b".." || seg.starts_with(b"..;") || seg.starts_with(b".;") {
        return Err(ProxyError::InvalidHttp(
            "dot-segment path traversal is not permitted".to_owned(),
        ));
    }
    Ok(())
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn upper_hex_byte(nibble: u8) -> u8 {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    HEX[(nibble & 0x0f) as usize]
}

#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Validates RFC 9112 §3.2 / RFC 9113 §8.3.1 `Host` and `:authority` invariants.
///
/// Rejects duplicate `Host` headers, invalid/empty `Host` values, and any request where
/// both URI `:authority` and `Host` are present and disagree case-insensitively.
pub(crate) fn validate_request_host_and_authority(
    version: Version,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(), ProxyError> {
    let mut host_iter = headers.get_all(http::header::HOST).iter();
    let host_header = match (host_iter.next(), host_iter.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return Err(ProxyError::InvalidHttp(
                "duplicate Host headers are not permitted".to_owned(),
            ));
        }
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| {
                ProxyError::InvalidHttp("Host header is not valid UTF-8".to_owned())
            })?;
            if s.is_empty() || s.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
                return Err(ProxyError::InvalidHttp(
                    "Host header is empty or contains invalid characters".to_owned(),
                ));
            }
            Some(s)
        }
    };

    if let (Some(authority), Some(host)) = (uri.authority(), host_header)
        && !authority.as_str().eq_ignore_ascii_case(host)
    {
        let label = if version == Version::HTTP_2 {
            "HTTP/2 :authority"
        } else {
            "URI authority"
        };
        return Err(ProxyError::InvalidHttp(format!(
            "{label} '{authority}' disagrees with Host header '{host}'"
        )));
    }

    Ok(())
}

fn match_service_validated<'a>(
    services: &'a [ServiceRoute],
    listen_port: u16,
    req_path: &str,
    req_host: Option<&str>,
) -> Option<&'a ServiceRoute> {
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

/// Returns `None` on invalid/conflicting host headers (fail closed), or `Some(Option<&str>)`
/// representing the validated request host (which may be absent for `PathPrefix`/`ListenPort`).
fn extract_request_host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<Option<&'a str>> {
    let mut host_iter = headers.get_all(http::header::HOST).iter();
    let host_header = match (host_iter.next(), host_iter.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => return None,
        (Some(v), None) => Some(v.to_str().ok()?),
    };
    let authority = uri.authority().map(|a| a.as_str());
    if let (Some(auth), Some(host)) = (authority, host_header)
        && !auth.eq_ignore_ascii_case(host)
    {
        return None;
    }
    Some(authority.or(host_header))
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
