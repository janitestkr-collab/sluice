use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sluice_proto::{DrainPolicy, ReplicaPhase, TransportMode, UpstreamProtocol};
use tokio::sync::Notify;

/// 64-byte cache-line aligned wrapper preventing false sharing across worker threads on hot atomics.
#[derive(Debug, Default)]
#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

impl<T> CachePadded<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Network endpoint metadata for a single upstream VM replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendEndpoint {
    pub addr: SocketAddr,
    pub machine_id: String,
    pub transport: TransportMode,
    pub protocol: UpstreamProtocol,
}

/// Result of draining a replica until all active HTTP/gRPC streams and WebSockets finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    Drained {
        elapsed: Duration,
    },
    TimedOut {
        remaining_in_flight: usize,
        remaining_ws: usize,
    },
}

/// Lock-free runtime state for a single upstream replica.
#[derive(Debug)]
pub struct ReplicaState {
    pub id: String,
    pub revision_id: String,
    pub endpoint: BackendEndpoint,
    phase: CachePadded<AtomicU8>,
    in_flight: CachePadded<AtomicUsize>,
    active_ws: CachePadded<AtomicUsize>,
    total_requests: CachePadded<AtomicU64>,
    drained_notify: Notify,
}

/// RAII guard tracking one active HTTP/1.1, HTTP/2, gRPC, or SSE stream on a replica.
///
/// Decrements `in_flight` on `Drop` and wakes `drained_notify` when both
/// `in_flight == 0` and `active_ws == 0`.
#[derive(Debug)]
pub struct StreamGuard {
    replica: Arc<ReplicaState>,
}

/// RAII guard tracking one active upgraded WebSocket tunnel on a replica.
///
/// Decrements `active_ws` on `Drop` and wakes `drained_notify` when both
/// `in_flight == 0` and `active_ws == 0`.
#[derive(Debug)]
pub struct WsGuard {
    replica: Arc<ReplicaState>,
}

impl ReplicaState {
    pub fn new(
        id: impl Into<String>,
        revision_id: impl Into<String>,
        endpoint: BackendEndpoint,
        initial_phase: ReplicaPhase,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: id.into(),
            revision_id: revision_id.into(),
            endpoint,
            phase: CachePadded::new(AtomicU8::new(initial_phase.as_u8())),
            in_flight: CachePadded::new(AtomicUsize::new(0)),
            active_ws: CachePadded::new(AtomicUsize::new(0)),
            total_requests: CachePadded::new(AtomicU64::new(0)),
            drained_notify: Notify::new(),
        })
    }

    pub fn phase(&self) -> ReplicaPhase {
        ReplicaPhase::from_u8(self.phase.load(Ordering::SeqCst)).unwrap_or(ReplicaPhase::Faulted)
    }

    pub fn set_phase(&self, phase: ReplicaPhase) -> ReplicaPhase {
        let prev = self.phase.swap(phase.as_u8(), Ordering::SeqCst);
        ReplicaPhase::from_u8(prev).unwrap_or(ReplicaPhase::Faulted)
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn active_ws(&self) -> usize {
        self.active_ws.load(Ordering::SeqCst)
    }

    pub fn total_active(&self) -> usize {
        self.in_flight() + self.active_ws()
    }

    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    pub fn is_drained(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) == 0 && self.active_ws.load(Ordering::SeqCst) == 0
    }

    /// Linearizable admission check: acquires a `StreamGuard` only if the replica is `Healthy`.
    ///
    /// Increments `in_flight` with `SeqCst` before reading `phase` so a concurrent
    /// `begin_drain()` + `is_drained()` can never observe `0` while an admitted guard exists.
    pub fn try_acquire_stream(self: &Arc<Self>) -> Option<StreamGuard> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.phase() != ReplicaPhase::Healthy {
            self.release_stream_slot();
            return None;
        }
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(StreamGuard {
            replica: Arc::clone(self),
        })
    }

    /// Linearizable admission check for direct WebSocket guard acquisition.
    pub fn try_acquire_ws(self: &Arc<Self>) -> Option<WsGuard> {
        self.active_ws.fetch_add(1, Ordering::SeqCst);
        if self.phase() != ReplicaPhase::Healthy {
            self.release_ws_slot();
            return None;
        }
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(WsGuard {
            replica: Arc::clone(self),
        })
    }

    /// Transitions the replica to `ReplicaPhase::Draining`, preventing any new stream admission.
    pub fn begin_drain(&self) -> ReplicaPhase {
        self.set_phase(ReplicaPhase::Draining)
    }

    /// Waits without missed-wakeup races until `in_flight == 0 && active_ws == 0`.
    pub async fn wait_until_drained(&self) {
        loop {
            let notified = self.drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_drained() {
                return;
            }
            notified.await;
        }
    }

    /// Marks the replica `Draining` and fences until all streams and WebSockets finish
    /// or `policy.drain_timeout_ms` elapses.
    pub async fn drain(&self, policy: DrainPolicy) -> DrainOutcome {
        let started = Instant::now();
        self.begin_drain();

        if self.is_drained() {
            self.set_phase(ReplicaPhase::Quiesced);
            return DrainOutcome::Drained {
                elapsed: started.elapsed(),
            };
        }

        let timeout = Duration::from_millis(policy.drain_timeout_ms);
        match tokio::time::timeout(timeout, self.wait_until_drained()).await {
            Ok(()) => {
                self.set_phase(ReplicaPhase::Quiesced);
                DrainOutcome::Drained {
                    elapsed: started.elapsed(),
                }
            }
            Err(_) => {
                if self.is_drained() {
                    self.set_phase(ReplicaPhase::Quiesced);
                    DrainOutcome::Drained {
                        elapsed: started.elapsed(),
                    }
                } else {
                    DrainOutcome::TimedOut {
                        remaining_in_flight: self.in_flight(),
                        remaining_ws: self.active_ws(),
                    }
                }
            }
        }
    }

    fn release_stream_slot(&self) {
        let prev = self.in_flight.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "in_flight counter underflow");
        if prev == 1 && self.active_ws.load(Ordering::SeqCst) == 0 {
            self.drained_notify.notify_waiters();
        }
    }

    fn release_ws_slot(&self) {
        let prev = self.active_ws.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "active_ws counter underflow");
        if prev == 1 && self.in_flight.load(Ordering::SeqCst) == 0 {
            self.drained_notify.notify_waiters();
        }
    }
}

impl StreamGuard {
    pub fn replica(&self) -> &Arc<ReplicaState> {
        &self.replica
    }

    /// Atomically acquires a `WsGuard` while this `StreamGuard` is still live so
    /// `in_flight + active_ws` never transiently dips to zero across an HTTP 101 upgrade.
    pub fn promote_to_ws(&self) -> WsGuard {
        self.replica.active_ws.fetch_add(1, Ordering::SeqCst);
        WsGuard {
            replica: Arc::clone(&self.replica),
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.replica.release_stream_slot();
    }
}

impl WsGuard {
    pub fn replica(&self) -> &Arc<ReplicaState> {
        &self.replica
    }
}

impl Drop for WsGuard {
    fn drop(&mut self) {
        self.replica.release_ws_slot();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn replica_state_hot_atomics_lie_on_distinct_cache_lines() {
        assert!(std::mem::align_of::<CachePadded<AtomicUsize>>() >= 64);
        assert!(std::mem::align_of::<ReplicaState>() >= 64);

        let replica = ReplicaState::new(
            "mch_pad",
            "v1",
            BackendEndpoint {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                machine_id: "mch_pad".to_owned(),
                transport: TransportMode::DirectOverlay,
                protocol: UpstreamProtocol::Http1,
            },
            ReplicaPhase::Healthy,
        );

        let phase_addr = std::ptr::from_ref(&replica.phase) as usize;
        let in_flight_addr = std::ptr::from_ref(&replica.in_flight) as usize;
        let active_ws_addr = std::ptr::from_ref(&replica.active_ws) as usize;
        let total_req_addr = std::ptr::from_ref(&replica.total_requests) as usize;

        assert_eq!(phase_addr % 64, 0);
        assert_eq!(in_flight_addr % 64, 0);
        assert_eq!(active_ws_addr % 64, 0);
        assert_eq!(total_req_addr % 64, 0);

        assert!(phase_addr.abs_diff(in_flight_addr) >= 64);
        assert!(in_flight_addr.abs_diff(active_ws_addr) >= 64);
        assert!(active_ws_addr.abs_diff(total_req_addr) >= 64);
    }
}
