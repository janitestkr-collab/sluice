use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::watch;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum HoldError {
    #[error("hold gate capacity exceeded")]
    Overflow,
    #[error("hold gate timed out waiting for replica")]
    Timeout,
    #[error("hold gate wake failed")]
    WakeFailed,
}

pub type WakeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldGateStats {
    pub held_count: usize,
    pub max_held_requests: usize,
    pub wake_triggers: u64,
    pub coalesced_requests: u64,
    pub overflow_rejections: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HoldSignal {
    version: u64,
    failed: bool,
}

/// Bounded single-flight request queue that holds requests while a scaled-to-zero
/// or bursting service brings up a healthy replica.
pub struct HoldGate {
    max_held_requests: usize,
    hold_timeout: Duration,
    on_wake: Option<WakeCallback>,
    held_count: AtomicUsize,
    wake_in_flight: AtomicBool,
    wake_triggers: AtomicU64,
    coalesced_requests: AtomicU64,
    overflow_rejections: AtomicU64,
    signal: watch::Sender<HoldSignal>,
}

impl fmt::Debug for HoldGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HoldGate")
            .field("stats", &self.stats())
            .field("hold_timeout", &self.hold_timeout)
            .finish()
    }
}

struct HoldSlotGuard<'a> {
    gate: &'a HoldGate,
}

impl Drop for HoldSlotGuard<'_> {
    fn drop(&mut self) {
        let prev = self.gate.held_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "held_count underflow");
        // Never clear `wake_in_flight` on client cancel/timeout; only
        // `notify_ready()` or `notify_wake_failed()` clears it so an in-flight
        // wake/fork is never duplicated when the first caller disconnects early.
    }
}

impl HoldGate {
    pub fn new(
        max_held_requests: usize,
        hold_timeout: Duration,
        on_wake: Option<WakeCallback>,
    ) -> Arc<Self> {
        let (signal, _) = watch::channel(HoldSignal {
            version: 0,
            failed: false,
        });
        Arc::new(Self {
            max_held_requests,
            hold_timeout,
            on_wake,
            held_count: AtomicUsize::new(0),
            wake_in_flight: AtomicBool::new(false),
            wake_triggers: AtomicU64::new(0),
            coalesced_requests: AtomicU64::new(0),
            overflow_rejections: AtomicU64::new(0),
            signal,
        })
    }

    pub fn is_wake_in_flight(&self) -> bool {
        self.wake_in_flight.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> HoldGateStats {
        HoldGateStats {
            held_count: self.held_count.load(Ordering::Acquire),
            max_held_requests: self.max_held_requests,
            wake_triggers: self.wake_triggers.load(Ordering::Acquire),
            coalesced_requests: self.coalesced_requests.load(Ordering::Relaxed),
            overflow_rejections: self.overflow_rejections.load(Ordering::Relaxed),
        }
    }

    /// Holds the caller until `is_ready()` becomes true, coalescing concurrent cold callers
    /// onto a single wake trigger (`wake_triggers == 1`) and fail-fasting overflow beyond
    /// `max_held_requests`.
    pub async fn wait_until_ready(&self, is_ready: impl Fn() -> bool) -> Result<(), HoldError> {
        if is_ready() {
            return Ok(());
        }

        // Acquire a bounded slot without locking.
        loop {
            let cur = self.held_count.load(Ordering::Acquire);
            if cur >= self.max_held_requests {
                self.overflow_rejections.fetch_add(1, Ordering::Relaxed);
                return Err(HoldError::Overflow);
            }
            if self
                .held_count
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        let _slot = HoldSlotGuard { gate: self };

        // Subscribe before re-checking readiness so notify_ready() cannot be missed.
        let mut rx = self.signal.subscribe();
        if is_ready() {
            return Ok(());
        }

        // Single-flight wake trigger across the concurrent thundering herd.
        if !self.wake_in_flight.swap(true, Ordering::AcqRel) {
            self.wake_triggers.fetch_add(1, Ordering::AcqRel);
            if let Some(cb) = &self.on_wake {
                cb();
            }
        } else {
            self.coalesced_requests.fetch_add(1, Ordering::Relaxed);
        }

        let deadline = tokio::time::Instant::now() + self.hold_timeout;
        loop {
            if is_ready() {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(HoldError::Timeout);
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {
                    let sig = *rx.borrow_and_update();
                    if sig.failed {
                        return Err(HoldError::WakeFailed);
                    }
                    if is_ready() {
                        return Ok(());
                    }
                }
                Ok(Err(_)) => return Err(HoldError::WakeFailed),
                Err(_) => return Err(HoldError::Timeout),
            }
        }
    }

    /// Releases all currently held requests once a healthy replica is routable.
    pub fn notify_ready(&self) {
        self.wake_in_flight.store(false, Ordering::Release);
        self.signal.send_modify(|sig| {
            sig.version = sig.version.wrapping_add(1);
            sig.failed = false;
        });
    }

    /// Immediately fails all currently held requests when a wake or burst fork fails.
    pub fn notify_wake_failed(&self) {
        self.wake_in_flight.store(false, Ordering::Release);
        self.signal.send_modify(|sig| {
            sig.version = sig.version.wrapping_add(1);
            sig.failed = true;
        });
    }
}
