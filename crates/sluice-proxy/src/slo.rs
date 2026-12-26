use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sluice_proto::SloPolicy;

use crate::drain::CachePadded;

/// Number of 1-second rolling buckets tracked by `SloTracker`.
pub const SLO_BUCKETS: usize = 10;

/// Sentinel stored in `SloTracker::last_violation_epoch` when no violation has been recorded yet.
const NO_VIOLATION_EPOCH: u64 = u64::MAX;

/// Fixed microsecond upper bounds for p99 latency estimation.
const LATENCY_BOUNDS_US: [u64; 36] = [
    100, 250, 500, 1_000, 2_000, 5_000, 10_000, 15_000, 20_000, 30_000, 40_000, 50_000, 75_000,
    100_000, 125_000, 150_000, 200_000, 250_000, 300_000, 400_000, 500_000, 750_000, 1_000_000,
    1_500_000, 2_000_000, 3_000_000, 5_000_000, 7_500_000, 10_000_000, 15_000_000, 20_000_000,
    30_000_000, 45_000_000, 60_000_000, 120_000_000, 300_000_000,
];
const LATENCY_BINS: usize = LATENCY_BOUNDS_US.len() + 1;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SloSnapshot {
    pub total_samples: u64,
    pub ok: u64,
    pub err_5xx: u64,
    pub grpc_err: u64,
    pub error_ratio: f64,
    pub avg_latency_us: u64,
    pub p99_latency_us: u64,
    pub max_latency_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SloTripReason {
    ErrorRatioExceeded {
        observed_ratio: f64,
        max_ratio: f64,
        err_5xx: u64,
        grpc_err: u64,
        total_samples: u64,
    },
    P99LatencyExceeded {
        observed_p99_us: u64,
        max_p99_us: u64,
        total_samples: u64,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct SloTripEvent {
    pub service: String,
    pub canary_revision: String,
    pub fallback_revision: String,
    pub reason: SloTripReason,
    pub snapshot: SloSnapshot,
    pub timestamp_ms: u64,
}

#[derive(Debug)]
struct BucketData {
    epoch_sec: Option<u64>,
    ok: u64,
    err_5xx: u64,
    grpc_err: u64,
    latency_sum_us: u64,
    latency_max_us: u64,
    latency_bins: [u64; LATENCY_BINS],
}

impl BucketData {
    fn new() -> Self {
        Self {
            epoch_sec: None,
            ok: 0,
            err_5xx: 0,
            grpc_err: 0,
            latency_sum_us: 0,
            latency_max_us: 0,
            latency_bins: [0; LATENCY_BINS],
        }
    }

    fn reset_for_epoch(&mut self, epoch_sec: u64) {
        self.epoch_sec = Some(epoch_sec);
        self.ok = 0;
        self.err_5xx = 0;
        self.grpc_err = 0;
        self.latency_sum_us = 0;
        self.latency_max_us = 0;
        self.latency_bins.fill(0);
    }

    fn record(
        &mut self,
        status_code: u16,
        grpc_status: Option<i32>,
        latency_us: u64,
        stream_error: bool,
    ) {
        if stream_error || status_code >= 500 {
            self.err_5xx = self.err_5xx.saturating_add(1);
        } else if grpc_status.is_some_and(|code| code != 0) {
            self.grpc_err = self.grpc_err.saturating_add(1);
        } else {
            self.ok = self.ok.saturating_add(1);
        }
        self.latency_sum_us = self.latency_sum_us.saturating_add(latency_us);
        self.latency_max_us = self.latency_max_us.max(latency_us);
        self.latency_bins[latency_bin_index(latency_us)] += 1;
    }
}

/// Per-slot synchronized bucket preventing preempted-writer rollover corruption and torn reads.
#[derive(Debug)]
#[repr(align(64))]
struct SloBucket {
    inner: Mutex<BucketData>,
}

impl SloBucket {
    fn new() -> Self {
        Self {
            inner: Mutex::new(BucketData::new()),
        }
    }

    fn record_for_epoch(
        &self,
        epoch_sec: u64,
        status_code: u16,
        grpc_status: Option<i32>,
        latency_us: u64,
        stream_error: bool,
    ) {
        let mut data = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match data.epoch_sec {
            Some(cur) if cur > epoch_sec => {
                // Sample belongs to an older epoch already rolled over; discard cleanly.
            }
            Some(cur) if cur == epoch_sec => {
                data.record(status_code, grpc_status, latency_us, stream_error);
            }
            _ => {
                data.reset_for_epoch(epoch_sec);
                data.record(status_code, grpc_status, latency_us, stream_error);
            }
        }
    }
}

fn latency_bin_index(latency_us: u64) -> usize {
    match LATENCY_BOUNDS_US.binary_search(&latency_us) {
        Ok(idx) | Err(idx) => idx,
    }
}

/// 10-bucket 1-second rolling SLO ring buffer and automatic circuit breaker.
#[derive(Debug)]
pub struct SloTracker {
    policy: SloPolicy,
    origin: Instant,
    buckets: [SloBucket; SLO_BUCKETS],
    tripped: CachePadded<AtomicBool>,
    last_violation_epoch: CachePadded<AtomicU64>,
}

impl SloTracker {
    pub fn new(policy: SloPolicy) -> Arc<Self> {
        Arc::new(Self {
            policy,
            origin: Instant::now(),
            buckets: std::array::from_fn(|_| SloBucket::new()),
            tripped: CachePadded::new(AtomicBool::new(false)),
            last_violation_epoch: CachePadded::new(AtomicU64::new(NO_VIOLATION_EPOCH)),
        })
    }

    pub fn policy(&self) -> SloPolicy {
        self.policy
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    /// Returns `true` when no recorded error or above-budget latency lies within the active
    /// rolling `window_s` ending at `epoch_sec`, allowing clean samples to skip scanning all
    /// 10 rolling buckets. Automatically re-engages once transient violations age out.
    pub fn is_clean_fast_path_at(&self, epoch_sec: u64) -> bool {
        if self.policy.max_5xx_ratio.is_nan()
            || self.policy.max_5xx_ratio < 0.0
            || epoch_sec == NO_VIOLATION_EPOCH
        {
            return false;
        }
        let last_viol = self.last_violation_epoch.load(Ordering::SeqCst);
        if last_viol == NO_VIOLATION_EPOCH {
            return true;
        }
        let window = self.policy.window_s.clamp(1, SLO_BUCKETS as u64);
        epoch_sec.saturating_sub(last_viol) >= window
    }

    fn record_violation_epoch(&self, epoch_sec: u64) {
        let clamped = epoch_sec.min(NO_VIOLATION_EPOCH - 1);
        let mut cur = self.last_violation_epoch.load(Ordering::SeqCst);
        loop {
            if cur != NO_VIOLATION_EPOCH && cur >= clamped {
                return;
            }
            match self.last_violation_epoch.compare_exchange_weak(
                cur,
                clamped,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    fn current_epoch_sec(&self) -> u64 {
        self.origin.elapsed().as_secs()
    }

    pub fn record_outcome(
        &self,
        status_code: u16,
        grpc_status: Option<i32>,
        latency_us: u64,
        stream_error: bool,
    ) -> Option<SloTripReason> {
        self.record_outcome_at(
            self.current_epoch_sec(),
            status_code,
            grpc_status,
            latency_us,
            stream_error,
        )
    }

    pub fn record_outcome_at(
        &self,
        epoch_sec: u64,
        status_code: u16,
        grpc_status: Option<i32>,
        latency_us: u64,
        stream_error: bool,
    ) -> Option<SloTripReason> {
        let is_err = stream_error || status_code >= 500 || grpc_status.is_some_and(|c| c != 0);
        let max_p99_us = self.policy.max_p99_ms.saturating_mul(1_000);
        let is_slow = max_p99_us > 0 && latency_us > max_p99_us;

        let idx = (epoch_sec as usize) % SLO_BUCKETS;
        self.buckets[idx].record_for_epoch(
            epoch_sec,
            status_code,
            grpc_status,
            latency_us,
            stream_error,
        );

        // Publish the violation epoch AFTER updating the bucket with SeqCst ordering so any
        // concurrent clean sample in a disjoint bucket either observes the violation (and its
        // committed bucket write via happens-before) or completes before this store.
        if is_err || is_slow {
            self.record_violation_epoch(epoch_sec);
        }

        if !self.policy.auto_rollback || self.is_tripped() {
            return None;
        }

        // Exact mathematical fast path: if no error or above-budget latency exists inside the
        // active rolling window and `max_5xx_ratio >= 0`, neither error_ratio nor p99 can trip.
        if !is_err && !is_slow && self.is_clean_fast_path_at(epoch_sec) {
            return None;
        }

        let snap = self.snapshot_at(epoch_sec);
        if snap.total_samples < self.policy.min_samples {
            return None;
        }

        if snap.error_ratio > self.policy.max_5xx_ratio {
            if !self.tripped.swap(true, Ordering::AcqRel) {
                return Some(SloTripReason::ErrorRatioExceeded {
                    observed_ratio: snap.error_ratio,
                    max_ratio: self.policy.max_5xx_ratio,
                    err_5xx: snap.err_5xx,
                    grpc_err: snap.grpc_err,
                    total_samples: snap.total_samples,
                });
            }
            return None;
        }

        if max_p99_us > 0
            && snap.p99_latency_us > max_p99_us
            && !self.tripped.swap(true, Ordering::AcqRel)
        {
            return Some(SloTripReason::P99LatencyExceeded {
                observed_p99_us: snap.p99_latency_us,
                max_p99_us,
                total_samples: snap.total_samples,
            });
        }

        None
    }

    pub fn snapshot(&self) -> SloSnapshot {
        self.snapshot_at(self.current_epoch_sec())
    }

    pub fn snapshot_at(&self, now_sec: u64) -> SloSnapshot {
        let window = self.policy.window_s.clamp(1, SLO_BUCKETS as u64);
        let mut ok = 0u64;
        let mut err_5xx = 0u64;
        let mut grpc_err = 0u64;
        let mut latency_sum_us = 0u64;
        let mut latency_max_us = 0u64;
        let mut merged_bins = [0u64; LATENCY_BINS];

        for bucket in &self.buckets {
            let data = bucket.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(bucket_sec) = data.epoch_sec else {
                continue;
            };
            if bucket_sec > now_sec || now_sec - bucket_sec >= window {
                continue;
            }

            ok = ok.saturating_add(data.ok);
            err_5xx = err_5xx.saturating_add(data.err_5xx);
            grpc_err = grpc_err.saturating_add(data.grpc_err);
            latency_sum_us = latency_sum_us.saturating_add(data.latency_sum_us);
            latency_max_us = latency_max_us.max(data.latency_max_us);
            for (dst, &src) in merged_bins.iter_mut().zip(data.latency_bins.iter()) {
                *dst = dst.saturating_add(src);
            }
        }

        let total_samples = ok.saturating_add(err_5xx).saturating_add(grpc_err);
        let bad = err_5xx.saturating_add(grpc_err);
        let error_ratio = if total_samples == 0 {
            0.0
        } else {
            bad as f64 / total_samples as f64
        };
        let avg_latency_us = latency_sum_us.checked_div(total_samples).unwrap_or(0);
        let p99_latency_us = estimate_p99(&merged_bins, total_samples, latency_max_us);

        SloSnapshot {
            total_samples,
            ok,
            err_5xx,
            grpc_err,
            error_ratio,
            avg_latency_us,
            p99_latency_us,
            max_latency_us: latency_max_us,
        }
    }
}

fn estimate_p99(bins: &[u64; LATENCY_BINS], total: u64, max_observed: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    let rank = ((total as f64) * 0.99).ceil().max(1.0) as u64;
    let mut cumulative = 0u64;
    for (idx, &count) in bins.iter().enumerate() {
        cumulative += count;
        if cumulative >= rank {
            return LATENCY_BOUNDS_US
                .get(idx)
                .copied()
                .map(|upper| upper.min(max_observed))
                .unwrap_or(max_observed);
        }
    }
    max_observed
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slo_tracker_hot_fields_and_buckets_lie_on_distinct_cache_lines() {
        assert!(std::mem::align_of::<SloBucket>() >= 64);
        assert!(std::mem::align_of::<SloTracker>() >= 64);

        let tracker = SloTracker::new(SloPolicy::default());
        let tripped_addr = std::ptr::from_ref(&tracker.tripped) as usize;
        let last_viol_addr = std::ptr::from_ref(&tracker.last_violation_epoch) as usize;
        assert_eq!(tripped_addr % 64, 0);
        assert_eq!(last_viol_addr % 64, 0);
        assert!(tripped_addr.abs_diff(last_viol_addr) >= 64);

        for i in 0..(SLO_BUCKETS - 1) {
            let a = std::ptr::from_ref(&tracker.buckets[i]) as usize;
            let b = std::ptr::from_ref(&tracker.buckets[i + 1]) as usize;
            assert_eq!(a % 64, 0);
            assert!(a.abs_diff(b) >= 64);
        }
    }

    #[test]
    fn slo_tracker_monotonic_violation_epoch_ignores_older_out_of_order_samples() {
        let tracker = SloTracker::new(SloPolicy {
            window_s: 10,
            min_samples: 100,
            max_5xx_ratio: 0.5,
            max_p99_ms: 100,
            auto_rollback: true,
        });
        assert!(tracker.is_clean_fast_path_at(0));

        // Violation at t = 10, followed by an out-of-order violation at t = 5.
        tracker.record_outcome_at(10, 500, None, 1_000, false);
        tracker.record_outcome_at(5, 500, None, 1_000, false);

        // Must preserve max epoch (10), so t = 19 is still active and t = 20 re-engages fast path.
        assert!(!tracker.is_clean_fast_path_at(19));
        assert!(tracker.is_clean_fast_path_at(20));
        // Delayed probe at t = 6 (< last_violation_epoch 10) must NOT take fast path.
        assert!(!tracker.is_clean_fast_path_at(6));
    }
}
