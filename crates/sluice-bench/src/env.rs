#![forbid(unsafe_code)]

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sluice_proto::ProofEnvironment;

use crate::cli::BenchConfig;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Formats a Unix epoch timestamp in seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Uses Howard Hinnant's civil-from-days algorithm with zero external dependencies.
pub fn format_rfc3339_utc_secs(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub fn now_rfc3339_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_rfc3339_utc_secs(secs)
}

pub fn format_hms_ms(timestamp_ms: u64) -> String {
    let total_secs = timestamp_ms / 1_000;
    let ms = timestamp_ms % 1_000;
    let secs_of_day = total_secs % 86_400;
    let hh = secs_of_day / 3_600;
    let mm = (secs_of_day % 3_600) / 60;
    let ss = secs_of_day % 60;
    format!("{hh:02}:{mm:02}:{ss:02}.{ms:03}")
}

pub fn detect_kernel_release() -> String {
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(out) = Command::new("uname").arg("-r").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !text.is_empty() {
            return text;
        }
    }
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn detect_memory_bytes() -> u64 {
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<u64>().ok());
                if let Some(kib) = kb {
                    return kib.saturating_mul(1024);
                }
            }
        }
    }
    0
}

pub fn detect_commit_sha(override_sha: Option<&str>) -> String {
    if let Some(sha) = override_sha {
        let trimmed = sha.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(sha) = std::env::var("GITHUB_SHA") {
        let trimmed = sha.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(out) = Command::new("git").args(["rev-parse", "HEAD"]).output()
        && out.status.success()
    {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !sha.is_empty() {
            return sha;
        }
    }
    "unknown".to_owned()
}

pub fn collect_environment(
    config: &BenchConfig,
    virtax_version_override: Option<String>,
) -> ProofEnvironment {
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);

    ProofEnvironment {
        virtax_version: virtax_version_override.unwrap_or_else(|| config.virtax_version.clone()),
        kernel_release: detect_kernel_release(),
        cpu_count,
        memory_bytes: detect_memory_bytes(),
        commit_sha: detect_commit_sha(config.commit_sha.as_deref()),
        gha_run_id: config.gha_run_id.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Computes exact nearest-rank percentiles over measured millisecond samples.
pub fn compute_latency_stats(samples_ms: &[f64]) -> LatencyStats {
    if samples_ms.is_empty() {
        return LatencyStats {
            count: 0,
            min_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            max_ms: 0.0,
            mean_ms: 0.0,
        };
    }

    let mut sorted: Vec<f64> = samples_ms
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if sorted.is_empty() {
        return LatencyStats {
            count: 0,
            min_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            max_ms: 0.0,
            mean_ms: 0.0,
        };
    }
    sorted.sort_by(|a, b| a.total_cmp(b));

    let percentile = |p: f64| -> f64 {
        let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
        sorted[rank - 1]
    };

    let sum: f64 = sorted.iter().sum();
    let mean = sum / sorted.len() as f64;

    LatencyStats {
        count: sorted.len(),
        min_ms: round2(sorted[0]),
        p50_ms: round2(percentile(0.50)),
        p95_ms: round2(percentile(0.95)),
        p99_ms: round2(percentile(0.99)),
        max_ms: round2(*sorted.last().unwrap_or(&0.0)),
        mean_ms: round2(mean),
    }
}
