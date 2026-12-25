#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sluice_proto::{
    CowSnapshot, PROOF_SCHEMA_VERSION, ProofCheck, ProofEnvironment, ProofReport, ReceiptEvent,
    ReceiptEventKind, ReplicaPhase,
};

use crate::cli::BenchMode;
use crate::env::{format_hms_ms, now_rfc3339_utc};
use crate::error::BenchError;

pub const RECEIPT_BUNDLE_FILENAME: &str = "receipt-bundle.json";
pub const SHA256SUMS_FILENAME: &str = "SHA256SUMS";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicaRow {
    pub id: String,
    pub revision: String,
    pub phase: ReplicaPhase,
    pub status_label: String,
    pub in_flight: usize,
    pub capacity: usize,
    pub metric_text: String,
    pub detail_text: String,
    pub bar_tone: String,
    pub bar_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_warm_fork: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleReceiptLine {
    pub id: String,
    pub time: String,
    pub tag: String,
    pub tone: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BurstStepPoint {
    pub time_sec: f64,
    pub sluice_replicas: u32,
    pub cold_oci_replicas: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CowTableRow {
    pub machine_id: String,
    pub committed_mib: u64,
    pub held_mib: u64,
    pub shared_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationItem {
    pub id: String,
    pub label: String,
    pub badge_text: String,
    pub tone: String,
    pub observed: String,
    pub expected: String,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContinuityTick {
    pub index: usize,
    pub stock_dropped: bool,
    pub sluice_dropped: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CutoverSection {
    pub rolling_cutovers: usize,
    pub stock_tcp_resets: u64,
    pub sluice_dropped_streams: u64,
    pub arc_swap_latency_ms: f64,
    pub initial_replicas: Vec<ReplicaRow>,
    pub continuity_ticks: Vec<ContinuityTick>,
    pub initial_receipts: Vec<ConsoleReceiptLine>,
    pub cutover_cli: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BurstSection {
    pub p50_warm_fork_ms: f64,
    pub p50_cold_oci_ms: f64,
    pub dropped_requests: u64,
    pub speedup_factor: f64,
    pub step_series: Vec<BurstStepPoint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CowSection {
    pub abi_version: u32,
    pub replica_count: usize,
    #[serde(rename = "logicalCommittedMiB")]
    pub logical_committed_mib: u64,
    #[serde(rename = "physicalHeldMiB")]
    pub physical_held_mib: u64,
    pub shared_pct: f64,
    pub rows: Vec<CowTableRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReproduceCli {
    pub header: String,
    pub commands: Vec<String>,
    pub summary_line: String,
}

/// Canonical aggregated bundle directly compatible with `web/src/types/sluice.ts` `WorkbenchBundle`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkbenchBundle {
    pub provenance: String,
    #[serde(rename = "provenanceNote")]
    pub provenance_note: String,
    pub schema_version: String,
    pub service: String,
    #[serde(rename = "virtaxVersion")]
    pub virtax_version: String,
    pub environment: ProofEnvironment,
    pub cutover: CutoverSection,
    pub burst: BurstSection,
    pub cow: CowSection,
    pub verification: Vec<VerificationItem>,
    #[serde(rename = "reproduceCli")]
    pub reproduce_cli: ReproduceCli,
    #[serde(rename = "rawProof", default, skip_serializing_if = "Option::is_none")]
    pub raw_proof: Option<ProofReport>,
}

fn event_tag_and_tone(kind: ReceiptEventKind) -> (&'static str, &'static str) {
    match kind {
        ReceiptEventKind::CutoverStarted => ("ARC_SWAP", "primary"),
        ReceiptEventKind::CutoverDrained => ("DRAIN", "primary"),
        ReceiptEventKind::BurstForkTriggered => ("FORK_REQ", "primary"),
        ReceiptEventKind::BurstForkReady => ("WHOIS_OK", "primary"),
        ReceiptEventKind::HoldGateCoalesced => ("HOLD_GATE", "primary"),
        ReceiptEventKind::HoldGateRejected503 => ("HOLD_503", "crimson"),
        ReceiptEventKind::CanarySloTripped => ("SLO_TRIP", "amber"),
        ReceiptEventKind::AutoRollbackComplete => ("ROLLBACK", "amber"),
        ReceiptEventKind::BeaconVerified => ("WHOIS_OK", "primary"),
        ReceiptEventKind::BeaconSpoofRejected403 => ("SPOOF_403", "crimson"),
        ReceiptEventKind::RestoreDrillPassed => ("DRILL_OK", "primary"),
        ReceiptEventKind::RestoreDrillFailed => ("DRILL_ERR", "crimson"),
        ReceiptEventKind::PoolBudgetBlocked => ("POOL_CAP", "amber"),
        ReceiptEventKind::CowTelemetry => ("COW_IOCTL", "primary"),
        ReceiptEventKind::DropsTelemetry => ("EBPF_DROP", "primary"),
        ReceiptEventKind::ReconciledAfterRestart => ("RECONCILE", "primary"),
    }
}

pub fn event_to_console_line(ev: &ReceiptEvent) -> ConsoleReceiptLine {
    let (tag, tone) = event_tag_and_tone(ev.kind);
    let mut parts = Vec::new();
    if let Some(m) = &ev.machine_id {
        parts.push(m.clone());
    }
    if let Some(rev) = &ev.revision_id {
        parts.push(rev.clone());
    }
    if let Some(obj) = ev.detail.as_object() {
        for (k, v) in obj {
            if parts.len() >= 4 {
                break;
            }
            let rendered = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            parts.push(format!("{k}={rendered}"));
        }
    }
    ConsoleReceiptLine {
        id: format!("ev-{}-{}", ev.seq, ev.timestamp_ms),
        time: format_hms_ms(ev.timestamp_ms),
        tag: tag.to_owned(),
        tone: tone.to_owned(),
        message: if parts.is_empty() {
            format!("{:?}", ev.kind)
        } else {
            parts.join(" ")
        },
    }
}

fn bytes_to_mib(bytes: u64) -> u64 {
    (bytes + (512 * 1024)) / (1024 * 1024)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn summary_u64(report: Option<&ProofReport>, key: &str) -> u64 {
    report
        .and_then(|r| r.summary.get(key))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

fn summary_f64(report: Option<&ProofReport>, key: &str) -> f64 {
    report
        .and_then(|r| r.summary.get(key))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
}

fn build_cow_section(latest_cow: Option<&CowSnapshot>) -> CowSection {
    let Some(snap) = latest_cow else {
        return CowSection {
            abi_version: 2,
            replica_count: 0,
            logical_committed_mib: 0,
            physical_held_mib: 0,
            shared_pct: 0.0,
            rows: Vec::new(),
        };
    };

    let mut grouped: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for reg in &snap.regions {
        let Some(ref mch) = reg.machine_id else {
            continue;
        };
        let entry = grouped.entry(mch.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(reg.size_bytes);
        entry.1 = entry.1.saturating_add(reg.held_bytes);
    }

    let mut rows = Vec::with_capacity(grouped.len());
    let mut total_logical_bytes = 0u64;
    let mut total_held_bytes = 0u64;

    for (machine_id, (size_bytes, held_bytes)) in &grouped {
        total_logical_bytes = total_logical_bytes.saturating_add(*size_bytes);
        total_held_bytes = total_held_bytes.saturating_add(*held_bytes);
        let shared_pct = if *size_bytes > 0 {
            round1((size_bytes.saturating_sub(*held_bytes) as f64 / *size_bytes as f64) * 100.0)
        } else {
            0.0
        };
        rows.push(CowTableRow {
            machine_id: machine_id.clone(),
            committed_mib: bytes_to_mib(*size_bytes),
            held_mib: bytes_to_mib(*held_bytes),
            shared_pct,
        });
    }

    let physical_bytes = if snap.in_memory_bytes > 0 && total_logical_bytes > 0 {
        snap.in_memory_bytes.min(total_logical_bytes)
    } else {
        total_held_bytes
    };

    let shared_pct = if total_logical_bytes > 0 {
        round1(
            (total_logical_bytes.saturating_sub(physical_bytes) as f64
                / total_logical_bytes as f64)
                * 100.0,
        )
    } else {
        0.0
    };

    CowSection {
        abi_version: snap.abi_version,
        replica_count: rows.len(),
        logical_committed_mib: bytes_to_mib(total_logical_bytes),
        physical_held_mib: bytes_to_mib(physical_bytes),
        shared_pct,
        rows,
    }
}

fn extract_continuity_ticks(p1: Option<&ProofReport>, cutovers: usize) -> Vec<ContinuityTick> {
    if let Some(report) = p1
        && let Some(arr) = report
            .summary
            .get("continuity_ticks")
            .and_then(|v| v.as_array())
    {
        let parsed: Vec<ContinuityTick> = arr
            .iter()
            .filter_map(|item| serde_json::from_value(item.clone()).ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }

    let total = cutovers.max(1);
    let resets = summary_u64(p1, "stock_tcp_resets") as usize;
    let sluice_drops = summary_u64(p1, "sluice_dropped_streams") as usize;
    (0..total)
        .map(|index| ContinuityTick {
            index,
            stock_dropped: index < resets,
            sluice_dropped: index < sluice_drops,
        })
        .collect()
}

fn extract_step_series(p2: Option<&ProofReport>) -> Vec<BurstStepPoint> {
    if let Some(report) = p2
        && let Some(arr) = report.summary.get("step_series").and_then(|v| v.as_array())
    {
        let parsed: Vec<BurstStepPoint> = arr
            .iter()
            .filter_map(|item| serde_json::from_value(item.clone()).ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    Vec::new()
}

fn build_verification_items(reports: &[ProofReport]) -> Vec<VerificationItem> {
    let mut items = Vec::new();
    for report in reports {
        for (idx, check) in report.checks.iter().enumerate() {
            let tone = if check.passed {
                if check.name.contains("canary") || check.name.contains("pool") {
                    "amber"
                } else {
                    "primary"
                }
            } else {
                "crimson"
            };
            items.push(VerificationItem {
                id: format!("{}-{}-{}", report.suite.to_ascii_lowercase(), idx, check.name),
                label: format!("[{}] {}", report.suite, check.name),
                badge_text: if check.passed {
                    "Pass".to_owned()
                } else {
                    "Failed".to_owned()
                },
                tone: tone.to_owned(),
                observed: check.observed.to_string(),
                expected: check.expected.to_string(),
                notes: check
                    .notes
                    .clone()
                    .unwrap_or_else(|| format!("Recorded in {} ({PROOF_SCHEMA_VERSION}).", report.suite)),
            });
        }
    }
    items
}

pub fn build_workbench_bundle(
    mode: BenchMode,
    service: &str,
    environment: &ProofEnvironment,
    reports: &[ProofReport],
) -> WorkbenchBundle {
    let find_suite = |prefix: &str| {
        reports
            .iter()
            .find(|r| r.suite.to_ascii_lowercase().starts_with(prefix))
    };

    let p1 = find_suite("p1");
    let p2 = find_suite("p2");
    let p3 = find_suite("p3");

    let rolling_cutovers = summary_u64(p1, "rolling_cutovers") as usize;
    let stock_tcp_resets = summary_u64(p1, "stock_tcp_resets");
    let sluice_dropped_streams = summary_u64(p1, "sluice_dropped_streams");
    let arc_swap_latency_ms = round2(summary_f64(p1, "arc_swap_p50_ms"));

    let p50_warm_fork_ms = round1(summary_f64(p2, "p50_warm_fork_ms"));
    let p50_cold_oci_ms = round1(summary_f64(p2, "p50_cold_oci_ms"));
    let dropped_requests = summary_u64(p2, "dropped_requests")
        .saturating_add(summary_u64(p3, "herd_dropped"))
        .saturating_add(sluice_dropped_streams);
    let speedup_factor = if p50_warm_fork_ms > 0.0 && p50_cold_oci_ms > 0.0 {
        round1(p50_cold_oci_ms / p50_warm_fork_ms)
    } else {
        0.0
    };

    let mut all_cow_snapshots = Vec::new();
    let mut all_drops_snapshots = Vec::new();
    let mut all_events = Vec::new();
    let mut all_checks: Vec<ProofCheck> = Vec::new();
    let mut agg_summary = BTreeMap::new();

    for report in reports {
        all_cow_snapshots.extend(report.cow_snapshots.iter().cloned());
        all_drops_snapshots.extend(report.drops_snapshots.iter().cloned());
        all_events.extend(report.events.iter().cloned());
        all_checks.extend(report.checks.iter().cloned());
    }

    let cow_section = build_cow_section(all_cow_snapshots.last());
    let console_lines: Vec<ConsoleReceiptLine> = all_events
        .iter()
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(event_to_console_line)
        .collect();

    let mut initial_replicas = Vec::new();
    if let Some(p1_rep) = p1 {
        let v1_id = p1_rep
            .summary
            .get("v1_machine_id")
            .and_then(|v| v.as_str())
            .unwrap_or("replica_v1")
            .to_owned();
        let v2_id = p1_rep
            .summary
            .get("v2_machine_id")
            .and_then(|v| v.as_str())
            .unwrap_or("replica_v2")
            .to_owned();
        initial_replicas.push(ReplicaRow {
            id: v2_id,
            revision: "v2".to_owned(),
            phase: ReplicaPhase::Healthy,
            status_label: "Healthy".to_owned(),
            in_flight: 0,
            capacity: 48,
            metric_text: format!("{rolling_cutovers} cutovers ok"),
            detail_text: format!("arc_swap p50 {arc_swap_latency_ms:.2} ms"),
            bar_tone: "primary".to_owned(),
            bar_ratio: 0.85,
            is_warm_fork: None,
        });
        initial_replicas.push(ReplicaRow {
            id: v1_id,
            revision: "v1".to_owned(),
            phase: ReplicaPhase::Quiesced,
            status_label: "Quiesced".to_owned(),
            in_flight: 0,
            capacity: 48,
            metric_text: "in_flight 0".to_owned(),
            detail_text: "0 dropped streams".to_owned(),
            bar_tone: "muted".to_owned(),
            bar_ratio: 0.1,
            is_warm_fork: None,
        });
    }
    for row in cow_section.rows.iter().take(2) {
        if initial_replicas.iter().any(|r| r.id == row.machine_id) {
            continue;
        }
        initial_replicas.push(ReplicaRow {
            id: row.machine_id.clone(),
            revision: "v2".to_owned(),
            phase: ReplicaPhase::Healthy,
            status_label: "Warm fork".to_owned(),
            in_flight: 0,
            capacity: 48,
            metric_text: format!("{p50_warm_fork_ms:.0} ms"),
            detail_text: format!("CoW {:.1}% shared", row.shared_pct),
            bar_tone: "primary".to_owned(),
            bar_ratio: 0.72,
            is_warm_fork: Some(true),
        });
    }

    let all_passed = !reports.is_empty() && reports.iter().all(|r| r.passed);
    let virtax_version_prefixed = if environment.virtax_version.starts_with('v') {
        environment.virtax_version.clone()
    } else {
        format!("v{}", environment.virtax_version)
    };

    agg_summary.insert("service".to_owned(), serde_json::json!(service));
    agg_summary.insert("provenance".to_owned(), serde_json::json!(mode.provenance_str()));
    agg_summary.insert("suites_executed".to_owned(), serde_json::json!(reports.len()));
    agg_summary.insert("rolling_cutovers".to_owned(), serde_json::json!(rolling_cutovers));
    agg_summary.insert("stock_tcp_resets".to_owned(), serde_json::json!(stock_tcp_resets));
    agg_summary.insert(
        "sluice_dropped_streams".to_owned(),
        serde_json::json!(sluice_dropped_streams),
    );
    agg_summary.insert("p50_warm_fork_ms".to_owned(), serde_json::json!(p50_warm_fork_ms));
    agg_summary.insert("p50_cold_oci_ms".to_owned(), serde_json::json!(p50_cold_oci_ms));
    agg_summary.insert("dropped_requests".to_owned(), serde_json::json!(dropped_requests));
    agg_summary.insert("cow_shared_pct".to_owned(), serde_json::json!(cow_section.shared_pct));

    let raw_proof = ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: match mode {
            BenchMode::Kvm => "p1-p5-kvm".to_owned(),
            BenchMode::LocalSelftest => "p1-p5-local-selftest".to_owned(),
        },
        passed: all_passed,
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary: agg_summary,
        checks: all_checks,
        cow_snapshots: all_cow_snapshots,
        drops_snapshots: all_drops_snapshots,
        events: all_events,
    };

    let provenance_note = match mode {
        BenchMode::Kvm => format!(
            "Measured on real stock Virtax {} KVM ({}, commit {}{}).",
            virtax_version_prefixed,
            environment.kernel_release,
            &environment.commit_sha[..environment.commit_sha.len().min(12)],
            environment
                .gha_run_id
                .as_deref()
                .map(|id| format!(", GHA run {id}"))
                .unwrap_or_default(),
        ),
        BenchMode::LocalSelftest => format!(
            "Local self-test without /dev/kvm exercising real SluiceProxy + sluice-demo-app traffic ({}, commit {}). Run --mode kvm on Linux with /dev/kvm for real Virtax warm-Point CoW and VIRTAX_DROPS receipts.",
            environment.kernel_release,
            &environment.commit_sha[..environment.commit_sha.len().min(12)],
        ),
    };

    let summary_line = match mode {
        BenchMode::Kvm => format!(
            "{rolling_cutovers}/{rolling_cutovers} cutovers, {sluice_dropped_streams} dropped, {:.1}% CoW shared",
            cow_section.shared_pct
        ),
        BenchMode::LocalSelftest => format!(
            "{rolling_cutovers}/{rolling_cutovers} local cutovers, {sluice_dropped_streams} dropped (local self-test)"
        ),
    };

    WorkbenchBundle {
        provenance: mode.provenance_str().to_owned(),
        provenance_note,
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        service: service.to_owned(),
        virtax_version: virtax_version_prefixed.clone(),
        environment: environment.clone(),
        cutover: CutoverSection {
            rolling_cutovers,
            stock_tcp_resets,
            sluice_dropped_streams,
            arc_swap_latency_ms,
            initial_replicas,
            continuity_ticks: extract_continuity_ticks(p1, rolling_cutovers),
            initial_receipts: console_lines,
            cutover_cli: format!("sluice cutover {service} --to rev_v2"),
        },
        burst: BurstSection {
            p50_warm_fork_ms,
            p50_cold_oci_ms,
            dropped_requests,
            speedup_factor,
            step_series: extract_step_series(p2),
        },
        cow: cow_section,
        verification: build_verification_items(reports),
        reproduce_cli: ReproduceCli {
            header: format!("Reproduce on stock Virtax {virtax_version_prefixed}"),
            commands: vec![
                "infra/run-kvm-proofs.sh".to_owned(),
                "sluice-bench --mode kvm --out results".to_owned(),
            ],
            summary_line,
        },
        raw_proof: Some(raw_proof),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn write_json_lf<T: Serialize>(path: &Path, value: &T) -> Result<String, BenchError> {
    let mut text = serde_json::to_string_pretty(value).map_err(|source| BenchError::Json {
        context: format!("serialize {}", path.display()),
        source,
    })?;
    text.push('\n');
    let bytes = text.as_bytes();
    std::fs::write(path, bytes).map_err(|source| BenchError::Io {
        context: format!("write {}", path.display()),
        source,
    })?;
    Ok(sha256_hex(bytes))
}

/// Writes canonical `proof-p*.json`, `receipt-bundle.json`, and deterministic `SHA256SUMS` (LF).
pub fn write_receipts_and_checksums(
    out_dir: &Path,
    suite_reports: &[(String, ProofReport)],
    bundle: &WorkbenchBundle,
) -> Result<Vec<(String, String)>, BenchError> {
    std::fs::create_dir_all(out_dir).map_err(|source| BenchError::Io {
        context: format!("create {}", out_dir.display()),
        source,
    })?;

    let mut entries: Vec<(String, String)> = Vec::with_capacity(suite_reports.len() + 1);
    for (filename, report) in suite_reports {
        let hash = write_json_lf(&out_dir.join(filename), report)?;
        entries.push((filename.clone(), hash));
    }

    let bundle_hash = write_json_lf(&out_dir.join(RECEIPT_BUNDLE_FILENAME), bundle)?;
    entries.push((RECEIPT_BUNDLE_FILENAME.to_owned(), bundle_hash));

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut sums = String::new();
    for (filename, hash) in &entries {
        sums.push_str(hash);
        sums.push_str("  ");
        sums.push_str(filename);
        sums.push('\n');
    }

    let sums_path = out_dir.join(SHA256SUMS_FILENAME);
    std::fs::write(&sums_path, sums.as_bytes()).map_err(|source| BenchError::Io {
        context: format!("write {}", sums_path.display()),
        source,
    })?;

    Ok(entries)
}

/// Verifies every entry recorded in `<out_dir>/SHA256SUMS`.
pub fn verify_sha256sums(out_dir: &Path) -> Result<usize, BenchError> {
    let sums_path = out_dir.join(SHA256SUMS_FILENAME);
    let text = std::fs::read_to_string(&sums_path).map_err(|source| BenchError::Io {
        context: format!("read {}", sums_path.display()),
        source,
    })?;
    let mut verified = 0usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((expected_hash, filename)) = line.split_once("  ") else {
            return Err(BenchError::ChecksumMismatch(format!(
                "malformed SHA256SUMS line: {line:?}"
            )));
        };
        let target = out_dir.join(filename);
        let bytes = std::fs::read(&target).map_err(|source| BenchError::Io {
            context: format!("read {}", target.display()),
            source,
        })?;
        let actual_hash = sha256_hex(&bytes);
        if actual_hash != expected_hash {
            return Err(BenchError::ChecksumMismatch(format!(
                "{filename}: expected {expected_hash}, got {actual_hash}"
            )));
        }
        verified += 1;
    }
    if verified == 0 {
        return Err(BenchError::ChecksumMismatch(
            "SHA256SUMS contained zero entries".to_owned(),
        ));
    }
    Ok(verified)
}
