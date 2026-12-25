#![forbid(unsafe_code)]

//! Sluice 5-Proof Real-KVM & Local Self-Test Benchmark Harness (`sluice-bench`).
//!
//! Emits canonical `results/proof-p1.json`..`proof-p5.json` (`sluice.proof.v1`),
//! aggregated `results/receipt-bundle.json` (directly compatible with the Sluice Operator
//! Workbench `WorkbenchBundle` contract), and deterministic `results/SHA256SUMS`.

#[cfg(feature = "host")]
pub mod bundle;
#[cfg(feature = "host")]
pub mod cli;
#[cfg(feature = "host")]
pub mod env;
pub mod error;
#[cfg(feature = "host")]
pub mod kvm;
#[cfg(feature = "host")]
pub mod local_selftest;
pub mod traffic;

#[cfg(feature = "host")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "host")]
use sluice_proto::ProofReport;

#[cfg(feature = "host")]
use crate::bundle::{WorkbenchBundle, build_workbench_bundle, write_receipts_and_checksums};
#[cfg(feature = "host")]
use crate::cli::{BenchConfig, BenchMode, SuiteId};
#[cfg(feature = "host")]
use crate::env::collect_environment;
#[cfg(feature = "host")]
use crate::error::BenchError;

#[cfg(feature = "host")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchRunSummary {
    pub mode: String,
    pub provenance: String,
    pub all_passed: bool,
    pub out_dir: String,
    pub suites: Vec<SuiteOutcome>,
    pub checksummed_files: Vec<(String, String)>,
}

#[cfg(feature = "host")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteOutcome {
    pub suite: String,
    pub filename: String,
    pub passed: bool,
    pub checks_passed: usize,
    pub checks_total: usize,
}

/// Executes the configured proof suites, builds the `WorkbenchBundle`, and writes
/// `proof-p*.json`, `receipt-bundle.json`, and `SHA256SUMS` into `config.out_dir`.
#[cfg(feature = "host")]
pub async fn run_bench(config: BenchConfig) -> Result<(BenchRunSummary, WorkbenchBundle), BenchError> {
    if let Some(ref checkpoint_path) = config.sigkill_worker_checkpoint {
        local_selftest::run_internal_sigkill_worker(checkpoint_path)?;
        unreachable!("internal sigkill worker blocks until killed");
    }

    let mut environment = collect_environment(&config, None);
    let suite_results: Vec<(SuiteId, ProofReport)> = match config.mode {
        BenchMode::LocalSelftest => {
            local_selftest::run_local_selftest_suites(&config, &environment).await?
        }
        BenchMode::Kvm => kvm::run_kvm_suites(&config, &mut environment).await?,
    };

    let reports_only: Vec<ProofReport> = suite_results.iter().map(|(_, r)| r.clone()).collect();
    let bundle = build_workbench_bundle(
        config.mode,
        &config.service_name,
        &environment,
        &reports_only,
    );

    let named_reports: Vec<(String, ProofReport)> = suite_results
        .iter()
        .map(|(id, report)| (id.filename().to_owned(), report.clone()))
        .collect();
    let checksummed_files = write_receipts_and_checksums(&config.out_dir, &named_reports, &bundle)?;

    let suites: Vec<SuiteOutcome> = suite_results
        .iter()
        .map(|(id, report)| SuiteOutcome {
            suite: report.suite.clone(),
            filename: id.filename().to_owned(),
            passed: report.passed,
            checks_passed: report.checks.iter().filter(|c| c.passed).count(),
            checks_total: report.checks.len(),
        })
        .collect();

    let all_passed = !suites.is_empty() && suites.iter().all(|s| s.passed);
    let summary = BenchRunSummary {
        mode: config.mode.as_str().to_owned(),
        provenance: config.mode.provenance_str().to_owned(),
        all_passed,
        out_dir: config.out_dir.to_string_lossy().into_owned(),
        suites,
        checksummed_files,
    };

    Ok((summary, bundle))
}
