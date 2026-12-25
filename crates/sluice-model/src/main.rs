#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use sluice_model::model::ModelConfig;
use sluice_model::{run_full_verification, write_receipt_json};

#[derive(Debug, Parser)]
#[command(
    name = "sluice-model",
    about = "Exhaustive BFS state-space verifier, production refinement checker, and structural mutant suite for Sluice"
)]
struct Cli {
    /// Output path for the canonical JSON verification receipt.
    #[arg(long, default_value = "results/model-check.json")]
    out: PathBuf,

    /// Skip writing the JSON receipt file to disk.
    #[arg(long)]
    no_write: bool,

    /// Print the full canonical JSON receipt to stdout.
    #[arg(long)]
    json: bool,

    /// Suppress human-readable summary output on stdout.
    #[arg(long)]
    quiet: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cfg = ModelConfig::canonical();
    let receipt = run_full_verification(cfg);

    if !cli.no_write
        && let Err(err) = write_receipt_json(&cli.out, &receipt)
    {
        eprintln!("sluice-model: {err}");
        return ExitCode::FAILURE;
    }

    if cli.json {
        match serde_json::to_string_pretty(&receipt) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("sluice-model: failed to serialize receipt: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if !cli.quiet {
        let cf_bad =
            receipt.state_space.crash_free_deadlocks + receipt.state_space.crash_free_unrecoverable;
        let cr_bad = receipt.state_space.crash_recovery_deadlocks
            + receipt.state_space.crash_recovery_unrecoverable;
        println!(
            "sluice-model: verdict={} states={} transitions={} max_depth={} crash_free_goals={} crash_free_bad={} crash_recovery_bad={} refinement_traces={}/{} mutants={}/{} digest={}",
            if receipt.passed { "PASS" } else { "FAIL" },
            receipt.state_space.distinct_states,
            receipt.state_space.transitions,
            receipt.state_space.max_bfs_depth,
            receipt.state_space.crash_free_settled_goals,
            cf_bad,
            cr_bad,
            receipt
                .production_refinement
                .replayed_traces
                .iter()
                .filter(|t| t.passed)
                .count(),
            receipt.production_refinement.replayed_traces.len(),
            receipt.mutation_suite.killed_mutants,
            receipt.mutation_suite.total_mutants,
            &receipt.deterministic_digest_sha256[..16],
        );
        if !cli.no_write {
            println!("sluice-model: wrote receipt to {}", cli.out.display());
        }
    }

    if receipt.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
