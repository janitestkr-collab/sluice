#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use sluice_model::model::ModelConfig;
use sluice_model::{run_full_verification, write_receipt_json};

#[derive(Debug, Parser)]
#[command(
    name = "sluice-model",
    about = "Exhaustive BFS state-space model checker and 20-mutant fault-injection verifier for Sluice"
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
        println!(
            "sluice-model: verdict={} states={} transitions={} max_depth={} settled_goals={} deadlocks={} mutants={}/{} digest={}",
            if receipt.passed { "PASS" } else { "FAIL" },
            receipt.state_space.distinct_states,
            receipt.state_space.transitions,
            receipt.state_space.max_bfs_depth,
            receipt.state_space.settled_goal_states,
            receipt.state_space.deadlocked_states + receipt.state_space.unrecoverable_states,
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
