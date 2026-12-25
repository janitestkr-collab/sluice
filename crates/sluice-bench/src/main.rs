#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let config = match sluice_bench::cli::parse_cli_args(std::env::args()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("sluice-bench: {err}");
            return ExitCode::from(2);
        }
    };

    match sluice_bench::run_bench(config).await {
        Ok((summary, _bundle)) => {
            match serde_json::to_string_pretty(&summary) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("sluice-bench: failed to serialize summary: {err}");
                    return ExitCode::FAILURE;
                }
            }
            if summary.all_passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("sluice-bench failed: {err}");
            ExitCode::FAILURE
        }
    }
}
