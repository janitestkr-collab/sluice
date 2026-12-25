#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let config = match sluice_demo_app::parse_cli_args(std::env::args()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("sluice-demo-app: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = sluice_demo_app::run_forever(config).await {
        eprintln!("sluice-demo-app server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
