#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = match sluice_guestd::parse_cli_args(std::env::args()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("sluice-guestd: {err}");
            return ExitCode::from(2);
        }
    };

    #[cfg(unix)]
    {
        if let Err(err) = sluice_guestd::serve_unix(config).await {
            eprintln!("sluice-guestd server error: {err}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }

    #[cfg(not(unix))]
    {
        eprintln!(
            "sluice-guestd requires a Unix host to bind {}",
            config.socket_path.display()
        );
        ExitCode::FAILURE
    }
}
