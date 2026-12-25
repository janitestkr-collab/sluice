#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use sluice_hostd::{
    BeaconForwarder, WorkerHostedClient, load_config, parse_cli_args, resolve_listen_addr,
    run_forever,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let flags = match parse_cli_args(std::env::args()) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("sluice-hostd: {err}");
            return ExitCode::from(2);
        }
    };

    let config = match load_config(&flags.config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("sluice-hostd: {err}");
            return ExitCode::from(2);
        }
    };

    let listen_addr = match resolve_listen_addr(&flags.listen_raw, flags.port_override, config.port)
    {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("sluice-hostd: {err}");
            return ExitCode::from(2);
        }
    };

    let worker = match WorkerHostedClient::connect_endpoint(
        &flags.worker_endpoint,
        Duration::from_millis(config.whois_timeout_ms),
    ) {
        Ok(w) => w,
        Err(err) => {
            eprintln!("sluice-hostd: {err}");
            return ExitCode::from(2);
        }
    };

    let forwarder = match BeaconForwarder::from_config(&config) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("sluice-hostd: {err}");
            return ExitCode::from(2);
        }
    };

    let node = std::env::var("VIRTAX_NODE").unwrap_or_else(|_| "unknown".to_owned());
    eprintln!(
        "sluice-hostd listening on {listen_addr} (node={node}, worker={})",
        flags.worker_endpoint
    );

    if let Err(err) = run_forever(listen_addr, worker, forwarder, config.guest_service_name).await {
        eprintln!("sluice-hostd server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
