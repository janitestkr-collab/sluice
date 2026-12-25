#![forbid(unsafe_code)]

#[tokio::main]
async fn main() {
    let code = sluice_cli::run_from_env().await;
    if code != 0 {
        std::process::exit(code);
    }
}
