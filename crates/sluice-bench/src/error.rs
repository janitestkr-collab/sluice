#![forbid(unsafe_code)]

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BenchError {
    #[error("invalid CLI argument {flag}: {detail}")]
    InvalidCliArg { flag: String, detail: String },

    #[error("missing required configuration: {0}")]
    MissingConfig(String),

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization/parsing error ({context}): {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("Virtax client error: {0}")]
    VirtaxClient(String),

    #[error("Virtax RPC failed ({op}): {detail}")]
    VirtaxRpc { op: String, detail: String },

    #[error("proxy error: {0}")]
    Proxy(#[from] sluice_proxy::ProxyError),

    #[error("demo app error: {0}")]
    DemoApp(#[from] sluice_demo_app::DemoAppError),

    #[error("hostd error: {0}")]
    Hostd(#[from] sluice_hostd::HostdError),

    #[error("sys telemetry error: {0}")]
    Sys(#[from] sluice_sys::SysError),

    #[error("traffic driver failed ({context}): {detail}")]
    Traffic { context: String, detail: String },

    #[error("checksum verification failed: {0}")]
    ChecksumMismatch(String),

    #[error("timed out waiting for {0}")]
    Timeout(String),
}
