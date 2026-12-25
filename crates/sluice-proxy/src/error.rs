use std::io;
use thiserror::Error;

/// Errors produced by the Sluice L7/gRPC/WebSocket data plane.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("no route matched request")]
    NoRoute,
    #[error("service has no healthy replicas")]
    NoHealthyReplicas,
    #[error("hold gate capacity exceeded")]
    HoldGateOverflow,
    #[error("hold gate timed out waiting for a healthy replica")]
    HoldGateTimeout,
    #[error("upstream connect failed: {0}")]
    Connect(#[from] io::Error),
    #[error("inside tunnel failed: {0}")]
    Tunnel(String),
    #[error("upstream HTTP error: {0}")]
    UpstreamHttp(#[from] hyper::Error),
    #[error("HTTP/2 protocol error: {0}")]
    H2(#[from] h2::Error),
    #[error("TLS configuration or handshake error: {0}")]
    Tls(String),
    #[error("invalid HTTP header or URI: {0}")]
    InvalidHttp(String),
    #[error("protocol upgrade failed: {0}")]
    Upgrade(String),
    #[error(
        "drain timed out with {remaining_in_flight} in-flight streams and {remaining_ws} active websockets"
    )]
    DrainTimedOut {
        remaining_in_flight: usize,
        remaining_ws: usize,
    },
    #[error("internal proxy error: {0}")]
    Internal(String),
}
