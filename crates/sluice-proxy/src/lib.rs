#![forbid(unsafe_code)]

//! Hitless L7/gRPC/WebSocket data plane for Sluice.

pub mod body;
pub mod connector;
pub(crate) mod crypto;
pub mod drain;
pub mod error;
pub mod h2_drain;
pub mod hold_gate;
pub mod proxy;
pub mod routing;
pub mod server;
pub mod slo;
pub mod tls;
pub mod upstream;

pub use body::{StreamCompletion, StreamOutcome, TrackedBody, TrackedRequestBody, parse_grpc_status};
pub use connector::{
    BackendConnector, BackendIo, BoxedIo, CompositeConnector, ConnectFuture, DirectOverlayConfig,
    DirectOverlayConnector, InsideTunnelDialer, VirtaxInsideTunnelDialer,
};
pub use drain::{BackendEndpoint, DrainOutcome, ReplicaState, StreamGuard, WsGuard};
pub use error::ProxyError;
pub use h2_drain::{
    DEFAULT_H2_HANDSHAKE_TIMEOUT, DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE,
    DEFAULT_H2_INITIAL_WINDOW_SIZE, DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS,
    DEFAULT_H2_MAX_CONCURRENT_STREAMS, DEFAULT_H2_MAX_FRAME_SIZE, DEFAULT_H2_MAX_HEADER_LIST_SIZE,
    DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS, DEFAULT_H2_MAX_SEND_BUFFER_SIZE,
    DEFAULT_H2_RESET_STREAM_DURATION, H2DrainReport, H2ServerLimits, serve_h2_with_two_step_goaway,
};
pub use hold_gate::{HoldError, HoldGate, HoldGateStats, WakeCallback};
pub use proxy::{
    CutoverReport, DEFAULT_MAX_ACTIVE_WS, DEFAULT_WS_IDLE_TIMEOUT, ProxyBody, ProxyConfig,
    SluiceProxy,
};
pub use routing::{
    ExactRevisionPolicy, RevisionPool, RollbackResult, RouteDecision, RouteResolution,
    RoutingSnapshot, RoutingTable, ServiceRoute, StickyAffinity, StickyMode,
    sign_exact_revision_token, validate_and_normalize_path, verify_exact_revision_token,
};
pub use server::{
    DEFAULT_H2C_PREFACE_TIMEOUT, DEFAULT_HTTP1_HEADER_READ_TIMEOUT, DEFAULT_HTTP1_MAX_HEADERS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_TLS_HANDSHAKE_TIMEOUT, ProxyServerConfig, ProxyServerHandle,
    serve_tcp, serve_tcp_with_config, serve_tls, serve_tls_with_config,
};
pub use slo::{SLO_BUCKETS, SloSnapshot, SloTracker, SloTripEvent, SloTripReason};
pub use tls::{build_tls_acceptor, crypto_provider};
pub use upstream::{
    DEFAULT_UPSTREAM_H2_INITIAL_CONNECTION_WINDOW_SIZE, DEFAULT_UPSTREAM_H2_INITIAL_WINDOW_SIZE,
    DEFAULT_UPSTREAM_H2_MAX_SEND_BUFFER_SIZE, DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
    UpstreamBody, UpstreamPool,
};
