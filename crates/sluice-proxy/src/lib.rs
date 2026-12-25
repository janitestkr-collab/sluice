//! Hitless L7/gRPC/WebSocket data plane for Sluice.

pub mod body;
pub mod connector;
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
pub use h2_drain::{H2DrainReport, serve_h2_with_two_step_goaway};
pub use hold_gate::{HoldError, HoldGate, HoldGateStats, WakeCallback};
pub use proxy::{CutoverReport, ProxyBody, SluiceProxy};
pub use routing::{
    RevisionPool, RollbackResult, RouteDecision, RouteResolution, RoutingSnapshot, RoutingTable,
    ServiceRoute, StickyAffinity, StickyMode,
};
pub use server::{ProxyServerHandle, serve_tcp, serve_tls};
pub use slo::{SLO_BUCKETS, SloSnapshot, SloTracker, SloTripEvent, SloTripReason};
pub use tls::{build_tls_acceptor, crypto_provider};
pub use upstream::{UpstreamBody, UpstreamPool};
