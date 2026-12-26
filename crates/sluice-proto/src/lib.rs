#![forbid(unsafe_code)]

//! Shared Sluice contracts, generated Virtax v0.1.20 protos, and `VirtaxClient`.

#[cfg(feature = "client")]
pub mod client;
pub mod pb;
pub mod types;

#[cfg(feature = "client")]
pub use client::{
    AUTH_HEADER, AUTH_SCHEME, Api, ApiName, AuthInterceptor, AuthProof, CONTROL_API_PORT,
    ClientError, InvalidApi, InvalidApiName, InvalidOutsideApi, InvalidProof, NO_LEADER_DETAIL,
    OPEN_RPC_PATHS, OUTSIDE_PORT, OutsideApi, VirtaxClient, is_no_leader_headers,
};
pub use types::{
    BeaconEvent, CowPhysicalDelta, CowRegionEntry, CowSnapshot, DrainPolicy, DropsDelta,
    DropsSnapshot, EgressPolicy, EgressRule, MAX_CONCURRENT_FORKS_CAP, MAX_DISK_BANK_SIZE,
    MAX_HELD_REQUESTS_CAP, MAX_SCALE_REPLICAS, MAX_SERVICE_NAME_LEN, MatchRule,
    PROOF_SCHEMA_VERSION, ProbeKind, ProbeSpec, ProofCheck, ProofEnvironment, ProofReport,
    ReadyBeaconRequest, ReceiptEvent, ReceiptEventKind, ReplicaPhase, ScalePolicy, ServiceSpec,
    SloPolicy, SpecError, TransportMode, UpstreamProtocol, VIRTAX_DROPS_SLOTS, is_valid_cidr,
    is_valid_egress_protocol, is_valid_service_name,
};
