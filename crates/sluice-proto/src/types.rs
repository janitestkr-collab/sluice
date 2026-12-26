use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROOF_SCHEMA_VERSION: &str = "sluice.proof.v1";
pub const VIRTAX_DROPS_SLOTS: usize = 32;

pub const MAX_SERVICE_NAME_LEN: usize = 63;
pub const MAX_SCALE_REPLICAS: u32 = 256;
pub const MAX_DISK_BANK_SIZE: usize = 32;
pub const MAX_HELD_REQUESTS_CAP: usize = 10_000;
pub const MAX_CONCURRENT_FORKS_CAP: usize = 32;

pub const DROP_REASON_SPOOFED: usize = 4;
pub const DROP_REASON_EGRESS: usize = 9;
pub const DROP_REASON_NODE: usize = 19;
pub const DROP_REASON_EVICTED: usize = 21;

/// Canonical drop reason names matching Virtax's `worker/network/maps/src/lib.rs` (`MIT OR GPL-2.0-only`).
pub const fn drop_reason_name(slot: usize) -> &'static str {
    match slot {
        0 => "none",
        1 => "short",
        2 => "not-ipv4",
        3 => "no-tap",
        4 => "spoofed",
        5 => "arp",
        6 => "other-network",
        7 => "unknown-source",
        8 => "sent-on-twice",
        9 => "egress",
        10 => "no-route",
        11 => "not-wrapped",
        12 => "wrapping",
        13 => "dhcp",
        14 => "blocked",
        15 => "rewriting",
        16 => "not-left-here",
        17 => "public-port-not-ours",
        18 => "no-route-out-of-the-worker",
        19 => "node",
        20 => "route-not-looked-up",
        21 => "opened-by-a-node-evicted",
        22 => "no-config",
        23 => "not-redirected",
        24 => "not-reached-in-the-fabric",
        25 => "unknown-routed-network",
        26 => "not-a-far-endpoint",
        27 => "no-names-for-the-routed-network",
        28 => "not-an-answer-of-names",
        29 => "handed-across",
        30 => "not-handed-across",
        _ => "other",
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("service name must not be empty")]
    EmptyName,
    #[error(
        "service name {0:?} must be 1..=63 ASCII characters matching ^[a-zA-Z0-9][a-zA-Z0-9._-]*$"
    )]
    InvalidName(String),
    #[error("app_port must be non-zero")]
    ZeroAppPort,
    #[error("network_id must not be empty")]
    EmptyNetworkId,
    #[error("max_replicas must be >= 1 and >= min_replicas ({min} > {max})")]
    InvalidReplicaBounds { min: u32, max: u32 },
    #[error("max_replicas ({max_replicas}) exceeds maximum allowed ({limit})")]
    MaxReplicasExceeded { max_replicas: u32, limit: u32 },
    #[error("disk_bank_size ({disk_bank_size}) exceeds maximum allowed ({limit})")]
    DiskBankSizeExceeded { disk_bank_size: usize, limit: usize },
    #[error("max_held_requests ({max_held_requests}) exceeds maximum allowed ({limit})")]
    MaxHeldRequestsExceeded {
        max_held_requests: usize,
        limit: usize,
    },
    #[error("max_concurrent_forks ({max_concurrent_forks}) exceeds maximum allowed ({limit})")]
    MaxConcurrentForksExceeded {
        max_concurrent_forks: usize,
        limit: usize,
    },
    #[error("max_retained_points must be between 1 and 3 (got {0})")]
    InvalidRetainedPoints(usize),
    #[error("max_5xx_ratio must be in [0.0, 1.0]")]
    InvalidErrorRatio,
    #[error("egress_mode rules must not be empty (use mode = \"none\" for deny-all)")]
    EmptyEgressRules,
    #[error(
        "invalid egress rule CIDR {0:?} (expected valid IPv4 or IPv6 CIDR notation addr/prefix_len)"
    )]
    InvalidEgressCidr(String),
    #[error(
        "invalid egress rule protocol {0:?} (expected one of \"\", \"any\", \"tcp\", \"udp\", \"icmp\")"
    )]
    InvalidEgressProtocol(String),
    #[error(
        "invalid egress rule port range {port_start}..={port_end} (use 0..=0 for all ports or 1..=65535 with port_start <= port_end)"
    )]
    InvalidEgressPortRange { port_start: u16, port_end: u16 },
}

/// Validates that a service name is 1..=63 ASCII bytes matching `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`.
pub fn is_valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_NAME_LEN {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates that an egress rule protocol string is strictly one of `""`, `"any"`, `"tcp"`, `"udp"`, or `"icmp"`.
pub fn is_valid_egress_protocol(protocol: &str) -> bool {
    matches!(
        protocol.to_ascii_lowercase().as_str(),
        "" | "any" | "tcp" | "udp" | "icmp"
    )
}

/// Validates IPv4 or IPv6 CIDR notation (`addr/prefix_len`) without leading/trailing whitespace.
pub fn is_valid_cidr(raw: &str) -> bool {
    let Some((addr_str, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if prefix_str.len() > 1 && prefix_str.starts_with('0') {
        return false;
    }
    let Ok(prefix_len) = prefix_str.parse::<u8>() else {
        return false;
    };
    match addr_str.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix_len <= 32,
        Ok(IpAddr::V6(_)) => prefix_len <= 128,
        Err(_) => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchRule {
    Host { host: String },
    PathPrefix { prefix: String },
    HostAndPath { host: String, prefix: String },
    ListenPort { port: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    Http1,
    H2cGrpc,
    AutoHttp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub cidr: String,
    pub protocol: String,
    pub port_start: u16,
    pub port_end: u16,
    pub allow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EgressPolicy {
    #[default]
    None,
    All,
    Rules {
        rules: Vec<EgressRule>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeKind {
    Http { path: String },
    Grpc { service: String },
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    pub probe: ProbeKind,
    pub interval_ms: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainPolicy {
    pub drain_timeout_ms: u64,
    pub h2_goaway_grace_ms: u64,
}

impl Default for DrainPolicy {
    fn default() -> Self {
        Self {
            drain_timeout_ms: 15_000,
            h2_goaway_grace_ms: 250,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScalePolicy {
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub target_concurrency: u32,
    pub disk_bank_size: usize,
    pub idle_hibernate_after_s: u64,
    pub max_held_requests: usize,
    pub hold_timeout_ms: u64,
    pub max_concurrent_forks: usize,
}

impl Default for ScalePolicy {
    fn default() -> Self {
        Self {
            min_replicas: 1,
            max_replicas: 6,
            target_concurrency: 8,
            disk_bank_size: 2,
            idle_hibernate_after_s: 300,
            max_held_requests: 256,
            hold_timeout_ms: 5_000,
            max_concurrent_forks: 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SloPolicy {
    pub window_s: u64,
    pub min_samples: u64,
    pub max_5xx_ratio: f64,
    pub max_p99_ms: u64,
    pub auto_rollback: bool,
}

impl Default for SloPolicy {
    fn default() -> Self {
        Self {
            window_s: 10,
            min_samples: 20,
            max_5xx_ratio: 0.02,
            max_p99_ms: 500,
            auto_rollback: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    DirectOverlay,
    InsideTunnel,
}

/// Declarative Sluice service specification (TOML and HTTP JSON API).
///
/// Intentionally omits traffic mirroring to preserve zero-drop draining and burst-scaling focus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub name: String,
    pub match_rule: MatchRule,
    pub protocol: UpstreamProtocol,
    pub app_port: u16,
    pub network_id: String,
    #[serde(default)]
    pub egress_mode: EgressPolicy,
    pub health_probe: ProbeSpec,
    #[serde(default)]
    pub drain: DrainPolicy,
    #[serde(default)]
    pub scale: ScalePolicy,
    #[serde(default)]
    pub canary_slo: SloPolicy,
    #[serde(default = "default_max_retained_points")]
    pub max_retained_points: usize,
    #[serde(default)]
    pub transport: TransportMode,
}

const fn default_max_retained_points() -> usize {
    3
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.name.trim().is_empty() {
            return Err(SpecError::EmptyName);
        }
        if !is_valid_service_name(&self.name) {
            return Err(SpecError::InvalidName(self.name.clone()));
        }
        if self.app_port == 0 {
            return Err(SpecError::ZeroAppPort);
        }
        if self.network_id.trim().is_empty() {
            return Err(SpecError::EmptyNetworkId);
        }
        if self.scale.max_replicas == 0 || self.scale.min_replicas > self.scale.max_replicas {
            return Err(SpecError::InvalidReplicaBounds {
                min: self.scale.min_replicas,
                max: self.scale.max_replicas,
            });
        }
        if self.scale.max_replicas > MAX_SCALE_REPLICAS {
            return Err(SpecError::MaxReplicasExceeded {
                max_replicas: self.scale.max_replicas,
                limit: MAX_SCALE_REPLICAS,
            });
        }
        if self.scale.disk_bank_size > MAX_DISK_BANK_SIZE {
            return Err(SpecError::DiskBankSizeExceeded {
                disk_bank_size: self.scale.disk_bank_size,
                limit: MAX_DISK_BANK_SIZE,
            });
        }
        if self.scale.max_held_requests > MAX_HELD_REQUESTS_CAP {
            return Err(SpecError::MaxHeldRequestsExceeded {
                max_held_requests: self.scale.max_held_requests,
                limit: MAX_HELD_REQUESTS_CAP,
            });
        }
        if self.scale.max_concurrent_forks > MAX_CONCURRENT_FORKS_CAP {
            return Err(SpecError::MaxConcurrentForksExceeded {
                max_concurrent_forks: self.scale.max_concurrent_forks,
                limit: MAX_CONCURRENT_FORKS_CAP,
            });
        }
        if !(1..=3).contains(&self.max_retained_points) {
            return Err(SpecError::InvalidRetainedPoints(self.max_retained_points));
        }
        if !self.canary_slo.max_5xx_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.canary_slo.max_5xx_ratio)
        {
            return Err(SpecError::InvalidErrorRatio);
        }
        if let EgressPolicy::Rules { rules } = &self.egress_mode {
            if rules.is_empty() {
                return Err(SpecError::EmptyEgressRules);
            }
            for rule in rules {
                if !is_valid_cidr(&rule.cidr) {
                    return Err(SpecError::InvalidEgressCidr(rule.cidr.clone()));
                }
                if !is_valid_egress_protocol(&rule.protocol) {
                    return Err(SpecError::InvalidEgressProtocol(rule.protocol.clone()));
                }
                let all_ports = rule.port_start == 0 && rule.port_end == 0;
                let valid_range =
                    rule.port_start > 0 && rule.port_end > 0 && rule.port_start <= rule.port_end;
                if !all_ports && !valid_range {
                    return Err(SpecError::InvalidEgressPortRange {
                        port_start: rule.port_start,
                        port_end: rule.port_end,
                    });
                }
            }
        }
        Ok(())
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaPhase {
    Warming = 0,
    Healthy = 1,
    Draining = 2,
    Quiesced = 3,
    Hibernated = 4,
    Faulted = 5,
}

impl ReplicaPhase {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Warming),
            1 => Some(Self::Healthy),
            2 => Some(Self::Draining),
            3 => Some(Self::Quiesced),
            4 => Some(Self::Hibernated),
            5 => Some(Self::Faulted),
            _ => None,
        }
    }

    pub const fn accepts_new_traffic(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyBeaconRequest {
    pub claimed_machine: String,
    pub restored_seq: u64,
    pub restored_why: String,
    pub app_port: u16,
    pub app_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconEvent {
    pub machine_id: String,
    pub overlay_ip: Ipv4Addr,
    pub app_port: u16,
    pub app_ready: bool,
    pub restored_seq: u64,
    pub restored_why: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub verified_at_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptEventKind {
    CutoverStarted,
    CutoverDrained,
    BurstForkTriggered,
    BurstForkReady,
    HoldGateCoalesced,
    HoldGateRejected503,
    CanarySloTripped,
    AutoRollbackComplete,
    BeaconVerified,
    BeaconSpoofRejected403,
    RestoreDrillPassed,
    RestoreDrillFailed,
    PoolBudgetBlocked,
    CowTelemetry,
    DropsTelemetry,
    ReconciledAfterRestart,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceiptEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub service: String,
    pub kind: ReceiptEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<String>,
    #[serde(default)]
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowRegionEntry {
    pub region: String,
    pub own_layer: String,
    pub memory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub size_bytes: u64,
    pub held_bytes: u64,
    pub away_bytes: u64,
    pub taken: bool,
    pub mapped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowSnapshot {
    pub abi_version: u32,
    pub captured_at_ms: u64,
    pub in_memory_bytes: u64,
    pub put_away_bytes: u64,
    pub room_bytes: u64,
    pub layers: u64,
    pub regions_total: u64,
    #[serde(default)]
    pub regions: Vec<CowRegionEntry>,
}

/// Host-level physical memory delta derived from `/dev/virtax-control` `Held.in_memory`
/// alongside per-region writable private `Listed.held * 4096` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CowPhysicalDelta {
    pub in_memory_delta_bytes: u64,
    pub put_away_delta_bytes: u64,
    pub logical_bytes: u64,
    pub private_held_bytes: u64,
    pub machine_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_savings_ratio: Option<f64>,
}

impl CowSnapshot {
    pub fn logical_bytes_for_machines(&self, machine_ids: &[&str]) -> u64 {
        self.regions
            .iter()
            .filter(|entry| {
                entry
                    .machine_id
                    .as_deref()
                    .is_some_and(|id| machine_ids.contains(&id))
            })
            .map(|entry| entry.size_bytes)
            .sum()
    }

    pub fn private_held_bytes_for_machines(&self, machine_ids: &[&str]) -> u64 {
        self.regions
            .iter()
            .filter(|entry| {
                entry
                    .machine_id
                    .as_deref()
                    .is_some_and(|id| machine_ids.contains(&id))
            })
            .map(|entry| entry.held_bytes)
            .sum()
    }

    pub fn shared_ratio_for_machines(&self, machine_ids: &[&str]) -> f64 {
        let logical = self.logical_bytes_for_machines(machine_ids);
        if logical == 0 {
            return 0.0;
        }
        let private = self.private_held_bytes_for_machines(machine_ids);
        let shared = logical.saturating_sub(private);
        shared as f64 / logical as f64
    }

    /// Physical host RAM increase (`Held.in_memory`) relative to an earlier baseline snapshot.
    pub fn physical_in_memory_delta_since(&self, baseline: &Self) -> u64 {
        self.in_memory_bytes.saturating_sub(baseline.in_memory_bytes)
    }

    /// Compares actual host `Held.in_memory` growth for `vm_count` CoW forks against
    /// `vm_count * single_vm_in_memory_delta` unshared cold VMs.
    pub fn physical_cow_savings_ratio(
        &self,
        baseline: &Self,
        single_vm_in_memory_delta: u64,
        vm_count: usize,
    ) -> f64 {
        let unshared = single_vm_in_memory_delta.saturating_mul(vm_count as u64);
        if unshared == 0 {
            return 0.0;
        }
        let actual_delta = self.physical_in_memory_delta_since(baseline);
        let saved = unshared.saturating_sub(actual_delta);
        (saved as f64 / unshared as f64).clamp(0.0, 1.0)
    }

    /// Computes both host physical `Held.in_memory` delta and per-machine private dirty bytes.
    pub fn physical_delta_since(
        &self,
        baseline: &Self,
        machine_ids: &[&str],
        single_vm_in_memory_delta: Option<u64>,
    ) -> CowPhysicalDelta {
        let in_memory_delta_bytes = self.physical_in_memory_delta_since(baseline);
        let put_away_delta_bytes = self.put_away_bytes.saturating_sub(baseline.put_away_bytes);
        let logical_bytes = self.logical_bytes_for_machines(machine_ids);
        let private_held_bytes = self.private_held_bytes_for_machines(machine_ids);
        let physical_savings_ratio = single_vm_in_memory_delta.and_then(|single_delta| {
            if single_delta == 0 || machine_ids.is_empty() {
                None
            } else {
                Some(self.physical_cow_savings_ratio(baseline, single_delta, machine_ids.len()))
            }
        });
        CowPhysicalDelta {
            in_memory_delta_bytes,
            put_away_delta_bytes,
            logical_bytes,
            private_held_bytes,
            machine_count: machine_ids.len(),
            physical_savings_ratio,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropsSnapshot {
    pub captured_at_ms: u64,
    pub num_possible_cpus: usize,
    #[serde(default)]
    pub map_ids: Vec<u32>,
    pub slots: [u64; VIRTAX_DROPS_SLOTS],
    #[serde(default)]
    pub by_reason: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropsDelta {
    pub slots: [u64; VIRTAX_DROPS_SLOTS],
    pub by_reason: BTreeMap<String, u64>,
    pub egress: u64,
    pub node: u64,
    pub spoofed: u64,
    pub evicted: u64,
}

impl DropsSnapshot {
    pub fn egress_drops(&self) -> u64 {
        self.slots[DROP_REASON_EGRESS]
    }

    pub fn node_drops(&self) -> u64 {
        self.slots[DROP_REASON_NODE]
    }

    pub fn spoofed_drops(&self) -> u64 {
        self.slots[DROP_REASON_SPOOFED]
    }

    pub fn evicted_count(&self) -> u64 {
        self.slots[DROP_REASON_EVICTED]
    }

    pub fn delta_since(&self, earlier: &Self) -> DropsDelta {
        let mut slots = [0u64; VIRTAX_DROPS_SLOTS];
        let mut by_reason = BTreeMap::new();
        for (idx, delta_slot) in slots.iter_mut().enumerate() {
            let diff = self.slots[idx].saturating_sub(earlier.slots[idx]);
            *delta_slot = diff;
            if diff > 0 {
                let name = drop_reason_name(idx).to_owned();
                *by_reason.entry(name).or_insert(0) += diff;
            }
        }
        DropsDelta {
            slots,
            by_reason,
            egress: slots[DROP_REASON_EGRESS],
            node: slots[DROP_REASON_NODE],
            spoofed: slots[DROP_REASON_SPOOFED],
            evicted: slots[DROP_REASON_EVICTED],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofEnvironment {
    pub virtax_version: String,
    pub kernel_release: String,
    pub cpu_count: u32,
    pub memory_bytes: u64,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gha_run_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofCheck {
    pub name: String,
    pub passed: bool,
    pub observed: serde_json::Value,
    pub expected: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofReport {
    pub schema_version: String,
    pub suite: String,
    pub passed: bool,
    pub generated_at_rfc3339: String,
    pub environment: ProofEnvironment,
    #[serde(default)]
    pub summary: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub checks: Vec<ProofCheck>,
    #[serde(default)]
    pub cow_snapshots: Vec<CowSnapshot>,
    #[serde(default)]
    pub drops_snapshots: Vec<DropsSnapshot>,
    #[serde(default)]
    pub events: Vec<ReceiptEvent>,
}
