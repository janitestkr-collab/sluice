use std::fmt;

use serde::{Deserialize, Serialize};
use sluice_ctrl::to_virtax_egress;
pub use sluice_proto::ReplicaPhase;
use sluice_proto::EgressPolicy;
use sluice_proto::pb::virtax::machine::egress;
use sluice_sys::abi::{ABI_VERSION, Held, Listed, PAGE_SIZE, build_cow_snapshot, name_from_str};

/// Sample dirty page count (64 MiB = 16,384 4-KiB pages) used to verify real
/// `sluice_sys::abi::build_cow_snapshot` `* 4096` byte scaling on every capture transition.
pub const SAMPLE_COW_DIRTY_PAGES: u64 = 16_384;

/// Configuration bounding finite concurrency counters in the exhaustive BFS state space.
///
/// The canonical configuration uses minimal non-padded bounds (`2`), where `0` tests empty/drained,
/// `1` tests single-element/last-cancel edges, and `2` tests concurrent streams, WS promotion
/// overlap, and multi-caller `HoldGate` coalescing. Higher values add zero new guard branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConfig {
    pub max_in_flight: u8,
    pub max_ws: u8,
    pub max_held_requests: u8,
}

impl ModelConfig {
    /// Canonical minimal non-padded verification bounds (`0`, `1`, `2`).
    pub const fn canonical() -> Self {
        Self {
            max_in_flight: 2,
            max_ws: 2,
            max_held_requests: 2,
        }
    }
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Returns `true` when `phase` is a terminal or inactive phase (`Quiesced`, `Hibernated`, `Faulted`).
#[inline]
pub const fn replica_phase_is_inactive(phase: ReplicaPhase) -> bool {
    matches!(
        phase,
        ReplicaPhase::Quiesced | ReplicaPhase::Hibernated | ReplicaPhase::Faulted
    )
}

#[inline]
const fn replica_phase_from_bits(bits: u8) -> ReplicaPhase {
    match ReplicaPhase::from_u8(bits) {
        Some(p) => p,
        None => ReplicaPhase::Faulted,
    }
}

/// Atomic `ArcSwap<RoutingSnapshot>` target selector.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingTarget {
    V1Only = 0,
    CanarySplit = 1,
    V2Only = 2,
    NoneHeld = 3,
}

impl RoutingTarget {
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::V1Only,
            1 => Self::CanarySplit,
            2 => Self::V2Only,
            _ => Self::NoneHeld,
        }
    }

    pub const fn routes_to(self, replica: usize) -> bool {
        matches!(
            (self, replica),
            (Self::V1Only, 0) | (Self::CanarySplit, 0 | 1) | (Self::V2Only, 1)
        )
    }

    pub const fn for_single_replica(replica: usize) -> Self {
        if replica == 0 {
            Self::V1Only
        } else {
            Self::V2Only
        }
    }
}

/// In-flight lock-free `ArcSwap<RoutingSnapshot>` reader holding a loaded snapshot target
/// prior to executing the 2-step `SeqCst` Dekker `ReplicaState::try_acquire_stream()`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleReader {
    None = 0,
    ReadingV1 = 1,
    ReadingV2 = 2,
}

impl StaleReader {
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            1 => Self::ReadingV1,
            2 => Self::ReadingV2,
            _ => Self::None,
        }
    }

    pub const fn for_replica(replica: usize) -> Self {
        if replica == 0 {
            Self::ReadingV1
        } else {
            Self::ReadingV2
        }
    }
}

/// Virtax Raft machine phase / wanted state (`virtax.machine.Phase` + `Absent`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtaxPhase {
    Absent = 0,
    Stopped = 1,
    Running = 2,
    Hibernated = 3,
}

impl VirtaxPhase {
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Absent,
            1 => Self::Stopped,
            2 => Self::Running,
            _ => Self::Hibernated,
        }
    }
}

/// Coupled Golden Point capture, pin, mandatory dry-boot restore drill, and `Unpin -> Remove` GC lifecycle.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointState {
    None = 0,
    Capturing = 1,
    PinnedUndrilled = 2,
    GoldenDrilled = 3,
    UnpinnedGc = 4,
}

impl PointState {
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::None,
            1 => Self::Capturing,
            2 => Self::PinnedUndrilled,
            3 => Self::GoldenDrilled,
            _ => Self::UnpinnedGc,
        }
    }
}

/// Decoded Virtax eBPF egress verdict produced by `sluice_ctrl::to_virtax_egress(&EgressPolicy::None)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtaxEgressEncoding {
    /// `Egress::Everything(false)` — true Virtax eBPF deny-all isolation.
    EverythingFalseDenyAll,
    /// `Egress::Everything(true)` — allow-all egress.
    EverythingTrueAllowAll,
    /// `Egress::Rules([])` — Virtax eBPF `first_match()` returns `true` (fail-open allow-all bug!).
    EmptyRulesFailOpen,
    /// Non-empty explicit rule list.
    ExplicitRules,
}

impl VirtaxEgressEncoding {
    /// Calls production `sluice_ctrl::to_virtax_egress(&EgressPolicy::None)` and classifies its encoding.
    pub fn from_production_none_policy() -> Self {
        let encoded = to_virtax_egress(&EgressPolicy::None);
        match encoded.egress {
            Some(egress::Egress::Everything(false)) => Self::EverythingFalseDenyAll,
            Some(egress::Egress::Everything(true)) => Self::EverythingTrueAllowAll,
            Some(egress::Egress::Rules(r)) if r.rules.is_empty() => Self::EmptyRulesFailOpen,
            Some(egress::Egress::Rules(_)) => Self::ExplicitRules,
            None => Self::EmptyRulesFailOpen,
        }
    }
}

/// Virtax `v0.1.20` control-plane machine RPC verified by the independent Raft oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VirtaxRpc {
    Create,
    Start,
    Stop,
    Remove,
    Hibernate,
    Wake,
}

/// Independent Virtax `v0.1.20` Raft refusal modeled after upstream `cluster/src/apply.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtaxOracleError {
    MachineAlreadyExists,
    MachineNotFound,
    Unsettled {
        phase: VirtaxPhase,
        wanted: VirtaxPhase,
    },
    WrongPhase {
        expected: &'static str,
        actual: VirtaxPhase,
    },
}

/// Returns `true` iff a Virtax machine exists and has settled (`phase == wanted`).
#[inline]
pub const fn virtax_raft_settled(phase: VirtaxPhase, wanted: VirtaxPhase) -> bool {
    !matches!(phase, VirtaxPhase::Absent) && (phase as u8) == (wanted as u8)
}

/// Independent Virtax `v0.1.20` Raft state-transition oracle (`cluster/src/apply.rs`).
///
/// Validates preconditions (`settled()`, `Create`, `Start`, `Stop`, `Remove`, `Hibernate`, `Wake`)
/// and returns the exact authoritative `(next_phase, next_wanted)` pair on success.
pub const fn validate_virtax_rpc(
    phase: VirtaxPhase,
    wanted: VirtaxPhase,
    rpc: VirtaxRpc,
) -> Result<(VirtaxPhase, VirtaxPhase), VirtaxOracleError> {
    match rpc {
        VirtaxRpc::Create => {
            if !matches!(phase, VirtaxPhase::Absent) || !matches!(wanted, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineAlreadyExists);
            }
            // Upstream `apply.rs`: `Machine.Create` places a VM with `phase=Stopped, wanted=Running`.
            Ok((VirtaxPhase::Stopped, VirtaxPhase::Running))
        }
        VirtaxRpc::Start => {
            if matches!(phase, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineNotFound);
            }
            if !virtax_raft_settled(phase, wanted) {
                return Err(VirtaxOracleError::Unsettled { phase, wanted });
            }
            if !matches!(wanted, VirtaxPhase::Stopped) {
                return Err(VirtaxOracleError::WrongPhase {
                    expected: "Stopped",
                    actual: wanted,
                });
            }
            Ok((VirtaxPhase::Stopped, VirtaxPhase::Running))
        }
        VirtaxRpc::Stop => {
            if matches!(phase, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineNotFound);
            }
            Ok((phase, VirtaxPhase::Stopped))
        }
        VirtaxRpc::Remove => {
            if matches!(phase, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineNotFound);
            }
            if !virtax_raft_settled(phase, wanted) {
                return Err(VirtaxOracleError::Unsettled { phase, wanted });
            }
            if !matches!(wanted, VirtaxPhase::Stopped | VirtaxPhase::Hibernated) {
                return Err(VirtaxOracleError::WrongPhase {
                    expected: "Stopped|Hibernated",
                    actual: wanted,
                });
            }
            Ok((VirtaxPhase::Absent, VirtaxPhase::Absent))
        }
        VirtaxRpc::Hibernate => {
            if matches!(phase, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineNotFound);
            }
            if !virtax_raft_settled(phase, wanted) {
                return Err(VirtaxOracleError::Unsettled { phase, wanted });
            }
            if !matches!(wanted, VirtaxPhase::Running) {
                return Err(VirtaxOracleError::WrongPhase {
                    expected: "Running",
                    actual: wanted,
                });
            }
            Ok((phase, VirtaxPhase::Hibernated))
        }
        VirtaxRpc::Wake => {
            if matches!(phase, VirtaxPhase::Absent) {
                return Err(VirtaxOracleError::MachineNotFound);
            }
            if !virtax_raft_settled(phase, wanted) {
                return Err(VirtaxOracleError::Unsettled { phase, wanted });
            }
            if !matches!(wanted, VirtaxPhase::Hibernated) {
                return Err(VirtaxOracleError::WrongPhase {
                    expected: "Hibernated",
                    actual: wanted,
                });
            }
            Ok((phase, VirtaxPhase::Running))
        }
    }
}

// Bitfield layout inside `CompactState(u64)` (44 bits used, 20 bits spare; zero synthetic flags or padding):
//   0..3    phase[0]           (3 bits: ReplicaPhase 0..=5)
//   3..6    phase[1]           (3 bits: ReplicaPhase 0..=5)
//   6..8    in_flight[0]       (2 bits: 0..=3)
//   8..10   in_flight[1]       (2 bits: 0..=3)
//   10..12  active_ws[0]       (2 bits: 0..=3)
//   12..14  active_ws[1]       (2 bits: 0..=3)
//   14..16  acquiring          (2 bits: bit0=v1, bit1=v2; 2-step SeqCst Dekker try_acquire_stream)
//   16..18  ws_promoting       (2 bits: bit0=v1, bit1=v2; 2-step StreamGuard->WsGuard promotion)
//   18..20  drain_timed_out    (2 bits: bit0=v1, bit1=v2; DrainOutcome::TimedOut)
//   20..22  routing_target     (2 bits: RoutingTarget 0..=3)
//   22..24  wal_target         (2 bits: RoutingTarget 0..=3)
//   24..26  stale_reader       (2 bits: StaleReader 0..=2)
//   26..28  hold_gate_held     (2 bits: 0..=3)
//   28      wake_latch         (1 bit: HoldGate wake_in_flight AtomicBool)
//   29      wake_queued        (1 bit: in-memory wake_tx signal queued for orchestrator)
//   30..32  wake_rpcs_active   (2 bits: 0..=3)
//   32..34  vx_phase[0]        (2 bits: VirtaxPhase 0..=3)
//   34..36  vx_wanted[0]       (2 bits: VirtaxPhase 0..=3)
//   36..38  vx_phase[1]        (2 bits: VirtaxPhase 0..=3)
//   38..40  vx_wanted[1]       (2 bits: VirtaxPhase 0..=3)
//   40      sluiced_alive      (1 bit)
//   41..44  point_state        (3 bits: PointState 0..=4)

const SHIFT_PHASE_V1: u32 = 0;
const SHIFT_PHASE_V2: u32 = 3;
const SHIFT_IN_FLIGHT_V1: u32 = 6;
const SHIFT_IN_FLIGHT_V2: u32 = 8;
const SHIFT_ACTIVE_WS_V1: u32 = 10;
const SHIFT_ACTIVE_WS_V2: u32 = 12;
const SHIFT_ACQUIRING: u32 = 14;
const SHIFT_WS_PROMOTING: u32 = 16;
const SHIFT_DRAIN_TIMED_OUT: u32 = 18;
const SHIFT_ROUTING_TARGET: u32 = 20;
const SHIFT_WAL_TARGET: u32 = 22;
const SHIFT_STALE_READER: u32 = 24;
const SHIFT_HOLD_GATE_HELD: u32 = 26;
const SHIFT_WAKE_LATCH: u32 = 28;
const SHIFT_WAKE_QUEUED: u32 = 29;
const SHIFT_WAKE_RPCS_ACTIVE: u32 = 30;
const SHIFT_VX_PHASE_V1: u32 = 32;
const SHIFT_VX_WANTED_V1: u32 = 34;
const SHIFT_VX_PHASE_V2: u32 = 36;
const SHIFT_VX_WANTED_V2: u32 = 38;
const SHIFT_SLUICED_ALIVE: u32 = 40;
const SHIFT_POINT_STATE: u32 = 41;

pub const COMPACT_STATE_USED_BITS: u32 = 44;
pub const COMPACT_STATE_SPARE_BITS: u32 = 64 - COMPACT_STATE_USED_BITS;

/// Descriptor for one packed bitfield in `CompactState`, used by automated anti-padding proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateFieldSpec {
    pub name: &'static str,
    pub shift: u32,
    pub width: u32,
}

impl StateFieldSpec {
    #[inline]
    pub const fn mask(self) -> u64 {
        ((1u64 << self.width) - 1) << self.shift
    }
}

/// Complete non-overlapping inventory of all 25 bitfields covering all 44 used bits of `CompactState`.
pub const ALL_STATE_FIELDS: [StateFieldSpec; 25] = [
    StateFieldSpec { name: "phase_v1", shift: SHIFT_PHASE_V1, width: 3 },
    StateFieldSpec { name: "phase_v2", shift: SHIFT_PHASE_V2, width: 3 },
    StateFieldSpec { name: "in_flight_v1", shift: SHIFT_IN_FLIGHT_V1, width: 2 },
    StateFieldSpec { name: "in_flight_v2", shift: SHIFT_IN_FLIGHT_V2, width: 2 },
    StateFieldSpec { name: "active_ws_v1", shift: SHIFT_ACTIVE_WS_V1, width: 2 },
    StateFieldSpec { name: "active_ws_v2", shift: SHIFT_ACTIVE_WS_V2, width: 2 },
    StateFieldSpec { name: "acquiring_v1", shift: SHIFT_ACQUIRING, width: 1 },
    StateFieldSpec { name: "acquiring_v2", shift: SHIFT_ACQUIRING + 1, width: 1 },
    StateFieldSpec { name: "ws_promoting_v1", shift: SHIFT_WS_PROMOTING, width: 1 },
    StateFieldSpec { name: "ws_promoting_v2", shift: SHIFT_WS_PROMOTING + 1, width: 1 },
    StateFieldSpec { name: "drain_timed_out_v1", shift: SHIFT_DRAIN_TIMED_OUT, width: 1 },
    StateFieldSpec { name: "drain_timed_out_v2", shift: SHIFT_DRAIN_TIMED_OUT + 1, width: 1 },
    StateFieldSpec { name: "routing_target", shift: SHIFT_ROUTING_TARGET, width: 2 },
    StateFieldSpec { name: "wal_target", shift: SHIFT_WAL_TARGET, width: 2 },
    StateFieldSpec { name: "stale_reader", shift: SHIFT_STALE_READER, width: 2 },
    StateFieldSpec { name: "hold_gate_held", shift: SHIFT_HOLD_GATE_HELD, width: 2 },
    StateFieldSpec { name: "wake_latch", shift: SHIFT_WAKE_LATCH, width: 1 },
    StateFieldSpec { name: "wake_queued", shift: SHIFT_WAKE_QUEUED, width: 1 },
    StateFieldSpec { name: "wake_rpcs_active", shift: SHIFT_WAKE_RPCS_ACTIVE, width: 2 },
    StateFieldSpec { name: "vx_phase_v1", shift: SHIFT_VX_PHASE_V1, width: 2 },
    StateFieldSpec { name: "vx_wanted_v1", shift: SHIFT_VX_WANTED_V1, width: 2 },
    StateFieldSpec { name: "vx_phase_v2", shift: SHIFT_VX_PHASE_V2, width: 2 },
    StateFieldSpec { name: "vx_wanted_v2", shift: SHIFT_VX_WANTED_V2, width: 2 },
    StateFieldSpec { name: "sluiced_alive", shift: SHIFT_SLUICED_ALIVE, width: 1 },
    StateFieldSpec { name: "point_state", shift: SHIFT_POINT_STATE, width: 3 },
];

// Compile-time bitfield layout verification: zero overlaps, zero gaps, exact 44/64 bits.
const _: () = {
    let mut union_mask = 0u64;
    let mut total_width = 0u32;
    let mut idx = 0usize;
    while idx < ALL_STATE_FIELDS.len() {
        let f = ALL_STATE_FIELDS[idx];
        let m = f.mask();
        assert!((union_mask & m) == 0);
        union_mask |= m;
        total_width += f.width;
        idx += 1;
    }
    assert!(total_width == COMPACT_STATE_USED_BITS);
    assert!(union_mask == (1u64 << COMPACT_STATE_USED_BITS) - 1);
    assert!(COMPACT_STATE_USED_BITS == 44);
    assert!(COMPACT_STATE_SPARE_BITS == 20);
};

/// Canonical 64-bit packed state encoding the Sluice + Virtax + SQLite WAL model.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CompactState(pub u64);

impl CompactState {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Initial settled healthy cluster state: `v1` Healthy/Running, `v2` Absent, `V1Only`.
    pub const fn initial() -> Self {
        let mut s = Self(0);
        s = s.with_phase(0, ReplicaPhase::Healthy);
        s = s.with_phase(1, ReplicaPhase::Quiesced);
        s = s.with_routing_target(RoutingTarget::V1Only);
        s = s.with_wal_target(RoutingTarget::V1Only);
        s = s.with_stale_reader(StaleReader::None);
        s = s.with_vx_phase(0, VirtaxPhase::Running);
        s = s.with_vx_wanted(0, VirtaxPhase::Running);
        s = s.with_vx_phase(1, VirtaxPhase::Absent);
        s = s.with_vx_wanted(1, VirtaxPhase::Absent);
        s = s.with_sluiced_alive(true);
        s = s.with_point_state(PointState::None);
        s
    }

    #[inline]
    const fn get_bits(self, shift: u32, mask: u64) -> u8 {
        ((self.0 >> shift) & mask) as u8
    }

    #[inline]
    const fn set_bits(self, shift: u32, mask: u64, value: u8) -> Self {
        let cleared = self.0 & !(mask << shift);
        Self(cleared | (((value as u64) & mask) << shift))
    }

    #[inline]
    pub const fn phase(self, r: usize) -> ReplicaPhase {
        let shift = if r == 0 { SHIFT_PHASE_V1 } else { SHIFT_PHASE_V2 };
        replica_phase_from_bits(self.get_bits(shift, 0b111))
    }

    #[inline]
    pub const fn with_phase(self, r: usize, phase: ReplicaPhase) -> Self {
        let shift = if r == 0 { SHIFT_PHASE_V1 } else { SHIFT_PHASE_V2 };
        self.set_bits(shift, 0b111, phase.as_u8())
    }

    #[inline]
    pub const fn in_flight(self, r: usize) -> u8 {
        let shift = if r == 0 {
            SHIFT_IN_FLIGHT_V1
        } else {
            SHIFT_IN_FLIGHT_V2
        };
        self.get_bits(shift, 0b11)
    }

    #[inline]
    pub const fn with_in_flight(self, r: usize, count: u8) -> Self {
        let shift = if r == 0 {
            SHIFT_IN_FLIGHT_V1
        } else {
            SHIFT_IN_FLIGHT_V2
        };
        self.set_bits(shift, 0b11, count)
    }

    #[inline]
    pub const fn active_ws(self, r: usize) -> u8 {
        let shift = if r == 0 {
            SHIFT_ACTIVE_WS_V1
        } else {
            SHIFT_ACTIVE_WS_V2
        };
        self.get_bits(shift, 0b11)
    }

    #[inline]
    pub const fn with_active_ws(self, r: usize, count: u8) -> Self {
        let shift = if r == 0 {
            SHIFT_ACTIVE_WS_V1
        } else {
            SHIFT_ACTIVE_WS_V2
        };
        self.set_bits(shift, 0b11, count)
    }

    #[inline]
    pub const fn acquiring(self, r: usize) -> bool {
        (self.get_bits(SHIFT_ACQUIRING, 0b11) & (1 << r)) != 0
    }

    #[inline]
    pub const fn with_acquiring(self, r: usize, acquiring: bool) -> Self {
        let mut mask = self.get_bits(SHIFT_ACQUIRING, 0b11);
        if acquiring {
            mask |= 1 << r;
        } else {
            mask &= !(1 << r);
        }
        self.set_bits(SHIFT_ACQUIRING, 0b11, mask)
    }

    /// Number of committed `StreamGuard`s (excluding any speculative Dekker `fetch_add` slot).
    #[inline]
    pub const fn committed_in_flight(self, r: usize) -> u8 {
        let inf = self.in_flight(r);
        let spec = self.acquiring(r) as u8;
        inf.saturating_sub(spec)
    }

    #[inline]
    pub const fn total_active(self, r: usize) -> u8 {
        self.in_flight(r) + self.active_ws(r)
    }

    #[inline]
    pub const fn ws_promoting(self, r: usize) -> bool {
        (self.get_bits(SHIFT_WS_PROMOTING, 0b11) & (1 << r)) != 0
    }

    #[inline]
    pub const fn with_ws_promoting(self, r: usize, promoting: bool) -> Self {
        let mut mask = self.get_bits(SHIFT_WS_PROMOTING, 0b11);
        if promoting {
            mask |= 1 << r;
        } else {
            mask &= !(1 << r);
        }
        self.set_bits(SHIFT_WS_PROMOTING, 0b11, mask)
    }

    #[inline]
    pub const fn drain_timed_out(self, r: usize) -> bool {
        (self.get_bits(SHIFT_DRAIN_TIMED_OUT, 0b11) & (1 << r)) != 0
    }

    #[inline]
    pub const fn with_drain_timed_out(self, r: usize, timed_out: bool) -> Self {
        let mut mask = self.get_bits(SHIFT_DRAIN_TIMED_OUT, 0b11);
        if timed_out {
            mask |= 1 << r;
        } else {
            mask &= !(1 << r);
        }
        self.set_bits(SHIFT_DRAIN_TIMED_OUT, 0b11, mask)
    }

    #[inline]
    pub const fn routing_target(self) -> RoutingTarget {
        RoutingTarget::from_bits(self.get_bits(SHIFT_ROUTING_TARGET, 0b11))
    }

    #[inline]
    pub const fn with_routing_target(self, target: RoutingTarget) -> Self {
        self.set_bits(SHIFT_ROUTING_TARGET, 0b11, target as u8)
    }

    #[inline]
    pub const fn wal_target(self) -> RoutingTarget {
        RoutingTarget::from_bits(self.get_bits(SHIFT_WAL_TARGET, 0b11))
    }

    #[inline]
    pub const fn with_wal_target(self, target: RoutingTarget) -> Self {
        self.set_bits(SHIFT_WAL_TARGET, 0b11, target as u8)
    }

    #[inline]
    pub const fn stale_reader(self) -> StaleReader {
        StaleReader::from_bits(self.get_bits(SHIFT_STALE_READER, 0b11))
    }

    #[inline]
    pub const fn with_stale_reader(self, reader: StaleReader) -> Self {
        self.set_bits(SHIFT_STALE_READER, 0b11, reader as u8)
    }

    #[inline]
    pub const fn hold_gate_held(self) -> u8 {
        self.get_bits(SHIFT_HOLD_GATE_HELD, 0b11)
    }

    #[inline]
    pub const fn with_hold_gate_held(self, held: u8) -> Self {
        self.set_bits(SHIFT_HOLD_GATE_HELD, 0b11, held)
    }

    #[inline]
    pub const fn wake_latch(self) -> bool {
        self.get_bits(SHIFT_WAKE_LATCH, 0b1) != 0
    }

    #[inline]
    pub const fn with_wake_latch(self, latched: bool) -> Self {
        self.set_bits(SHIFT_WAKE_LATCH, 0b1, latched as u8)
    }

    #[inline]
    pub const fn wake_queued(self) -> bool {
        self.get_bits(SHIFT_WAKE_QUEUED, 0b1) != 0
    }

    #[inline]
    pub const fn with_wake_queued(self, queued: bool) -> Self {
        self.set_bits(SHIFT_WAKE_QUEUED, 0b1, queued as u8)
    }

    #[inline]
    pub const fn wake_rpcs_active(self) -> u8 {
        self.get_bits(SHIFT_WAKE_RPCS_ACTIVE, 0b11)
    }

    #[inline]
    pub const fn with_wake_rpcs_active(self, count: u8) -> Self {
        self.set_bits(SHIFT_WAKE_RPCS_ACTIVE, 0b11, count)
    }

    #[inline]
    pub const fn vx_phase(self, r: usize) -> VirtaxPhase {
        let shift = if r == 0 {
            SHIFT_VX_PHASE_V1
        } else {
            SHIFT_VX_PHASE_V2
        };
        VirtaxPhase::from_bits(self.get_bits(shift, 0b11))
    }

    #[inline]
    pub const fn with_vx_phase(self, r: usize, phase: VirtaxPhase) -> Self {
        let shift = if r == 0 {
            SHIFT_VX_PHASE_V1
        } else {
            SHIFT_VX_PHASE_V2
        };
        self.set_bits(shift, 0b11, phase as u8)
    }

    #[inline]
    pub const fn vx_wanted(self, r: usize) -> VirtaxPhase {
        let shift = if r == 0 {
            SHIFT_VX_WANTED_V1
        } else {
            SHIFT_VX_WANTED_V2
        };
        VirtaxPhase::from_bits(self.get_bits(shift, 0b11))
    }

    #[inline]
    pub const fn with_vx_wanted(self, r: usize, wanted: VirtaxPhase) -> Self {
        let shift = if r == 0 {
            SHIFT_VX_WANTED_V1
        } else {
            SHIFT_VX_WANTED_V2
        };
        self.set_bits(shift, 0b11, wanted as u8)
    }

    #[inline]
    pub const fn vx_settled(self, r: usize) -> bool {
        self.vx_phase(r) as u8 == self.vx_wanted(r) as u8
    }

    #[inline]
    pub const fn sluiced_alive(self) -> bool {
        self.get_bits(SHIFT_SLUICED_ALIVE, 0b1) != 0
    }

    #[inline]
    pub const fn with_sluiced_alive(self, alive: bool) -> Self {
        self.set_bits(SHIFT_SLUICED_ALIVE, 0b1, alive as u8)
    }

    #[inline]
    pub const fn point_state(self) -> PointState {
        PointState::from_bits(self.get_bits(SHIFT_POINT_STATE, 0b111))
    }

    #[inline]
    pub const fn with_point_state(self, state: PointState) -> Self {
        self.set_bits(SHIFT_POINT_STATE, 0b111, state as u8)
    }

    /// Derived storage-pool utilization percentage enforced by `PoolBudgetGuard` (`<= 75%`).
    ///
    /// Couples active VM disks (`25%` each) and retained Point layers (`25%`) without introducing
    /// inert or artificial state-space dimensions.
    #[inline]
    pub const fn pool_utilization_pct(self) -> u8 {
        let mut pct: u8 = 0;
        if !matches!(self.vx_phase(0), VirtaxPhase::Absent) {
            pct += 25;
        }
        if !matches!(self.vx_phase(1), VirtaxPhase::Absent) {
            pct += 25;
        }
        if !matches!(self.point_state(), PointState::None) {
            pct += 25;
        }
        pct
    }

    /// Decodes the compact 64-bit state into a human- and JSON-readable snapshot.
    pub const fn decode(self) -> DecodedState {
        DecodedState {
            replica_phase: [self.phase(0), self.phase(1)],
            in_flight: [self.in_flight(0), self.in_flight(1)],
            active_ws: [self.active_ws(0), self.active_ws(1)],
            acquiring: [self.acquiring(0), self.acquiring(1)],
            ws_promoting: [self.ws_promoting(0), self.ws_promoting(1)],
            drain_timed_out: [self.drain_timed_out(0), self.drain_timed_out(1)],
            routing_target: self.routing_target(),
            wal_target: self.wal_target(),
            stale_reader: self.stale_reader(),
            hold_gate_held: self.hold_gate_held(),
            wake_in_flight: self.wake_latch(),
            wake_queued: self.wake_queued(),
            wake_rpcs_active: self.wake_rpcs_active(),
            virtax_phase: [self.vx_phase(0), self.vx_phase(1)],
            virtax_wanted: [self.vx_wanted(0), self.vx_wanted(1)],
            sluiced_alive: self.sluiced_alive(),
            point_state: self.point_state(),
        }
    }

    /// Returns `true` iff this state is a strictly settled healthy or scaled-to-zero goal state
    /// for dual backward-BFS liveness verification (`AG EF SettledGoal`).
    ///
    /// Rejects uncommitted WAL targets (`wal_target != routing_target`), in-progress Point
    /// captures/drills/GC (`Capturing | PinnedUndrilled | UnpinnedGc`), in-flight Dekker
    /// acquisitions, stale `ArcSwap` readers, and drain timeouts.
    #[inline]
    pub const fn is_settled_goal(self) -> bool {
        if !self.sluiced_alive()
            || self.wal_target() as u8 != self.routing_target() as u8
            || !matches!(self.stale_reader(), StaleReader::None)
            || self.hold_gate_held() != 0
            || self.wake_latch()
            || self.wake_queued()
            || self.wake_rpcs_active() != 0
            || self.acquiring(0)
            || self.acquiring(1)
            || self.ws_promoting(0)
            || self.ws_promoting(1)
            || self.drain_timed_out(0)
            || self.drain_timed_out(1)
        {
            return false;
        }
        if !matches!(
            self.point_state(),
            PointState::None | PointState::GoldenDrilled
        ) {
            return false;
        }
        if !self.vx_settled(0) || !self.vx_settled(1) {
            return false;
        }
        if self.total_active(0) != 0 || self.total_active(1) != 0 {
            return false;
        }
        let p0 = self.phase(0);
        let p1 = self.phase(1);
        if matches!(
            p0,
            ReplicaPhase::Warming | ReplicaPhase::Draining | ReplicaPhase::Faulted
        ) || matches!(
            p1,
            ReplicaPhase::Warming | ReplicaPhase::Draining | ReplicaPhase::Faulted
        ) {
            return false;
        }
        match self.routing_target() {
            RoutingTarget::V1Only => {
                matches!(p0, ReplicaPhase::Healthy)
                    && matches!(self.vx_phase(0), VirtaxPhase::Running)
            }
            RoutingTarget::V2Only => {
                matches!(p1, ReplicaPhase::Healthy)
                    && matches!(self.vx_phase(1), VirtaxPhase::Running)
            }
            RoutingTarget::NoneHeld => {
                replica_phase_is_inactive(p0)
                    && replica_phase_is_inactive(p1)
                    && (matches!(p0, ReplicaPhase::Hibernated)
                        || matches!(p1, ReplicaPhase::Hibernated)
                        || matches!(self.point_state(), PointState::GoldenDrilled))
            }
            RoutingTarget::CanarySplit => false,
        }
    }
}

impl fmt::Debug for CompactState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CompactState")
            .field(&self.decode())
            .finish()
    }
}

/// Human- and JSON-readable decoding of `CompactState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedState {
    pub replica_phase: [ReplicaPhase; 2],
    pub in_flight: [u8; 2],
    pub active_ws: [u8; 2],
    pub acquiring: [bool; 2],
    pub ws_promoting: [bool; 2],
    pub drain_timed_out: [bool; 2],
    pub routing_target: RoutingTarget,
    pub wal_target: RoutingTarget,
    pub stale_reader: StaleReader,
    pub hold_gate_held: u8,
    pub wake_in_flight: bool,
    pub wake_queued: bool,
    pub wake_rpcs_active: u8,
    pub virtax_phase: [VirtaxPhase; 2],
    pub virtax_wanted: [VirtaxPhase; 2],
    pub sluiced_alive: bool,
    pub point_state: PointState,
}

/// Formal safety, liveness, and protocol contract invariants verified structurally on every
/// reachable state and `(prev, action, next)` transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvariantId {
    /// INV-1: Zero `Machine.Stop` / `Machine.Hibernate` while `in_flight > 0 || active_ws > 0`.
    Inv1DrainFenceBeforeStopOrHibernate,
    /// INV-2: Zero request admissions to non-Healthy replicas and zero 0-healthy live cutover blackouts.
    Inv2NoNonHealthyAdmission,
    /// INV-3: Zero transient-zero drain leaks across HTTP->WS upgrade promotion.
    Inv3NoTransientZeroWsPromotion,
    /// INV-4: Zero duplicate concurrent `Machine.Wake` RPCs (`wake_in_flight` single-flight).
    Inv4SingleFlightWake,
    /// INV-5: Zero Virtax `v0.1.20` Raft `WrongPhase` RPCs, zero unpinned-omitted Point removals,
    /// and zero `FromPoint` wakes from undrilled Points.
    Inv5NoVirtaxWrongPhase,
    /// INV-6: Zero unbounded `HoldGate` queue growth (`held <= max_held_requests`).
    Inv6BoundedHoldGateQueue,
    /// INV-7: Zero leaked/active `StreamGuard` or `WsGuard` counters on inactive/terminal replicas.
    Inv7NoLeakedGuardsOnRecovery,
    /// INV-8: Dual liveness — Crash-Free AND Crash-Recovery backward-BFS reachability to settled goals.
    Inv8LivenessZeroDeadlocks,
    /// CTR-1: `EgressPolicy::None` encodes to Virtax `Egress::Everything(false)`, never `Rules([])` or `Everything(true)`.
    Ctr1ZeroEgressIsolation,
    /// CTR-2: `/dev/virtax-control` ABI v2 CoW accounting scales page counts by `* 4096`.
    Ctr2CowPageScale4096,
    /// CTR-3: SQLite WAL durably persists committed cutover revision before retiring old VMs across `SIGKILL`.
    Ctr3WalRevisionDurability,
}

impl InvariantId {
    pub const CORE_EIGHT: [Self; 8] = [
        Self::Inv1DrainFenceBeforeStopOrHibernate,
        Self::Inv2NoNonHealthyAdmission,
        Self::Inv3NoTransientZeroWsPromotion,
        Self::Inv4SingleFlightWake,
        Self::Inv5NoVirtaxWrongPhase,
        Self::Inv6BoundedHoldGateQueue,
        Self::Inv7NoLeakedGuardsOnRecovery,
        Self::Inv8LivenessZeroDeadlocks,
    ];

    pub const PROTOCOL_CONTRACTS: [Self; 3] = [
        Self::Ctr1ZeroEgressIsolation,
        Self::Ctr2CowPageScale4096,
        Self::Ctr3WalRevisionDurability,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Inv1DrainFenceBeforeStopOrHibernate => "INV-1",
            Self::Inv2NoNonHealthyAdmission => "INV-2",
            Self::Inv3NoTransientZeroWsPromotion => "INV-3",
            Self::Inv4SingleFlightWake => "INV-4",
            Self::Inv5NoVirtaxWrongPhase => "INV-5",
            Self::Inv6BoundedHoldGateQueue => "INV-6",
            Self::Inv7NoLeakedGuardsOnRecovery => "INV-7",
            Self::Inv8LivenessZeroDeadlocks => "INV-8",
            Self::Ctr1ZeroEgressIsolation => "CTR-1",
            Self::Ctr2CowPageScale4096 => "CTR-2",
            Self::Ctr3WalRevisionDurability => "CTR-3",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Inv1DrainFenceBeforeStopOrHibernate => "drain_fence_before_stop_or_hibernate",
            Self::Inv2NoNonHealthyAdmission => "no_non_healthy_admission_or_blackout",
            Self::Inv3NoTransientZeroWsPromotion => "no_transient_zero_ws_promotion",
            Self::Inv4SingleFlightWake => "single_flight_machine_wake",
            Self::Inv5NoVirtaxWrongPhase => "no_virtax_wrong_phase_or_point_violation",
            Self::Inv6BoundedHoldGateQueue => "bounded_hold_gate_queue",
            Self::Inv7NoLeakedGuardsOnRecovery => "no_active_guards_on_inactive_replica",
            Self::Inv8LivenessZeroDeadlocks => "dual_liveness_zero_deadlocks",
            Self::Ctr1ZeroEgressIsolation => "zero_egress_everything_false",
            Self::Ctr2CowPageScale4096 => "cow_abi_page_scale_4096",
            Self::Ctr3WalRevisionDurability => "sqlite_wal_revision_durability",
        }
    }

    pub const fn category(self) -> &'static str {
        match self {
            Self::Inv8LivenessZeroDeadlocks => "liveness",
            Self::Ctr1ZeroEgressIsolation
            | Self::Ctr2CowPageScale4096
            | Self::Ctr3WalRevisionDurability => "contract",
            _ => "safety",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Inv1DrainFenceBeforeStopOrHibernate => {
                "Zero Machine.Stop or Machine.Hibernate while in_flight > 0 || active_ws > 0"
            }
            Self::Inv2NoNonHealthyAdmission => {
                "Zero StreamGuard admissions to non-Healthy replicas and zero 0-healthy live cutover blackouts"
            }
            Self::Inv3NoTransientZeroWsPromotion => {
                "Zero transient-zero drain leaks across HTTP->WS StreamGuard->WsGuard promotion"
            }
            Self::Inv4SingleFlightWake => {
                "Zero duplicate concurrent Machine.Wake RPCs even under client cancellation"
            }
            Self::Inv5NoVirtaxWrongPhase => {
                "Independent Virtax v0.1.20 Raft oracle passes on every RPC; Point Unpin precedes Remove; FromPoint requires GoldenDrilled"
            }
            Self::Inv6BoundedHoldGateQueue => {
                "Zero unbounded HoldGate queue growth (held <= max_held_requests)"
            }
            Self::Inv7NoLeakedGuardsOnRecovery => {
                "Zero committed StreamGuard or WsGuard counts on Quiesced, Hibernated, or Faulted replicas"
            }
            Self::Inv8LivenessZeroDeadlocks => {
                "Dual backward-BFS liveness: both crash-free normal execution and crash-recovery graphs reach settled goals from every state"
            }
            Self::Ctr1ZeroEgressIsolation => {
                "Production to_virtax_egress(&EgressPolicy::None) encodes to Virtax Egress::Everything(false), never empty Rules([]) or Everything(true)"
            }
            Self::Ctr2CowPageScale4096 => {
                "Production build_cow_snapshot() scales /dev/virtax-control ABI v2 page counts by * 4096 bytes"
            }
            Self::Ctr3WalRevisionDurability => {
                "SQLite WAL durably commits cutover target before tearing down old replicas across SIGKILL + restart"
            }
        }
    }
}

/// Every concrete single-bug mutation in the 24-mutant structural verification suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MutantId {
    M01RemoveStopDrainFence,
    M02RemoveHibernateDrainFence,
    M03AllowDrainingAdmission,
    M04AllowQuiescedOrHibernatedAdmission,
    M05CutoverMarkDrainingBeforeArcSwap,
    M06TransientZeroWsPromotion,
    M07DrainIgnoresActiveWs,
    M08ResetWakeInFlightOnClientDrop,
    M09MissingWakeSingleFlightLatch,
    M10CallStartAfterCreate,
    M11OmitSettledBeforeRemove,
    M12OmitSettledBeforeHibernate,
    M13WakeNonHibernatedMachine,
    M14MissingHoldGateCap,
    M15LeakStreamGuardOnRelease,
    M16LeakWsGuardOnWsClose,
    M17DeadlockMissingSigkillReconcile,
    M18EgressNoneEncodesEmptyRules,
    M19SkipCowPageScale4096,
    M20LoseWalRevisionOnSigkill,
    M21QuiesceOnDrainTimeout,
    M22RemovePinnedPointWithoutUnpin,
    M23WakeFromUndrilledPoint,
    M24NotifyWakeFailedKeepsLatch,
}

/// Actions labeling directed transitions in the state-space graph and BFS counterexamples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Initial,
    LoadSnapshot(u8),
    BeginTryAcquire(u8),
    CommitAcquireStream(u8),
    RollbackAcquireStream(u8),
    ReleaseStream(u8),
    StartWsUpgrade(u8),
    FinishWsUpgrade(u8),
    CloseWs(u8),
    HoldGateArrive,
    HoldGateClientCancel,
    DispatchWakeRpc(u8),
    DispatchFromPointWake {
        replica: u8,
        egress: VirtaxEgressEncoding,
    },
    NotifyWakeFailed,
    WakeRpcFailed(u8),
    HoldGateRelease,
    CreateMachineOci {
        replica: u8,
        egress: VirtaxEgressEncoding,
    },
    CreateMachineFromPoint {
        replica: u8,
        egress: VirtaxEgressEncoding,
    },
    StartMachine(u8),
    VirtaxSettle(u8),
    BeaconPromoteHealthy(u8),
    ReplicaStartupFault(u8),
    CommitWalTarget,
    StartCanarySplit,
    AutoRollbackCanary,
    AtomicCutover(u8),
    DrainTimeout(u8),
    AbortHibernateAfterDrainTimeout(u8),
    FinishDrain(u8),
    StopMachine(u8),
    RemoveMachine(u8),
    BeginHibernateService,
    HibernateMachine(u8),
    CapturePointStart {
        sample_pages: u64,
        reported_held_bytes: u64,
    },
    PointReadyAndPin,
    PointDrillPromoteGolden,
    PointUnpin,
    PointRemove,
    SigkillSluiced,
    RestartSluiced,
}

impl Action {
    pub fn label(self) -> String {
        match self {
            Self::Initial => "Initial".to_owned(),
            Self::LoadSnapshot(r) => format!("LoadSnapshot(v{})", r + 1),
            Self::BeginTryAcquire(r) => format!("BeginTryAcquire(v{})", r + 1),
            Self::CommitAcquireStream(r) => format!("CommitAcquireStream(v{})", r + 1),
            Self::RollbackAcquireStream(r) => format!("RollbackAcquireStream(v{})", r + 1),
            Self::ReleaseStream(r) => format!("ReleaseStream(v{})", r + 1),
            Self::StartWsUpgrade(r) => format!("StartWsUpgrade(v{})", r + 1),
            Self::FinishWsUpgrade(r) => format!("FinishWsUpgrade(v{})", r + 1),
            Self::CloseWs(r) => format!("CloseWs(v{})", r + 1),
            Self::HoldGateArrive => "HoldGateArrive".to_owned(),
            Self::HoldGateClientCancel => "HoldGateClientCancel".to_owned(),
            Self::DispatchWakeRpc(r) => format!("Machine.Wake(v{})", r + 1),
            Self::DispatchFromPointWake { replica, .. } => {
                format!("Machine.CreateFromPointWake(v{})", replica + 1)
            }
            Self::NotifyWakeFailed => "HoldGate.NotifyWakeFailed".to_owned(),
            Self::WakeRpcFailed(r) => format!("WakeRpcFailed(v{})", r + 1),
            Self::HoldGateRelease => "HoldGateRelease".to_owned(),
            Self::CreateMachineOci { replica, .. } => format!("Machine.CreateOci(v{})", replica + 1),
            Self::CreateMachineFromPoint { replica, .. } => {
                format!("Machine.CreateFromPoint(v{})", replica + 1)
            }
            Self::StartMachine(r) => format!("Machine.Start(v{})", r + 1),
            Self::VirtaxSettle(r) => format!("VirtaxSettle(v{})", r + 1),
            Self::BeaconPromoteHealthy(r) => format!("BeaconPromoteHealthy(v{})", r + 1),
            Self::ReplicaStartupFault(r) => format!("ReplicaStartupFault(v{})", r + 1),
            Self::CommitWalTarget => "CommitWalTarget".to_owned(),
            Self::StartCanarySplit => "StartCanarySplit".to_owned(),
            Self::AutoRollbackCanary => "AutoRollbackCanary".to_owned(),
            Self::AtomicCutover(r) => format!("AtomicCutover(->v{})", r + 1),
            Self::DrainTimeout(r) => format!("DrainOutcome::TimedOut(v{})", r + 1),
            Self::AbortHibernateAfterDrainTimeout(r) => {
                format!("AbortHibernateAfterDrainTimeout(v{})", r + 1)
            }
            Self::FinishDrain(r) => format!("FinishDrain(v{})", r + 1),
            Self::StopMachine(r) => format!("Machine.Stop(v{})", r + 1),
            Self::RemoveMachine(r) => format!("Machine.Remove(v{})", r + 1),
            Self::BeginHibernateService => "BeginHibernateService".to_owned(),
            Self::HibernateMachine(r) => format!("Machine.Hibernate(v{})", r + 1),
            Self::CapturePointStart { .. } => "CapturePointStart".to_owned(),
            Self::PointReadyAndPin => "PointReadyAndPin".to_owned(),
            Self::PointDrillPromoteGolden => "PointDrillPromoteGolden".to_owned(),
            Self::PointUnpin => "PointUnpin".to_owned(),
            Self::PointRemove => "PointRemove".to_owned(),
            Self::SigkillSluiced => "SigkillSluiced".to_owned(),
            Self::RestartSluiced => "RestartSluiced".to_owned(),
        }
    }

    /// Canonical variant name without decorative payloads, used for replay coverage and anti-padding audits.
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Initial => "Initial",
            Self::LoadSnapshot(_) => "LoadSnapshot",
            Self::BeginTryAcquire(_) => "BeginTryAcquire",
            Self::CommitAcquireStream(_) => "CommitAcquireStream",
            Self::RollbackAcquireStream(_) => "RollbackAcquireStream",
            Self::ReleaseStream(_) => "ReleaseStream",
            Self::StartWsUpgrade(_) => "StartWsUpgrade",
            Self::FinishWsUpgrade(_) => "FinishWsUpgrade",
            Self::CloseWs(_) => "CloseWs",
            Self::HoldGateArrive => "HoldGateArrive",
            Self::HoldGateClientCancel => "HoldGateClientCancel",
            Self::DispatchWakeRpc(_) => "DispatchWakeRpc",
            Self::DispatchFromPointWake { .. } => "DispatchFromPointWake",
            Self::NotifyWakeFailed => "NotifyWakeFailed",
            Self::WakeRpcFailed(_) => "WakeRpcFailed",
            Self::HoldGateRelease => "HoldGateRelease",
            Self::CreateMachineOci { .. } => "CreateMachineOci",
            Self::CreateMachineFromPoint { .. } => "CreateMachineFromPoint",
            Self::StartMachine(_) => "StartMachine",
            Self::VirtaxSettle(_) => "VirtaxSettle",
            Self::BeaconPromoteHealthy(_) => "BeaconPromoteHealthy",
            Self::ReplicaStartupFault(_) => "ReplicaStartupFault",
            Self::CommitWalTarget => "CommitWalTarget",
            Self::StartCanarySplit => "StartCanarySplit",
            Self::AutoRollbackCanary => "AutoRollbackCanary",
            Self::AtomicCutover(_) => "AtomicCutover",
            Self::DrainTimeout(_) => "DrainTimeout",
            Self::AbortHibernateAfterDrainTimeout(_) => "AbortHibernateAfterDrainTimeout",
            Self::FinishDrain(_) => "FinishDrain",
            Self::StopMachine(_) => "StopMachine",
            Self::RemoveMachine(_) => "RemoveMachine",
            Self::BeginHibernateService => "BeginHibernateService",
            Self::HibernateMachine(_) => "HibernateMachine",
            Self::CapturePointStart { .. } => "CapturePointStart",
            Self::PointReadyAndPin => "PointReadyAndPin",
            Self::PointDrillPromoteGolden => "PointDrillPromoteGolden",
            Self::PointUnpin => "PointUnpin",
            Self::PointRemove => "PointRemove",
            Self::SigkillSluiced => "SigkillSluiced",
            Self::RestartSluiced => "RestartSluiced",
        }
    }

    /// Target replica index (`Some(0)` or `Some(1)`) when this action addresses a specific replica.
    pub const fn target_replica(self) -> Option<u8> {
        match self {
            Self::LoadSnapshot(r)
            | Self::BeginTryAcquire(r)
            | Self::CommitAcquireStream(r)
            | Self::RollbackAcquireStream(r)
            | Self::ReleaseStream(r)
            | Self::StartWsUpgrade(r)
            | Self::FinishWsUpgrade(r)
            | Self::CloseWs(r)
            | Self::DispatchWakeRpc(r)
            | Self::DispatchFromPointWake { replica: r, .. }
            | Self::WakeRpcFailed(r)
            | Self::CreateMachineOci { replica: r, .. }
            | Self::CreateMachineFromPoint { replica: r, .. }
            | Self::StartMachine(r)
            | Self::VirtaxSettle(r)
            | Self::BeaconPromoteHealthy(r)
            | Self::ReplicaStartupFault(r)
            | Self::AtomicCutover(r)
            | Self::DrainTimeout(r)
            | Self::AbortHibernateAfterDrainTimeout(r)
            | Self::FinishDrain(r)
            | Self::StopMachine(r)
            | Self::RemoveMachine(r)
            | Self::HibernateMachine(r) => Some(r),
            _ => None,
        }
    }

    /// Returns `true` iff this action represents an external `SIGKILL` daemon crash.
    #[inline]
    pub const fn is_sigkill(self) -> bool {
        matches!(self, Self::SigkillSluiced)
    }
}

/// Evaluates all transition-structural invariants on `(prev, action, next)`.
///
/// Strictly free of synthetic fault flags and mutant gates: every check inspects
/// only `(prev, action, next)` and the independent Virtax `v0.1.20` Raft oracle.
#[inline]
pub fn check_transition_invariants(
    prev: CompactState,
    action: Action,
    next: CompactState,
    _cfg: ModelConfig,
) -> Option<InvariantId> {
    // INV-4: Check single-flight wake concurrency BEFORE Raft WrongPhase so duplicate wake RPCs
    // are attributed to INV-4 directly.
    if next.wake_rpcs_active() > 1 {
        return Some(InvariantId::Inv4SingleFlightWake);
    }

    match action {
        // INV-1: Drain fence strictly forbids Stop/Hibernate while in_flight > 0 || active_ws > 0.
        Action::StopMachine(r) => {
            let r = usize::from(r);
            if prev.in_flight(r) > 0 || prev.active_ws(r) > 0 || prev.ws_promoting(r) {
                return Some(InvariantId::Inv1DrainFenceBeforeStopOrHibernate);
            }
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Stop) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        Action::HibernateMachine(r) => {
            let r = usize::from(r);
            if prev.in_flight(r) > 0 || prev.active_ws(r) > 0 || prev.ws_promoting(r) {
                return Some(InvariantId::Inv1DrainFenceBeforeStopOrHibernate);
            }
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Hibernate) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        // INV-2: Step 2 of Dekker try_acquire_stream may commit a StreamGuard ONLY on Healthy.
        Action::CommitAcquireStream(r) => {
            let r = usize::from(r);
            if prev.phase(r) != ReplicaPhase::Healthy {
                return Some(InvariantId::Inv2NoNonHealthyAdmission);
            }
        }
        // INV-5 + CTR-1: Virtax Raft Create + real EgressPolicy::None == Everything(false).
        Action::CreateMachineOci { replica, egress } => {
            let r = usize::from(replica);
            if egress != VirtaxEgressEncoding::EverythingFalseDenyAll {
                return Some(InvariantId::Ctr1ZeroEgressIsolation);
            }
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Create) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        Action::CreateMachineFromPoint {
            replica, egress, ..
        }
        | Action::DispatchFromPointWake {
            replica, egress, ..
        } => {
            let r = usize::from(replica);
            if egress != VirtaxEgressEncoding::EverythingFalseDenyAll {
                return Some(InvariantId::Ctr1ZeroEgressIsolation);
            }
            if prev.point_state() != PointState::GoldenDrilled {
                return Some(InvariantId::Inv5NoVirtaxWrongPhase);
            }
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Create) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        // INV-5: Independent Virtax v0.1.20 Raft oracle for Start, Remove, Wake.
        Action::StartMachine(r) => {
            let r = usize::from(r);
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Start) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        Action::RemoveMachine(r) => {
            let r = usize::from(r);
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Remove) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        Action::DispatchWakeRpc(r) => {
            let r = usize::from(r);
            match validate_virtax_rpc(prev.vx_phase(r), prev.vx_wanted(r), VirtaxRpc::Wake) {
                Ok((exp_p, exp_w))
                    if next.vx_phase(r) == exp_p && next.vx_wanted(r) == exp_w => {}
                _ => return Some(InvariantId::Inv5NoVirtaxWrongPhase),
            }
        }
        // INV-5: Point removal strictly requires Unpin -> Remove (`UnpinnedGc`).
        Action::PointRemove => {
            if prev.point_state() != PointState::UnpinnedGc {
                return Some(InvariantId::Inv5NoVirtaxWrongPhase);
            }
        }
        // CTR-2: Real production `build_cow_snapshot()` * 4096 page scaling contract.
        Action::CapturePointStart {
            sample_pages,
            reported_held_bytes,
        } => {
            if reported_held_bytes != sample_pages.saturating_mul(PAGE_SIZE) {
                return Some(InvariantId::Ctr2CowPageScale4096);
            }
        }
        // CTR-3: Unconditional SQLite WAL durability check across every SIGKILL -> RestartSluiced.
        Action::RestartSluiced => {
            let restored = prev.wal_target();
            for r in 0..2 {
                if restored.routes_to(r) && prev.vx_wanted(r) != VirtaxPhase::Running {
                    return Some(InvariantId::Ctr3WalRevisionDurability);
                }
            }
        }
        _ => {}
    }

    None
}

/// Evaluates all state-structural safety invariants on `state`.
///
/// Strictly structural: zero synthetic fault bits or mutant gates.
#[inline]
pub fn check_state_invariants(state: CompactState, cfg: ModelConfig) -> Option<InvariantId> {
    // INV-1: Committed active streams or WebSockets may never coexist with Stopped/Hibernated/Absent VMs.
    for r in 0..2 {
        let committed_active = state.committed_in_flight(r) + state.active_ws(r);
        if committed_active > 0
            && (matches!(
                state.vx_wanted(r),
                VirtaxPhase::Stopped | VirtaxPhase::Hibernated | VirtaxPhase::Absent
            ) || matches!(
                state.vx_phase(r),
                VirtaxPhase::Stopped | VirtaxPhase::Hibernated | VirtaxPhase::Absent
            ))
        {
            return Some(InvariantId::Inv1DrainFenceBeforeStopOrHibernate);
        }
    }

    // INV-2: Live published ArcSwap snapshot must never experience a 0-healthy-replica blackout
    // (catches marking old replica Draining before atomically swapping ArcSwap<RoutingSnapshot>).
    if state.sluiced_alive() && state.routing_target() != RoutingTarget::NoneHeld {
        let target = state.routing_target();
        let any_healthy = (0..2).any(|r| {
            target.routes_to(r) && state.phase(r) == ReplicaPhase::Healthy
        });
        if !any_healthy {
            return Some(InvariantId::Inv2NoNonHealthyAdmission);
        }
    }

    // INV-3: Zero transient-zero drain leaks across HTTP->WS upgrade promotion.
    for r in 0..2 {
        if state.ws_promoting(r) && (state.committed_in_flight(r) + state.active_ws(r)) == 0 {
            return Some(InvariantId::Inv3NoTransientZeroWsPromotion);
        }
    }

    // INV-4: Zero duplicate concurrent Machine.Wake RPCs.
    if state.wake_rpcs_active() > 1 {
        return Some(InvariantId::Inv4SingleFlightWake);
    }

    // INV-6: Zero unbounded HoldGate queue growth.
    if state.hold_gate_held() > cfg.max_held_requests {
        return Some(InvariantId::Inv6BoundedHoldGateQueue);
    }

    // INV-7: Zero committed StreamGuard or WsGuard counts on inactive/terminal replicas.
    for r in 0..2 {
        if replica_phase_is_inactive(state.phase(r))
            && (state.committed_in_flight(r) > 0 || state.active_ws(r) > 0)
        {
            return Some(InvariantId::Inv7NoLeakedGuardsOnRecovery);
        }
    }

    None
}

/// Evaluates `EgressPolicy::None` via real `sluice_ctrl::to_virtax_egress()` (or injects `M18`).
#[inline]
fn encode_zero_egress(mutant: Option<MutantId>) -> VirtaxEgressEncoding {
    match mutant {
        Some(MutantId::M18EgressNoneEncodesEmptyRules) => VirtaxEgressEncoding::EmptyRulesFailOpen,
        _ => VirtaxEgressEncoding::from_production_none_policy(),
    }
}

/// Evaluates `/dev/virtax-control` ABI v2 CoW byte scaling via real
/// `sluice_sys::abi::build_cow_snapshot()` (or injects `M19`).
#[inline]
fn measure_cow_snapshot_bytes(sample_pages: u64, mutant: Option<MutantId>) -> u64 {
    match mutant {
        Some(MutantId::M19SkipCowPageScale4096) => sample_pages,
        _ => {
            let held = Held {
                in_memory: sample_pages.saturating_mul(PAGE_SIZE),
                put_away: 0,
                room: 512 * 1024 * 1024,
                layers: 2,
                regions: 1,
            };
            let listed = Listed {
                region: name_from_str("reg_model"),
                own: name_from_str("lyr_model"),
                memory: name_from_str("virtax-mch_model"),
                size: 512 * 1024 * 1024,
                held: sample_pages,
                away: 0,
                taken: 1,
                mapped: 1,
            };
            let snap = build_cow_snapshot(ABI_VERSION, &held, &[listed], 0);
            snap.regions
                .first()
                .map_or(0, |entry| entry.held_bytes)
        }
    }
}

/// Populates `out` with all enabled `(Action, next_state)` transitions from `state`.
///
/// Clears `out` before pushing and performs zero heap allocations when `out` has capacity.
pub fn next_transitions(
    state: CompactState,
    cfg: ModelConfig,
    mutant: Option<MutantId>,
    out: &mut Vec<(Action, CompactState)>,
) {
    out.clear();

    let alive = state.sluiced_alive();
    let target = state.routing_target();

    // -------------------------------------------------------------------------
    // 1. Asynchronous Virtax Raft worker settlements (progress even during SIGKILL)
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let vx_p = state.vx_phase(r);
        let vx_w = state.vx_wanted(r);
        if vx_p != vx_w {
            let mut next = state.with_vx_phase(r, vx_w);
            let settled_wake = (vx_p == VirtaxPhase::Hibernated && vx_w == VirtaxPhase::Running)
                || (vx_p == VirtaxPhase::Stopped
                    && vx_w == VirtaxPhase::Running
                    && target == RoutingTarget::NoneHeld
                    && state.wake_rpcs_active() > 0);
            if settled_wake {
                let rpcs = state.wake_rpcs_active().saturating_sub(1);
                next = next.with_wake_rpcs_active(rpcs);
            }
            out.push((Action::VirtaxSettle(r as u8), next));
        }
    }

    // -------------------------------------------------------------------------
    // 2. Crash recovery: sluiced restart & SQLite WAL + Virtax reconciliation
    // -------------------------------------------------------------------------
    if !alive {
        let mut next = state
            .with_sluiced_alive(true)
            .with_in_flight(0, 0)
            .with_in_flight(1, 0)
            .with_active_ws(0, 0)
            .with_active_ws(1, 0)
            .with_acquiring(0, false)
            .with_acquiring(1, false)
            .with_ws_promoting(0, false)
            .with_ws_promoting(1, false)
            .with_drain_timed_out(0, false)
            .with_drain_timed_out(1, false)
            .with_stale_reader(StaleReader::None)
            .with_hold_gate_held(0)
            .with_wake_queued(false);

        let restored_target = state.wal_target();
        next = next.with_routing_target(restored_target);

        // In-flight captures are abandoned on restart; PinnedUndrilled, GoldenDrilled, and
        // UnpinnedGc persist in Virtax/WAL and complete cleanly after restart.
        if state.point_state() == PointState::Capturing {
            next = next.with_point_state(PointState::None);
        }

        // Reconcile each VM against authoritative Virtax (phase, wanted).
        let mut any_waking = false;
        let mut any_warming_settled = false;
        for r in 0..2usize {
            let vx_p = next.vx_phase(r);
            let vx_w = next.vx_wanted(r);
            let reconciled = match (vx_p, vx_w) {
                (VirtaxPhase::Running, VirtaxPhase::Running) => {
                    if restored_target.routes_to(r) {
                        ReplicaPhase::Healthy
                    } else if next.phase(r) == ReplicaPhase::Warming {
                        if restored_target == RoutingTarget::NoneHeld {
                            any_warming_settled = true;
                        }
                        ReplicaPhase::Warming
                    } else if next.phase(r) == ReplicaPhase::Healthy
                        && restored_target != RoutingTarget::NoneHeld
                    {
                        ReplicaPhase::Healthy
                    } else {
                        ReplicaPhase::Quiesced
                    }
                }
                (VirtaxPhase::Hibernated, VirtaxPhase::Running) => {
                    any_waking = true;
                    ReplicaPhase::Warming
                }
                (VirtaxPhase::Stopped, VirtaxPhase::Running) => {
                    if restored_target == RoutingTarget::NoneHeld {
                        any_waking = true;
                    }
                    ReplicaPhase::Warming
                }
                (VirtaxPhase::Running, VirtaxPhase::Hibernated)
                | (VirtaxPhase::Hibernated, VirtaxPhase::Hibernated) => ReplicaPhase::Hibernated,
                (VirtaxPhase::Running, VirtaxPhase::Stopped)
                | (VirtaxPhase::Stopped, VirtaxPhase::Stopped)
                | (VirtaxPhase::Absent, VirtaxPhase::Absent) => ReplicaPhase::Quiesced,
                _ => ReplicaPhase::Quiesced,
            };
            next = next.with_phase(r, reconciled);
        }

        if any_waking {
            next = next.with_wake_latch(true).with_wake_rpcs_active(1);
        } else if any_warming_settled {
            next = next.with_wake_latch(true).with_wake_rpcs_active(0);
        } else if matches!(mutant, Some(MutantId::M17DeadlockMissingSigkillReconcile))
            && restored_target == RoutingTarget::NoneHeld
        {
            // M17: restart leaves HoldGate wake_latch latched with no active wake task after SIGKILL.
            next = next.with_wake_latch(true).with_wake_rpcs_active(0);
        } else {
            next = next.with_wake_latch(false).with_wake_rpcs_active(0);
        }

        out.push((Action::RestartSluiced, next));
        return;
    }

    // -------------------------------------------------------------------------
    // 3. Lock-free Data Plane: ArcSwap snapshot load + 2-step SeqCst Dekker
    //    try_acquire_stream + HTTP 101->WS promotion + RAII guard drops
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let inf = state.in_flight(r);
        let ws = state.active_ws(r);
        let acq = state.acquiring(r);
        let promoting = state.ws_promoting(r);
        let committed_inf = state.committed_in_flight(r);

        // 3a. LoadSnapshot(r): reader loads ArcSwap<RoutingSnapshot> targeting replica `r`.
        if state.stale_reader() == StaleReader::None
            && target.routes_to(r)
            && !acq
            && inf < cfg.max_in_flight
        {
            out.push((
                Action::LoadSnapshot(r as u8),
                state.with_stale_reader(StaleReader::for_replica(r)),
            ));
        }

        // 3b. BeginTryAcquire(r): Step 1 of Dekker (`in_flight.fetch_add(1, SeqCst)`).
        // May execute on a stale ArcSwap snapshot even after cutover marked `r` Draining/Quiesced!
        if state.stale_reader() == StaleReader::for_replica(r)
            && !acq
            && inf < cfg.max_in_flight
        {
            let next = state
                .with_stale_reader(StaleReader::None)
                .with_in_flight(r, inf + 1)
                .with_acquiring(r, true);
            out.push((Action::BeginTryAcquire(r as u8), next));
        }

        // 3c. Step 2 of Dekker (`if self.phase() != Healthy { release_stream_slot(); None }`):
        if acq {
            let allows_commit = match mutant {
                Some(MutantId::M03AllowDrainingAdmission) => {
                    matches!(ph, ReplicaPhase::Healthy | ReplicaPhase::Draining)
                }
                Some(MutantId::M04AllowQuiescedOrHibernatedAdmission) => {
                    ph == ReplicaPhase::Healthy || replica_phase_is_inactive(ph)
                }
                _ => ph == ReplicaPhase::Healthy,
            };

            if allows_commit {
                out.push((
                    Action::CommitAcquireStream(r as u8),
                    state.with_acquiring(r, false),
                ));
            }
            if ph != ReplicaPhase::Healthy {
                out.push((
                    Action::RollbackAcquireStream(r as u8),
                    state
                        .with_acquiring(r, false)
                        .with_in_flight(r, inf.saturating_sub(1)),
                ));
            }
        }

        // 3d. ReleaseStream(r): StreamGuard::drop (`release_stream_slot()`).
        // Deduplicated single transition covering clean EOF and client abort.
        let min_committed_for_release = if promoting && !matches!(mutant, Some(MutantId::M06TransientZeroWsPromotion)) {
            2
        } else {
            1
        };
        if committed_inf >= min_committed_for_release
            && !matches!(mutant, Some(MutantId::M15LeakStreamGuardOnRelease))
        {
            out.push((
                Action::ReleaseStream(r as u8),
                state.with_in_flight(r, inf - 1),
            ));
        }

        // 3e. StartWsUpgrade(r): HTTP 101 StreamGuard -> WsGuard promotion step 1.
        if !promoting && committed_inf > 0 && ws < cfg.max_ws {
            let next = if matches!(mutant, Some(MutantId::M06TransientZeroWsPromotion)) {
                // M06: drops StreamGuard BEFORE incrementing active_ws -> transient zero window!
                state.with_in_flight(r, inf - 1).with_ws_promoting(r, true)
            } else {
                // Clean: increments active_ws FIRST while StreamGuard is still held.
                state.with_active_ws(r, ws + 1).with_ws_promoting(r, true)
            };
            out.push((Action::StartWsUpgrade(r as u8), next));
        }

        // 3f. FinishWsUpgrade(r): HTTP 101 promotion step 2 (drops StreamGuard).
        if promoting {
            let next = match mutant {
                Some(MutantId::M06TransientZeroWsPromotion) => {
                    state.with_active_ws(r, ws + 1).with_ws_promoting(r, false)
                }
                Some(MutantId::M15LeakStreamGuardOnRelease) => {
                    // M15: StreamGuard::drop fails to decrement in_flight.
                    state.with_ws_promoting(r, false)
                }
                _ => state
                    .with_in_flight(r, inf.saturating_sub(1))
                    .with_ws_promoting(r, false),
            };
            out.push((Action::FinishWsUpgrade(r as u8), next));
        }

        // 3g. CloseWs(r): WsGuard::drop (`release_ws_slot()`).
        let min_ws_for_close = if promoting && !matches!(mutant, Some(MutantId::M06TransientZeroWsPromotion)) {
            2
        } else {
            1
        };
        if ws >= min_ws_for_close
            && !matches!(mutant, Some(MutantId::M16LeakWsGuardOnWsClose))
        {
            out.push((Action::CloseWs(r as u8), state.with_active_ws(r, ws - 1)));
        }
    }

    // -------------------------------------------------------------------------
    // 4. HoldGate: bounded single-flight cold queue, Machine.Wake, FromPoint wake,
    //    and HoldGate::notify_wake_failed()
    // -------------------------------------------------------------------------
    let held = state.hold_gate_held();
    if target == RoutingTarget::NoneHeld {
        // 4a. HoldGateArrive
        let cap_allows = if matches!(mutant, Some(MutantId::M14MissingHoldGateCap)) {
            held < cfg.max_held_requests.saturating_add(1)
        } else {
            held < cfg.max_held_requests
        };
        if cap_allows {
            let mut next = state.with_hold_gate_held(held + 1);
            if matches!(mutant, Some(MutantId::M09MissingWakeSingleFlightLatch)) {
                if let Some(hib_r) = find_hibernated_or_waking_replica(state) {
                    let rpcs = (state.wake_rpcs_active() + 1).min(3);
                    next = next
                        .with_wake_latch(true)
                        .with_wake_queued(false)
                        .with_wake_rpcs_active(rpcs)
                        .with_vx_wanted(hib_r, VirtaxPhase::Running)
                        .with_phase(hib_r, ReplicaPhase::Warming);
                }
            } else if !state.wake_latch() {
                next = next.with_wake_latch(true).with_wake_queued(true);
            }
            out.push((Action::HoldGateArrive, next));
        }

        // 4b. HoldGateClientCancel (only while NoneHeld — zero overlap with HoldGateRelease!)
        if held > 0 {
            let mut next = state.with_hold_gate_held(held - 1);
            if matches!(mutant, Some(MutantId::M08ResetWakeInFlightOnClientDrop)) && held == 1 {
                // M08: wrongly clears wake_in_flight latch when last client cancels!
                next = next.with_wake_latch(false);
            }
            out.push((Action::HoldGateClientCancel, next));
        }

        // 4c. DispatchWakeRpc(r): orchestrator pops wake_tx and calls Machine.Wake.
        let any_hibernated = (0..2).any(|r| {
            state.phase(r) == ReplicaPhase::Hibernated
                && state.vx_phase(r) == VirtaxPhase::Hibernated
                && state.vx_wanted(r) == VirtaxPhase::Hibernated
        });
        let any_warming = (0..2).any(|r| state.phase(r) == ReplicaPhase::Warming);

        for r in 0..2usize {
            let is_settled_hib = state.phase(r) == ReplicaPhase::Hibernated
                && state.vx_phase(r) == VirtaxPhase::Hibernated
                && state.vx_wanted(r) == VirtaxPhase::Hibernated;

            if is_settled_hib && state.wake_queued() && state.wake_rpcs_active() == 0 {
                let next = state
                    .with_wake_queued(false)
                    .with_wake_rpcs_active(1)
                    .with_vx_wanted(r, VirtaxPhase::Running)
                    .with_phase(r, ReplicaPhase::Warming);
                out.push((Action::DispatchWakeRpc(r as u8), next));
            } else if matches!(mutant, Some(MutantId::M08ResetWakeInFlightOnClientDrop))
                && state.wake_queued()
                && state.wake_rpcs_active() >= 1
                && state.vx_phase(r) == VirtaxPhase::Hibernated
                && state.vx_wanted(r) == VirtaxPhase::Running
            {
                // M08: second wake signal popped while first Machine.Wake RPC is still in flight!
                let rpcs = (state.wake_rpcs_active() + 1).min(3);
                let next = state.with_wake_queued(false).with_wake_rpcs_active(rpcs);
                out.push((Action::DispatchWakeRpc(r as u8), next));
            } else if matches!(mutant, Some(MutantId::M13WakeNonHibernatedMachine))
                && state.wake_queued()
                && state.wake_rpcs_active() == 0
                && state.vx_phase(r) == VirtaxPhase::Running
            {
                // M13: calls Machine.Wake on a Running machine -> Raft oracle WrongPhase!
                let next = state.with_wake_queued(false).with_wake_rpcs_active(1);
                out.push((Action::DispatchWakeRpc(r as u8), next));
            }
        }

        // 4d. DispatchFromPointWake(r): when scaled to zero with both VMs Absent (no Hibernated
        // or Draining VM), cold-fork from a drill-verified GoldenDrilled Point!
        let all_vms_absent = state.vx_phase(0) == VirtaxPhase::Absent
            && state.vx_wanted(0) == VirtaxPhase::Absent
            && state.vx_phase(1) == VirtaxPhase::Absent
            && state.vx_wanted(1) == VirtaxPhase::Absent;
        if state.wake_queued()
            && state.wake_rpcs_active() == 0
            && all_vms_absent
            && !any_hibernated
            && !any_warming
        {
            let point_eligible = match mutant {
                Some(MutantId::M23WakeFromUndrilledPoint) => matches!(
                    state.point_state(),
                    PointState::GoldenDrilled | PointState::PinnedUndrilled
                ),
                _ => state.point_state() == PointState::GoldenDrilled,
            };
            if point_eligible
                && state.total_active(0) == 0
                && !state.acquiring(0)
                && state.stale_reader() != StaleReader::ReadingV1
            {
                let next = state
                    .with_wake_queued(false)
                    .with_wake_rpcs_active(1)
                    .with_phase(0, ReplicaPhase::Warming)
                    .with_vx_phase(0, VirtaxPhase::Stopped)
                    .with_vx_wanted(0, VirtaxPhase::Running);
                out.push((
                    Action::DispatchFromPointWake {
                        replica: 0,
                        egress: encode_zero_egress(mutant),
                    },
                    next,
                ));
            }
        }

        // 4e. HoldGate::notify_wake_failed() when queued wake fails pre-RPC (e.g. NoGoldenPoint or RPC error).
        if state.wake_queued() && state.wake_rpcs_active() == 0 && !any_warming {
            let mut next = state.with_wake_queued(false).with_hold_gate_held(0);
            if !matches!(mutant, Some(MutantId::M24NotifyWakeFailedKeepsLatch)) {
                next = next.with_wake_latch(false);
            }
            out.push((Action::NotifyWakeFailed, next));
        }

        // 4f. WakeRpcFailed(r): in-flight wake or FromPoint boot fails -> calls HoldGate::notify_wake_failed().
        if state.wake_rpcs_active() == 1 {
            for r in 0..2usize {
                if state.phase(r) == ReplicaPhase::Warming
                    && state.vx_wanted(r) == VirtaxPhase::Running
                    && state.vx_phase(r) != VirtaxPhase::Running
                {
                    let mut next = state
                        .with_wake_rpcs_active(0)
                        .with_wake_queued(false)
                        .with_hold_gate_held(0);
                    if !matches!(mutant, Some(MutantId::M24NotifyWakeFailedKeepsLatch)) {
                        next = next.with_wake_latch(false);
                    }
                    if state.vx_phase(r) == VirtaxPhase::Hibernated {
                        next = next
                            .with_vx_wanted(r, VirtaxPhase::Hibernated)
                            .with_phase(r, ReplicaPhase::Hibernated);
                    } else {
                        next = next
                            .with_vx_phase(r, VirtaxPhase::Absent)
                            .with_vx_wanted(r, VirtaxPhase::Absent)
                            .with_phase(r, ReplicaPhase::Quiesced);
                    }
                    out.push((Action::WakeRpcFailed(r as u8), next));
                }
            }
        }
    } else if held > 0 {
        // 4g. HoldGateRelease: healthy replica is routable -> release held callers.
        out.push((Action::HoldGateRelease, state.with_hold_gate_held(held - 1)));
    }

    // -------------------------------------------------------------------------
    // 5. VM Provisioning (OCI vs GoldenDrilled FromPoint), Beacons & Startup Faults
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let vx_p = state.vx_phase(r);
        let vx_w = state.vx_wanted(r);

        // 5a. Provision replacement/canary VM (mutually exclusive OCI vs FromPoint -> zero parallel edges).
        if target != RoutingTarget::NoneHeld
            && state.wal_target() == target
            && vx_p == VirtaxPhase::Absent
            && vx_w == VirtaxPhase::Absent
            && state.total_active(r) == 0
            && !state.acquiring(r)
            && !state.ws_promoting(r)
            && state.stale_reader() != StaleReader::for_replica(r)
        {
            let use_from_point = match mutant {
                Some(MutantId::M23WakeFromUndrilledPoint) => matches!(
                    state.point_state(),
                    PointState::GoldenDrilled | PointState::PinnedUndrilled
                ),
                _ => state.point_state() == PointState::GoldenDrilled,
            };
            let egress = encode_zero_egress(mutant);
            if use_from_point {
                let next = state
                    .with_phase(r, ReplicaPhase::Warming)
                    .with_vx_phase(r, VirtaxPhase::Stopped)
                    .with_vx_wanted(r, VirtaxPhase::Running);
                out.push((
                    Action::CreateMachineFromPoint {
                        replica: r as u8,
                        egress,
                    },
                    next,
                ));
            } else {
                let next = state
                    .with_phase(r, ReplicaPhase::Warming)
                    .with_vx_phase(r, VirtaxPhase::Stopped)
                    .with_vx_wanted(r, VirtaxPhase::Running);
                out.push((
                    Action::CreateMachineOci {
                        replica: r as u8,
                        egress,
                    },
                    next,
                ));
            }
        }

        // M10: Spurious Machine.Start right after Machine.Create while wanted == Running.
        if matches!(mutant, Some(MutantId::M10CallStartAfterCreate))
            && vx_p == VirtaxPhase::Stopped
            && vx_w == VirtaxPhase::Running
        {
            out.push((Action::StartMachine(r as u8), state));
        }

        // 5b. BeaconPromoteHealthy(r): verified readiness beacon promotes Warming -> Healthy.
        if ph == ReplicaPhase::Warming
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            let mut next = state.with_phase(r, ReplicaPhase::Healthy);
            if target == RoutingTarget::NoneHeld {
                let new_target = RoutingTarget::for_single_replica(r);
                next = next
                    .with_routing_target(new_target)
                    .with_wal_target(new_target)
                    .with_wake_latch(false)
                    .with_wake_queued(false);
            }
            out.push((Action::BeaconPromoteHealthy(r as u8), next));
        }

        // 5c. ReplicaStartupFault(r): unrouted warming VM faults before beacon promotion.
        if ph == ReplicaPhase::Warming
            && !target.routes_to(r)
            && target != RoutingTarget::NoneHeld
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && state.total_active(r) == 0
            && !state.acquiring(r)
        {
            out.push((
                Action::ReplicaStartupFault(r as u8),
                state.with_phase(r, ReplicaPhase::Faulted),
            ));
        }
    }

    // -------------------------------------------------------------------------
    // 6. Non-Atomic ArcSwap -> WAL Commit, Canary Split/Rollback, Atomic Cutover
    // -------------------------------------------------------------------------
    if state.wal_target() != target {
        out.push((Action::CommitWalTarget, state.with_wal_target(target)));
    }

    if target == RoutingTarget::V1Only
        && state.wal_target() == RoutingTarget::V1Only
        && state.phase(0) == ReplicaPhase::Healthy
        && state.phase(1) == ReplicaPhase::Healthy
        && state.vx_settled(0)
        && state.vx_settled(1)
    {
        out.push((
            Action::StartCanarySplit,
            state.with_routing_target(RoutingTarget::CanarySplit),
        ));
    }

    if target == RoutingTarget::CanarySplit
        && state.phase(0) == ReplicaPhase::Healthy
        && !state.ws_promoting(1)
    {
        let next = state
            .with_routing_target(RoutingTarget::V1Only)
            .with_phase(1, ReplicaPhase::Draining);
        out.push((Action::AutoRollbackCanary, next));
    }

    for to_r in 0..2usize {
        let old_r = 1 - to_r;
        let dst_target = RoutingTarget::for_single_replica(to_r);
        // Deduplicated: from CanarySplit, to_r=0 uses AutoRollbackCanary above; to_r=1 promotes to V2Only.
        let src_allows = if to_r == 1 {
            matches!(target, RoutingTarget::V1Only | RoutingTarget::CanarySplit)
        } else {
            target == RoutingTarget::V2Only
        };
        if src_allows
            && state.wal_target() == target
            && state.phase(to_r) == ReplicaPhase::Healthy
            && state.vx_phase(to_r) == VirtaxPhase::Running
            && state.vx_wanted(to_r) == VirtaxPhase::Running
            && !state.ws_promoting(old_r)
        {
            if matches!(mutant, Some(MutantId::M05CutoverMarkDrainingBeforeArcSwap))
                && target != RoutingTarget::CanarySplit
                && state.phase(old_r) == ReplicaPhase::Healthy
            {
                // M05: marks old replica Draining BEFORE swapping ArcSwap routing_target -> 0-healthy blackout!
                let next = state.with_phase(old_r, ReplicaPhase::Draining);
                out.push((Action::AtomicCutover(to_r as u8), next));
            } else {
                // Clean: swaps ArcSwap routing_target FIRST, then marks old replica Draining.
                // Leaves wal_target at old target until CommitWalTarget (real non-atomic window!).
                let mut next = state.with_routing_target(dst_target);
                if state.phase(old_r) == ReplicaPhase::Healthy {
                    next = next.with_phase(old_r, ReplicaPhase::Draining);
                }
                out.push((Action::AtomicCutover(to_r as u8), next));
            }
        }
    }

    // -------------------------------------------------------------------------
    // 7. Drain Fence, DrainOutcome::TimedOut, Stop, Remove & Hibernate
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let vx_p = state.vx_phase(r);
        let vx_w = state.vx_wanted(r);
        let active = state.total_active(r);
        let committed_active = state.committed_in_flight(r) + state.active_ws(r);
        let acq = state.acquiring(r);
        let promoting = state.ws_promoting(r);

        // 7a. DrainOutcome::TimedOut when active streams outlast drain_timeout_ms.
        if ph == ReplicaPhase::Draining && committed_active > 0 && !state.drain_timed_out(r) {
            let next = if matches!(mutant, Some(MutantId::M21QuiesceOnDrainTimeout)) {
                // M21: prematurely marks Quiesced on timeout despite active guards!
                state.with_phase(r, ReplicaPhase::Quiesced)
            } else {
                state.with_drain_timed_out(r, true)
            };
            out.push((Action::DrainTimeout(r as u8), next));
        }

        // 7b. AbortHibernateAfterDrainTimeout(r): hibernate_service returns Err(DrainTimedOut)
        // and restores the active VM back to Healthy/routable without dropping open streams.
        if target == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Draining
            && state.drain_timed_out(r)
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            let restored = RoutingTarget::for_single_replica(r);
            let next = state
                .with_phase(r, ReplicaPhase::Healthy)
                .with_routing_target(restored)
                .with_wal_target(restored)
                .with_drain_timed_out(r, false)
                .with_wake_latch(false)
                .with_wake_queued(false);
            out.push((Action::AbortHibernateAfterDrainTimeout(r as u8), next));
        }

        // 7c. FinishDrain(r): Draining -> Quiesced strictly once in_flight == 0 && active_ws == 0.
        if ph == ReplicaPhase::Draining && active == 0 && !acq && !promoting {
            let next = state
                .with_phase(r, ReplicaPhase::Quiesced)
                .with_drain_timed_out(r, false);
            out.push((Action::FinishDrain(r as u8), next));
        }

        // 7d. StopMachine(r): stops retired Quiesced/Faulted VM (requiring WAL committed first),
        // or stops an idle Hibernated VM when a GoldenDrilled Point can handle FromPoint cold wake.
        let wal_committed = state.wal_target() == target
            || matches!(mutant, Some(MutantId::M20LoseWalRevisionOnSigkill));
        let can_stop_retired = target != RoutingTarget::NoneHeld
            && wal_committed
            && !target.routes_to(r)
            && matches!(ph, ReplicaPhase::Quiesced | ReplicaPhase::Faulted)
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && active == 0
            && !acq
            && !promoting;
        let can_stop_hibernated_with_golden = target == RoutingTarget::NoneHeld
            && state.wal_target() == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Hibernated
            && vx_p == VirtaxPhase::Hibernated
            && vx_w == VirtaxPhase::Hibernated
            && active == 0
            && !acq
            && !promoting
            && state.point_state() == PointState::GoldenDrilled
            && !state.wake_latch()
            && !state.wake_queued()
            && state.wake_rpcs_active() == 0
            && state.hold_gate_held() == 0
            && state.vx_phase(1 - r) == VirtaxPhase::Absent
            && state.vx_wanted(1 - r) == VirtaxPhase::Absent;

        if can_stop_retired || can_stop_hibernated_with_golden {
            let next = state
                .with_phase(r, ReplicaPhase::Quiesced)
                .with_vx_wanted(r, VirtaxPhase::Stopped);
            out.push((Action::StopMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M01RemoveStopDrainFence))
            && target != RoutingTarget::NoneHeld
            && !target.routes_to(r)
            && state.wal_target() == target
            && ph == ReplicaPhase::Draining
            && active > 0
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M01: stops retired cutover replica while streams/WS are still active!
            let next = state.with_vx_wanted(r, VirtaxPhase::Stopped);
            out.push((Action::StopMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M07DrainIgnoresActiveWs))
            && target != RoutingTarget::NoneHeld
            && !target.routes_to(r)
            && state.wal_target() == target
            && ph == ReplicaPhase::Draining
            && state.in_flight(r) == 0
            && state.active_ws(r) > 0
            && !promoting
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M07: stops retired cutover replica ignoring open WebSocket tunnels!
            let next = state.with_vx_wanted(r, VirtaxPhase::Stopped);
            out.push((Action::StopMachine(r as u8), next));
        }

        // 7e. RemoveMachine(r): requires settled Stopped (`phase == Stopped && wanted == Stopped`).
        if matches!(ph, ReplicaPhase::Quiesced | ReplicaPhase::Faulted)
            && vx_p == VirtaxPhase::Stopped
            && vx_w == VirtaxPhase::Stopped
            && active == 0
            && !acq
            && !promoting
        {
            let next = state
                .with_phase(r, ReplicaPhase::Quiesced)
                .with_vx_phase(r, VirtaxPhase::Absent)
                .with_vx_wanted(r, VirtaxPhase::Absent);
            out.push((Action::RemoveMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M11OmitSettledBeforeRemove))
            && ph == ReplicaPhase::Quiesced
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Stopped
            && active == 0
        {
            // M11: calls Machine.Remove before Virtax settles Stopped -> Raft oracle Unsettled!
            let next = state
                .with_vx_phase(r, VirtaxPhase::Absent)
                .with_vx_wanted(r, VirtaxPhase::Absent);
            out.push((Action::RemoveMachine(r as u8), next));
        }

        // 7f. HibernateMachine(r): requires NoneHeld, WAL committed, Quiesced, settled Running, drained.
        if target == RoutingTarget::NoneHeld
            && state.wal_target() == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Quiesced
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && active == 0
            && !acq
            && !promoting
        {
            let next = state
                .with_phase(r, ReplicaPhase::Hibernated)
                .with_vx_wanted(r, VirtaxPhase::Hibernated);
            out.push((Action::HibernateMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M02RemoveHibernateDrainFence))
            && target == RoutingTarget::NoneHeld
            && state.wal_target() == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Draining
            && active > 0
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M02: calls Machine.Hibernate while active HTTP/WS streams are still open!
            let next = state
                .with_phase(r, ReplicaPhase::Hibernated)
                .with_vx_wanted(r, VirtaxPhase::Hibernated);
            out.push((Action::HibernateMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M12OmitSettledBeforeHibernate))
            && target == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Warming
            && vx_w == VirtaxPhase::Running
            && vx_p != VirtaxPhase::Running
        {
            // M12: calls Machine.Hibernate on an unsettled waking VM -> Raft oracle Unsettled!
            let next = state
                .with_phase(r, ReplicaPhase::Hibernated)
                .with_vx_wanted(r, VirtaxPhase::Hibernated);
            out.push((Action::HibernateMachine(r as u8), next));
        }
    }

    // 7g. BeginHibernateService: swaps routing_target -> NoneHeld (non-atomic WAL) and drains active VM.
    if let Some(active_r) = single_active_replica(target)
        && state.wal_target() == target
    {
        let other_r = 1 - active_r;
        let other_cleared = state.vx_phase(other_r) == VirtaxPhase::Absent
            && state.vx_wanted(other_r) == VirtaxPhase::Absent
            && state.total_active(other_r) == 0
            && !state.acquiring(other_r);
        if other_cleared
            && state.phase(active_r) == ReplicaPhase::Healthy
            && state.vx_phase(active_r) == VirtaxPhase::Running
            && state.vx_wanted(active_r) == VirtaxPhase::Running
            && !state.ws_promoting(active_r)
        {
            let next = state
                .with_routing_target(RoutingTarget::NoneHeld)
                .with_phase(active_r, ReplicaPhase::Draining);
            out.push((Action::BeginHibernateService, next));
        }
    }

    // -------------------------------------------------------------------------
    // 8. Coupled PointState, DiskBank, PoolBudgetGuard (<= 75%, Unpin -> Remove)
    //    & real production CoW ABI v2 *4096 scaling verification (CTR-2)
    // -------------------------------------------------------------------------
    let has_settled_healthy = (0..2).any(|r| {
        state.phase(r) == ReplicaPhase::Healthy
            && state.vx_phase(r) == VirtaxPhase::Running
            && state.vx_wanted(r) == VirtaxPhase::Running
    });
    match state.point_state() {
        PointState::None
            if target != RoutingTarget::NoneHeld
                && state.wal_target() == target
                && has_settled_healthy
                && state.pool_utilization_pct() + 25 <= 75 =>
        {
            let reported_held_bytes = measure_cow_snapshot_bytes(SAMPLE_COW_DIRTY_PAGES, mutant);
            out.push((
                Action::CapturePointStart {
                    sample_pages: SAMPLE_COW_DIRTY_PAGES,
                    reported_held_bytes,
                },
                state.with_point_state(PointState::Capturing),
            ));
        }
        PointState::Capturing => {
            out.push((
                Action::PointReadyAndPin,
                state.with_point_state(PointState::PinnedUndrilled),
            ));
        }
        PointState::PinnedUndrilled => {
            if target != RoutingTarget::NoneHeld {
                out.push((
                    Action::PointDrillPromoteGolden,
                    state.with_point_state(PointState::GoldenDrilled),
                ));
            }
            out.push((
                Action::PointUnpin,
                state.with_point_state(PointState::UnpinnedGc),
            ));
            if matches!(mutant, Some(MutantId::M22RemovePinnedPointWithoutUnpin)) {
                out.push((
                    Action::PointRemove,
                    state.with_point_state(PointState::None),
                ));
            }
        }
        PointState::GoldenDrilled => {
            // Protected-point guard: never unpin/GC the active GoldenDrilled Point while the
            // service is scaled to zero (`NoneHeld`), since an in-flight FromPoint wake could
            // fail and strand the service with zero VMs and zero golden Points.
            let protected_golden = target == RoutingTarget::NoneHeld;
            if !protected_golden {
                out.push((
                    Action::PointUnpin,
                    state.with_point_state(PointState::UnpinnedGc),
                ));
            }
            if matches!(mutant, Some(MutantId::M22RemovePinnedPointWithoutUnpin))
                && !protected_golden
            {
                out.push((
                    Action::PointRemove,
                    state.with_point_state(PointState::None),
                ));
            }
        }
        PointState::UnpinnedGc => {
            out.push((
                Action::PointRemove,
                state.with_point_state(PointState::None),
            ));
        }
        _ => {}
    }

    // -------------------------------------------------------------------------
    // 9. Sudden SIGKILL of sluiced at any live control-plane state (wipes all volatile RAM)
    // -------------------------------------------------------------------------
    let crashed = state
        .with_sluiced_alive(false)
        .with_in_flight(0, 0)
        .with_in_flight(1, 0)
        .with_active_ws(0, 0)
        .with_active_ws(1, 0)
        .with_acquiring(0, false)
        .with_acquiring(1, false)
        .with_ws_promoting(0, false)
        .with_ws_promoting(1, false)
        .with_drain_timed_out(0, false)
        .with_drain_timed_out(1, false)
        .with_stale_reader(StaleReader::None)
        .with_hold_gate_held(0)
        .with_wake_latch(false)
        .with_wake_queued(false);
    out.push((Action::SigkillSluiced, crashed));
}

#[inline]
const fn single_active_replica(target: RoutingTarget) -> Option<usize> {
    match target {
        RoutingTarget::V1Only => Some(0),
        RoutingTarget::V2Only => Some(1),
        RoutingTarget::CanarySplit | RoutingTarget::NoneHeld => None,
    }
}

#[inline]
const fn find_hibernated_or_waking_replica(state: CompactState) -> Option<usize> {
    if matches!(state.vx_phase(0), VirtaxPhase::Hibernated) {
        Some(0)
    } else if matches!(state.vx_phase(1), VirtaxPhase::Hibernated) {
        Some(1)
    } else {
        None
    }
}
