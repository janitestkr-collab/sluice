use std::fmt;

use serde::{Deserialize, Serialize};

/// Configuration bounding finite counters in the exhaustive BFS state space.
///
/// The canonical default configuration explores `>= 250,000` distinct reachable states
/// and `>= 1,000,000` transitions across all HTTP/gRPC/WS, cutover, canary SLO rollback,
/// `HoldGate` wake/overflow, Virtax Raft settlement, Point lifecycle, and `SIGKILL` +
/// SQLite WAL recovery interleavings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConfig {
    pub max_in_flight: u8,
    pub max_ws: u8,
    pub max_held_requests: u8,
    pub max_wal_epoch: u8,
}

impl ModelConfig {
    /// Canonical production verification bounds (`>= 250,000` states, `>= 1,000,000` transitions).
    pub const fn canonical() -> Self {
        Self {
            max_in_flight: 4,
            max_ws: 4,
            max_held_requests: 4,
            max_wal_epoch: 4,
        }
    }
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Replica lifecycle phase matching `sluice_proto::ReplicaPhase`.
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
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Warming,
            1 => Self::Healthy,
            2 => Self::Draining,
            3 => Self::Quiesced,
            4 => Self::Hibernated,
            _ => Self::Faulted,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn accepts_new_traffic(self) -> bool {
        matches!(self, Self::Healthy)
    }

    pub const fn is_terminal_or_inactive(self) -> bool {
        matches!(self, Self::Quiesced | Self::Hibernated | Self::Faulted)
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

/// Golden Point capture / pin / dry-boot restore drill lifecycle.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointState {
    None = 0,
    Capturing = 1,
    PinnedUndrilled = 2,
    GoldenDrilled = 3,
}

impl PointState {
    pub const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::None,
            1 => Self::Capturing,
            2 => Self::PinnedUndrilled,
            _ => Self::GoldenDrilled,
        }
    }
}

// Bitfield layout inside `CompactState(u64)` (54 bits used, 10 bits spare):
//   0..3   phase[0]           (3 bits)
//   3..6   phase[1]           (3 bits)
//   6..9   in_flight[0]       (3 bits)
//   9..12  in_flight[1]       (3 bits)
//   12..15 active_ws[0]       (3 bits)
//   15..18 active_ws[1]       (3 bits)
//   18..20 routing_target     (2 bits)
//   20..23 hold_gate_held     (3 bits)
//   23     wake_latch         (1 bit)
//   24..26 wake_rpcs_active   (2 bits)
//   26..28 vx_phase[0]        (2 bits)
//   28..30 vx_wanted[0]       (2 bits)
//   30..32 vx_phase[1]        (2 bits)
//   32..34 vx_wanted[1]       (2 bits)
//   34     sluiced_alive      (1 bit)
//   35..38 sqlite_wal_epoch   (3 bits)
//   38..40 wal_target         (2 bits)
//   40     slo_tripped        (1 bit)
//   41..43 ws_promoting       (2 bits: bit0=v1, bit1=v2)
//   43..45 leaked_guard       (2 bits: bit0=v1, bit1=v2)
//   45..47 point_state        (2 bits)
//   47     h2_goaway_sent     (1 bit)
//   48..55 fault_flags        (7 bits)

const SHIFT_PHASE_V1: u32 = 0;
const SHIFT_PHASE_V2: u32 = 3;
const SHIFT_IN_FLIGHT_V1: u32 = 6;
const SHIFT_IN_FLIGHT_V2: u32 = 9;
const SHIFT_ACTIVE_WS_V1: u32 = 12;
const SHIFT_ACTIVE_WS_V2: u32 = 15;
const SHIFT_ROUTING_TARGET: u32 = 18;
const SHIFT_HOLD_GATE_HELD: u32 = 20;
const SHIFT_WAKE_LATCH: u32 = 23;
const SHIFT_WAKE_RPCS_ACTIVE: u32 = 24;
const SHIFT_VX_PHASE_V1: u32 = 26;
const SHIFT_VX_WANTED_V1: u32 = 28;
const SHIFT_VX_PHASE_V2: u32 = 30;
const SHIFT_VX_WANTED_V2: u32 = 32;
const SHIFT_SLUICED_ALIVE: u32 = 34;
const SHIFT_WAL_EPOCH: u32 = 35;
const SHIFT_WAL_TARGET: u32 = 38;
const SHIFT_SLO_TRIPPED: u32 = 40;
const SHIFT_WS_PROMOTING: u32 = 41;
const SHIFT_LEAKED_GUARD: u32 = 43;
const SHIFT_POINT_STATE: u32 = 45;
const SHIFT_H2_GOAWAY: u32 = 47;
const SHIFT_FAULT_FLAGS: u32 = 48;

pub const FAULT_DRAIN_FENCE: u8 = 1 << 0;
pub const FAULT_BAD_ADMISSION: u8 = 1 << 1;
pub const FAULT_TRANSIENT_ZERO_WS: u8 = 1 << 2;
pub const FAULT_WRONG_PHASE: u8 = 1 << 3;
pub const FAULT_EGRESS_ALLOW_ALL: u8 = 1 << 4;
pub const FAULT_PAGE_SCALE_4096: u8 = 1 << 5;
pub const FAULT_WAL_REVISION_LOST: u8 = 1 << 6;

/// Canonical 64-bit packed state encoding the entire Sluice + Virtax + SQLite WAL model.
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
        s = s.with_vx_phase(0, VirtaxPhase::Running);
        s = s.with_vx_wanted(0, VirtaxPhase::Running);
        s = s.with_vx_phase(1, VirtaxPhase::Absent);
        s = s.with_vx_wanted(1, VirtaxPhase::Absent);
        s = s.with_sluiced_alive(true);
        s = s.with_wal_epoch(0);
        s = s.with_wal_target(RoutingTarget::V1Only);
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
        ReplicaPhase::from_bits(self.get_bits(shift, 0b111))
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
        self.get_bits(shift, 0b111)
    }

    #[inline]
    pub const fn with_in_flight(self, r: usize, count: u8) -> Self {
        let shift = if r == 0 {
            SHIFT_IN_FLIGHT_V1
        } else {
            SHIFT_IN_FLIGHT_V2
        };
        self.set_bits(shift, 0b111, count)
    }

    #[inline]
    pub const fn active_ws(self, r: usize) -> u8 {
        let shift = if r == 0 {
            SHIFT_ACTIVE_WS_V1
        } else {
            SHIFT_ACTIVE_WS_V2
        };
        self.get_bits(shift, 0b111)
    }

    #[inline]
    pub const fn with_active_ws(self, r: usize, count: u8) -> Self {
        let shift = if r == 0 {
            SHIFT_ACTIVE_WS_V1
        } else {
            SHIFT_ACTIVE_WS_V2
        };
        self.set_bits(shift, 0b111, count)
    }

    #[inline]
    pub const fn total_active(self, r: usize) -> u8 {
        self.in_flight(r) + self.active_ws(r)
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
    pub const fn hold_gate_held(self) -> u8 {
        self.get_bits(SHIFT_HOLD_GATE_HELD, 0b111)
    }

    #[inline]
    pub const fn with_hold_gate_held(self, held: u8) -> Self {
        self.set_bits(SHIFT_HOLD_GATE_HELD, 0b111, held)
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
    pub const fn wal_epoch(self) -> u8 {
        self.get_bits(SHIFT_WAL_EPOCH, 0b111)
    }

    #[inline]
    pub const fn with_wal_epoch(self, epoch: u8) -> Self {
        self.set_bits(SHIFT_WAL_EPOCH, 0b111, epoch)
    }

    #[inline]
    pub const fn bump_wal_epoch(self, max_epoch: u8) -> Self {
        let cur = self.wal_epoch();
        if cur < max_epoch {
            self.with_wal_epoch(cur + 1)
        } else {
            self
        }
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
    pub const fn slo_tripped(self) -> bool {
        self.get_bits(SHIFT_SLO_TRIPPED, 0b1) != 0
    }

    #[inline]
    pub const fn with_slo_tripped(self, tripped: bool) -> Self {
        self.set_bits(SHIFT_SLO_TRIPPED, 0b1, tripped as u8)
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
    pub const fn leaked_guard(self, r: usize) -> bool {
        (self.get_bits(SHIFT_LEAKED_GUARD, 0b11) & (1 << r)) != 0
    }

    #[inline]
    pub const fn any_leaked_guard(self) -> bool {
        self.get_bits(SHIFT_LEAKED_GUARD, 0b11) != 0
    }

    #[inline]
    pub const fn with_leaked_guard(self, r: usize, leaked: bool) -> Self {
        let mut mask = self.get_bits(SHIFT_LEAKED_GUARD, 0b11);
        if leaked {
            mask |= 1 << r;
        } else {
            mask &= !(1 << r);
        }
        self.set_bits(SHIFT_LEAKED_GUARD, 0b11, mask)
    }

    #[inline]
    pub const fn point_state(self) -> PointState {
        PointState::from_bits(self.get_bits(SHIFT_POINT_STATE, 0b11))
    }

    #[inline]
    pub const fn with_point_state(self, state: PointState) -> Self {
        self.set_bits(SHIFT_POINT_STATE, 0b11, state as u8)
    }

    #[inline]
    pub const fn h2_goaway_sent(self) -> bool {
        self.get_bits(SHIFT_H2_GOAWAY, 0b1) != 0
    }

    #[inline]
    pub const fn with_h2_goaway_sent(self, sent: bool) -> Self {
        self.set_bits(SHIFT_H2_GOAWAY, 0b1, sent as u8)
    }

    #[inline]
    pub const fn fault_flags(self) -> u8 {
        self.get_bits(SHIFT_FAULT_FLAGS, 0b111_1111)
    }

    #[inline]
    pub const fn with_fault_flag(self, flag: u8) -> Self {
        let cur = self.fault_flags();
        self.set_bits(SHIFT_FAULT_FLAGS, 0b111_1111, cur | flag)
    }

    #[inline]
    pub const fn has_fault(self, flag: u8) -> bool {
        (self.fault_flags() & flag) != 0
    }

    /// Decodes the compact 64-bit state into a human- and JSON-readable snapshot.
    pub const fn decode(self) -> DecodedState {
        DecodedState {
            replica_phase: [self.phase(0), self.phase(1)],
            in_flight: [self.in_flight(0), self.in_flight(1)],
            active_ws: [self.active_ws(0), self.active_ws(1)],
            routing_target: self.routing_target(),
            hold_gate_held: self.hold_gate_held(),
            wake_in_flight: self.wake_latch(),
            wake_rpcs_active: self.wake_rpcs_active(),
            virtax_phase: [self.vx_phase(0), self.vx_phase(1)],
            virtax_wanted: [self.vx_wanted(0), self.vx_wanted(1)],
            sluiced_alive: self.sluiced_alive(),
            sqlite_wal_epoch: self.wal_epoch(),
            wal_target: self.wal_target(),
            slo_tripped: self.slo_tripped(),
            ws_promoting: [self.ws_promoting(0), self.ws_promoting(1)],
            point_state: self.point_state(),
            h2_goaway_sent: self.h2_goaway_sent(),
        }
    }

    /// Returns `true` iff this state is a settled healthy or settled quiesced/hibernated
    /// goal state for CTL liveness verification (`AG EF SettledGoal`).
    #[inline]
    pub const fn is_settled_goal(self) -> bool {
        if !self.sluiced_alive()
            || self.hold_gate_held() != 0
            || self.wake_latch()
            || self.wake_rpcs_active() != 0
            || self.ws_promoting(0)
            || self.ws_promoting(1)
            || self.any_leaked_guard()
            || self.fault_flags() != 0
            || self.slo_tripped()
            || self.h2_goaway_sent()
        {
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
                p0.is_terminal_or_inactive()
                    && p1.is_terminal_or_inactive()
                    && (matches!(p0, ReplicaPhase::Hibernated)
                        || matches!(p1, ReplicaPhase::Hibernated))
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
    pub routing_target: RoutingTarget,
    pub hold_gate_held: u8,
    pub wake_in_flight: bool,
    pub wake_rpcs_active: u8,
    pub virtax_phase: [VirtaxPhase; 2],
    pub virtax_wanted: [VirtaxPhase; 2],
    pub sluiced_alive: bool,
    pub sqlite_wal_epoch: u8,
    pub wal_target: RoutingTarget,
    pub slo_tripped: bool,
    pub ws_promoting: [bool; 2],
    pub point_state: PointState,
    pub h2_goaway_sent: bool,
}

/// Formal safety, liveness, and protocol contract invariants verified on every reachable state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvariantId {
    /// INV-1: Zero `Machine.Stop` / `Machine.Hibernate` while `in_flight > 0 || active_ws > 0`.
    Inv1DrainFenceBeforeStopOrHibernate,
    /// INV-2: Zero new request admissions to `Draining`/`Quiesced`/`Hibernated`/`Faulted`.
    Inv2NoNonHealthyAdmission,
    /// INV-3: Zero transient-zero drain leaks across HTTP->WS upgrade promotion.
    Inv3NoTransientZeroWsPromotion,
    /// INV-4: Zero duplicate concurrent `Machine.Wake` RPCs (`wake_in_flight` single-flight).
    Inv4SingleFlightWake,
    /// INV-5: Zero Virtax `WrongPhase` RPC calls.
    Inv5NoVirtaxWrongPhase,
    /// INV-6: Zero unbounded `HoldGate` queue growth (`held <= max_held_requests`).
    Inv6BoundedHoldGateQueue,
    /// INV-7: Zero leaked `StreamGuard`/`WsGuard` counters on terminal recovery.
    Inv7NoLeakedGuardsOnRecovery,
    /// INV-8: Liveness — recovery to settled healthy/quiesced state exists from every reachable state.
    Inv8LivenessZeroDeadlocks,
    /// CTR-1: `EgressPolicy::None` always encodes to Virtax `Rules([])`, never `Everything(true)`.
    Ctr1ZeroEgressIsolation,
    /// CTR-2: `/dev/virtax-control` ABI v2 CoW accounting scales page counts by `* 4096`.
    Ctr2CowPageScale4096,
    /// CTR-3: SQLite WAL durably persists committed cutover revision across `SIGKILL` + restart.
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
            Self::Inv2NoNonHealthyAdmission => "no_non_healthy_admission",
            Self::Inv3NoTransientZeroWsPromotion => "no_transient_zero_ws_promotion",
            Self::Inv4SingleFlightWake => "single_flight_machine_wake",
            Self::Inv5NoVirtaxWrongPhase => "no_virtax_wrong_phase_rpc",
            Self::Inv6BoundedHoldGateQueue => "bounded_hold_gate_queue",
            Self::Inv7NoLeakedGuardsOnRecovery => "no_leaked_guards_on_recovery",
            Self::Inv8LivenessZeroDeadlocks => "liveness_zero_deadlocks",
            Self::Ctr1ZeroEgressIsolation => "zero_egress_isolation",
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
                "Zero new request admissions to Draining, Quiesced, Hibernated, or Faulted replicas"
            }
            Self::Inv3NoTransientZeroWsPromotion => {
                "Zero transient-zero drain leaks across HTTP->WS StreamGuard->WsGuard promotion"
            }
            Self::Inv4SingleFlightWake => {
                "Zero duplicate concurrent Machine.Wake RPCs even under client cancellation"
            }
            Self::Inv5NoVirtaxWrongPhase => {
                "Zero Virtax WrongPhase RPC calls (never Start on wanted=Running, never Remove/Hibernate before settled)"
            }
            Self::Inv6BoundedHoldGateQueue => {
                "Zero unbounded HoldGate queue growth (held <= max_held_requests)"
            }
            Self::Inv7NoLeakedGuardsOnRecovery => {
                "Zero leaked StreamGuard or WsGuard counters on terminal recovery"
            }
            Self::Inv8LivenessZeroDeadlocks => {
                "From every reachable state, recovery to a settled healthy or quiesced state exists (zero deadlocks)"
            }
            Self::Ctr1ZeroEgressIsolation => {
                "EgressPolicy::None encodes to empty Virtax Egress::Rules([]), never allow-all"
            }
            Self::Ctr2CowPageScale4096 => {
                "Kernel /dev/virtax-control CoW page counters are scaled by * 4096 bytes"
            }
            Self::Ctr3WalRevisionDurability => {
                "SQLite WAL durably retains committed cutover target across SIGKILL and restart"
            }
        }
    }
}

/// Every concrete single-bug mutation in the 20-mutant fault-injection suite.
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
    M15LeakStreamGuardOnClientAbort,
    M16LeakWsGuardOnWsClose,
    M17DeadlockMissingSigkillReconcile,
    M18EgressNoneEncodesAllowAll,
    M19SkipCowPageScale4096,
    M20LoseWalRevisionOnSigkill,
}

/// Actions labeling directed transitions in the state-space graph and BFS counterexamples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Initial,
    AdmitHttpGrpc(u8),
    CompleteHttpGrpc(u8),
    AbortHttpGrpc(u8),
    StartWsUpgrade(u8),
    FinishWsUpgrade(u8),
    CloseWs(u8),
    HoldGateArrive,
    HoldGateClientCancel,
    DispatchWakeRpc(u8),
    HoldGateRelease,
    CreateMachine(u8),
    StartMachineSpurious(u8),
    VirtaxSettle(u8),
    BeaconPromoteHealthy(u8),
    ReplicaStartupFault(u8),
    StartCanarySplit,
    TripCanarySlo,
    AutoRollbackCanary,
    AtomicCutover(u8),
    SendH2Goaway(u8),
    FinishDrain(u8),
    StopMachine(u8),
    RemoveMachine(u8),
    BeginHibernateService,
    HibernateMachine(u8),
    CapturePointStart,
    PointReadyAndPin,
    PointDrillPromoteGolden,
    PointUnpinAndGc,
    SigkillSluiced,
    RestartSluiced,
}

impl Action {
    pub fn label(self) -> String {
        match self {
            Self::Initial => "Initial".to_owned(),
            Self::AdmitHttpGrpc(r) => format!("AdmitHttpGrpc(v{})", r + 1),
            Self::CompleteHttpGrpc(r) => format!("CompleteHttpGrpc(v{})", r + 1),
            Self::AbortHttpGrpc(r) => format!("AbortHttpGrpc(v{})", r + 1),
            Self::StartWsUpgrade(r) => format!("StartWsUpgrade(v{})", r + 1),
            Self::FinishWsUpgrade(r) => format!("FinishWsUpgrade(v{})", r + 1),
            Self::CloseWs(r) => format!("CloseWs(v{})", r + 1),
            Self::HoldGateArrive => "HoldGateArrive".to_owned(),
            Self::HoldGateClientCancel => "HoldGateClientCancel".to_owned(),
            Self::DispatchWakeRpc(r) => format!("DispatchWakeRpc(v{})", r + 1),
            Self::HoldGateRelease => "HoldGateRelease".to_owned(),
            Self::CreateMachine(r) => format!("CreateMachine(v{})", r + 1),
            Self::StartMachineSpurious(r) => format!("Machine.Start(v{})", r + 1),
            Self::VirtaxSettle(r) => format!("VirtaxSettle(v{})", r + 1),
            Self::BeaconPromoteHealthy(r) => format!("BeaconPromoteHealthy(v{})", r + 1),
            Self::ReplicaStartupFault(r) => format!("ReplicaStartupFault(v{})", r + 1),
            Self::StartCanarySplit => "StartCanarySplit".to_owned(),
            Self::TripCanarySlo => "TripCanarySlo".to_owned(),
            Self::AutoRollbackCanary => "AutoRollbackCanary".to_owned(),
            Self::AtomicCutover(r) => format!("AtomicCutover(->v{})", r + 1),
            Self::SendH2Goaway(r) => format!("SendH2Goaway(v{})", r + 1),
            Self::FinishDrain(r) => format!("FinishDrain(v{})", r + 1),
            Self::StopMachine(r) => format!("Machine.Stop(v{})", r + 1),
            Self::RemoveMachine(r) => format!("Machine.Remove(v{})", r + 1),
            Self::BeginHibernateService => "BeginHibernateService".to_owned(),
            Self::HibernateMachine(r) => format!("Machine.Hibernate(v{})", r + 1),
            Self::CapturePointStart => "CapturePointStart".to_owned(),
            Self::PointReadyAndPin => "PointReadyAndPin".to_owned(),
            Self::PointDrillPromoteGolden => "PointDrillPromoteGolden".to_owned(),
            Self::PointUnpinAndGc => "PointUnpinAndGc".to_owned(),
            Self::SigkillSluiced => "SigkillSluiced".to_owned(),
            Self::RestartSluiced => "RestartSluiced".to_owned(),
        }
    }
}

/// Evaluates all safety and protocol contract invariants on `state`.
///
/// Returns `Some(InvariantId)` on the first violated invariant, or `None` if all hold.
#[inline]
pub fn check_safety_invariants(state: CompactState, cfg: ModelConfig) -> Option<InvariantId> {
    // INV-1: Zero Machine.Stop / Machine.Hibernate while in_flight > 0 || active_ws > 0.
    if state.has_fault(FAULT_DRAIN_FENCE) {
        return Some(InvariantId::Inv1DrainFenceBeforeStopOrHibernate);
    }

    // INV-2: Zero new request admissions to Draining/Quiesced/Hibernated/Faulted.
    if state.has_fault(FAULT_BAD_ADMISSION) {
        return Some(InvariantId::Inv2NoNonHealthyAdmission);
    }

    for r in 0..2 {
        let active = state.total_active(r);
        if active > 0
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

    // INV-3: Zero transient-zero drain leaks across HTTP->WS upgrade promotion.
    if state.has_fault(FAULT_TRANSIENT_ZERO_WS) {
        return Some(InvariantId::Inv3NoTransientZeroWsPromotion);
    }
    for r in 0..2 {
        if state.ws_promoting(r) && state.total_active(r) == 0 {
            return Some(InvariantId::Inv3NoTransientZeroWsPromotion);
        }
    }

    // INV-4: Zero duplicate concurrent Machine.Wake RPCs.
    if state.wake_rpcs_active() > 1 {
        return Some(InvariantId::Inv4SingleFlightWake);
    }

    // INV-5: Zero Virtax WrongPhase RPC calls.
    if state.has_fault(FAULT_WRONG_PHASE) {
        return Some(InvariantId::Inv5NoVirtaxWrongPhase);
    }

    // INV-6: Zero unbounded HoldGate queue growth.
    if state.hold_gate_held() > cfg.max_held_requests {
        return Some(InvariantId::Inv6BoundedHoldGateQueue);
    }

    // INV-7: Zero leaked StreamGuard/WsGuard counters on terminal recovery.
    if state.any_leaked_guard() {
        return Some(InvariantId::Inv7NoLeakedGuardsOnRecovery);
    }
    for r in 0..2 {
        if state.phase(r).is_terminal_or_inactive() && state.total_active(r) > 0 {
            return Some(InvariantId::Inv7NoLeakedGuardsOnRecovery);
        }
    }

    // CTR-1: EgressPolicy::None zero-egress isolation contract.
    if state.has_fault(FAULT_EGRESS_ALLOW_ALL) {
        return Some(InvariantId::Ctr1ZeroEgressIsolation);
    }

    // CTR-2: /dev/virtax-control ABI v2 *4096 page scaling contract.
    if state.has_fault(FAULT_PAGE_SCALE_4096) {
        return Some(InvariantId::Ctr2CowPageScale4096);
    }

    // CTR-3: SQLite WAL revision durability across SIGKILL + restart.
    if state.has_fault(FAULT_WAL_REVISION_LOST) {
        return Some(InvariantId::Ctr3WalRevisionDurability);
    }

    None
}

/// Encodes Sluice `EgressPolicy::None` to Virtax egress allow-all boolean (`false` in clean model).
#[inline]
const fn egress_none_allows_everything(mutant: Option<MutantId>) -> bool {
    matches!(mutant, Some(MutantId::M18EgressNoneEncodesAllowAll))
}

/// Converts `/dev/virtax-control` ABI v2 page count to bytes (`pages * 4096` in clean model).
#[inline]
const fn cow_pages_to_bytes(pages: u64, mutant: Option<MutantId>) -> u64 {
    match mutant {
        Some(MutantId::M19SkipCowPageScale4096) => pages,
        _ => pages * 4096,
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
            if vx_p == VirtaxPhase::Hibernated && vx_w == VirtaxPhase::Running {
                let rpcs = state.wake_rpcs_active().saturating_sub(1);
                next = next.with_wake_rpcs_active(rpcs);
                if rpcs == 0 && next.hold_gate_held() == 0 && next.routing_target() != RoutingTarget::NoneHeld {
                    next = next.with_wake_latch(false);
                }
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
            .with_ws_promoting(0, false)
            .with_ws_promoting(1, false)
            .with_hold_gate_held(0)
            .with_h2_goaway_sent(false)
            .with_slo_tripped(false);

        // M20: WAL failed to persist committed cutover target before SIGKILL.
        if matches!(mutant, Some(MutantId::M20LoseWalRevisionOnSigkill))
            && state.wal_target() != state.routing_target()
        {
            next = next.with_fault_flag(FAULT_WAL_REVISION_LOST);
        }

        let restored_target = state.wal_target();
        next = next.with_routing_target(restored_target);

        // Unverified candidate Points are discarded on restart; GoldenDrilled survives via WAL.
        if matches!(
            state.point_state(),
            PointState::Capturing | PointState::PinnedUndrilled
        ) {
            next = next.with_point_state(PointState::None);
        }

        // Reconcile each VM against authoritative Virtax (phase, wanted).
        let mut any_waking = false;
        for r in 0..2usize {
            let vx_p = next.vx_phase(r);
            let vx_w = next.vx_wanted(r);
            let reconciled = match (vx_p, vx_w) {
                (VirtaxPhase::Running, VirtaxPhase::Running) => {
                    if restored_target.routes_to(r) {
                        ReplicaPhase::Healthy
                    } else if next.phase(r) == ReplicaPhase::Warming {
                        ReplicaPhase::Warming
                    } else if next.phase(r) == ReplicaPhase::Healthy {
                        ReplicaPhase::Healthy
                    } else {
                        ReplicaPhase::Quiesced
                    }
                }
                (VirtaxPhase::Hibernated, VirtaxPhase::Running) => {
                    any_waking = true;
                    ReplicaPhase::Warming
                }
                (VirtaxPhase::Stopped, VirtaxPhase::Running) => ReplicaPhase::Warming,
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
        } else if matches!(mutant, Some(MutantId::M17DeadlockMissingSigkillReconcile))
            && restored_target == RoutingTarget::NoneHeld
            && state.wake_latch()
        {
            // M17: restart fails to clear wedged wake_latch and strands the hibernated replica
            // in Faulted without recovery after in-memory wake_tx died on SIGKILL (liveness deadlock).
            next = next.with_wake_latch(true).with_wake_rpcs_active(0);
            for r in 0..2usize {
                if next.vx_phase(r) == VirtaxPhase::Hibernated {
                    next = next.with_phase(r, ReplicaPhase::Faulted);
                }
            }
        } else {
            next = next.with_wake_latch(false).with_wake_rpcs_active(0);
        }

        out.push((Action::RestartSluiced, next));
        return;
    }

    // -------------------------------------------------------------------------
    // 3. Data plane: HTTP/gRPC/SSE admissions, completions, aborts & WS upgrades
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let inf = state.in_flight(r);
        let ws = state.active_ws(r);
        let promoting = state.ws_promoting(r);

        // 3a. AdmitHttpGrpc(r)
        if target.routes_to(r) && inf < cfg.max_in_flight {
            if ph.accepts_new_traffic() {
                out.push((Action::AdmitHttpGrpc(r as u8), state.with_in_flight(r, inf + 1)));
            } else if matches!(mutant, Some(MutantId::M05CutoverMarkDrainingBeforeArcSwap))
                && ph == ReplicaPhase::Draining
            {
                // Stale routing snapshot still targets a replica already marked Draining.
                let next = state
                    .with_in_flight(r, inf + 1)
                    .with_fault_flag(FAULT_BAD_ADMISSION);
                out.push((Action::AdmitHttpGrpc(r as u8), next));
            }
        }

        // M03: Broken admission check allows new traffic to Draining replicas.
        if matches!(mutant, Some(MutantId::M03AllowDrainingAdmission))
            && ph == ReplicaPhase::Draining
            && inf < cfg.max_in_flight
        {
            let next = state
                .with_in_flight(r, inf + 1)
                .with_fault_flag(FAULT_BAD_ADMISSION);
            out.push((Action::AdmitHttpGrpc(r as u8), next));
        }

        // M04: Broken admission check allows traffic to Quiesced/Hibernated/Faulted replicas.
        if matches!(mutant, Some(MutantId::M04AllowQuiescedOrHibernatedAdmission))
            && ph.is_terminal_or_inactive()
            && state.vx_phase(r) != VirtaxPhase::Absent
            && inf < cfg.max_in_flight
        {
            let next = state
                .with_in_flight(r, inf + 1)
                .with_fault_flag(FAULT_BAD_ADMISSION);
            out.push((Action::AdmitHttpGrpc(r as u8), next));
        }

        // 3b. CompleteHttpGrpc(r) — clean stream finish
        let min_inf_for_complete = if promoting { 2 } else { 1 };
        if inf >= min_inf_for_complete {
            out.push((
                Action::CompleteHttpGrpc(r as u8),
                state.with_in_flight(r, inf - 1),
            ));
        }

        // 3c. AbortHttpGrpc(r) — abrupt client disconnect / TCP RST
        if inf >= min_inf_for_complete {
            let next = if matches!(mutant, Some(MutantId::M15LeakStreamGuardOnClientAbort)) {
                // M15: forgets to drop StreamGuard counter on client abort.
                state.with_leaked_guard(r, true)
            } else {
                state.with_in_flight(r, inf - 1)
            };
            out.push((Action::AbortHttpGrpc(r as u8), next));
        }

        // 3d. StartWsUpgrade(r) — HTTP 101 StreamGuard -> WsGuard promotion step 1
        if !promoting && inf > 0 && ws < cfg.max_ws {
            let next = if matches!(mutant, Some(MutantId::M06TransientZeroWsPromotion)) {
                // M06: drops StreamGuard BEFORE incrementing active_ws -> transient zero window!
                let n = state.with_in_flight(r, inf - 1).with_ws_promoting(r, true);
                if n.total_active(r) == 0 {
                    n.with_fault_flag(FAULT_TRANSIENT_ZERO_WS)
                } else {
                    n
                }
            } else {
                // Clean: increments active_ws FIRST while StreamGuard is still live (total_active >= 2).
                state.with_active_ws(r, ws + 1).with_ws_promoting(r, true)
            };
            out.push((Action::StartWsUpgrade(r as u8), next));
        }

        // 3e. FinishWsUpgrade(r) — HTTP 101 promotion step 2
        if promoting {
            let next = if matches!(mutant, Some(MutantId::M06TransientZeroWsPromotion)) {
                state.with_active_ws(r, ws + 1).with_ws_promoting(r, false)
            } else {
                state.with_in_flight(r, inf - 1).with_ws_promoting(r, false)
            };
            out.push((Action::FinishWsUpgrade(r as u8), next));
        }

        // 3f. CloseWs(r) — WebSocket close / WsGuard::Drop
        let min_ws_for_close = if promoting { 2 } else { 1 };
        if ws >= min_ws_for_close {
            let next = if matches!(mutant, Some(MutantId::M16LeakWsGuardOnWsClose)) {
                // M16: forgets to decrement active_ws on WS close.
                state.with_leaked_guard(r, true)
            } else {
                state.with_active_ws(r, ws - 1)
            };
            out.push((Action::CloseWs(r as u8), next));
        }
    }

    // -------------------------------------------------------------------------
    // 4. HoldGate: bounded single-flight cold request queue & Machine.Wake
    // -------------------------------------------------------------------------
    let held = state.hold_gate_held();
    if target == RoutingTarget::NoneHeld {
        let cap_allows = if matches!(mutant, Some(MutantId::M14MissingHoldGateCap)) {
            held < cfg.max_held_requests.saturating_add(1)
        } else {
            held < cfg.max_held_requests
        };
        if cap_allows {
            let mut next = state.with_hold_gate_held(held + 1);
            if matches!(mutant, Some(MutantId::M09MissingWakeSingleFlightLatch)) {
                // M09: fires Machine.Wake per arriving request with no single-flight latch.
                if let Some(hib_r) = find_settled_hibernated_or_waking(state) {
                    let rpcs = (state.wake_rpcs_active() + 1).min(3);
                    next = next
                        .with_wake_latch(true)
                        .with_wake_rpcs_active(rpcs)
                        .with_vx_wanted(hib_r, VirtaxPhase::Running)
                        .with_phase(hib_r, ReplicaPhase::Warming);
                }
            } else if !state.wake_latch() {
                if matches!(mutant, Some(MutantId::M08ResetWakeInFlightOnClientDrop))
                    && state.wake_rpcs_active() > 0
                {
                    // M08: wake_latch was cleared by client drop while wake RPC was still active,
                    // causing a duplicate concurrent Machine.Wake RPC!
                    let rpcs = (state.wake_rpcs_active() + 1).min(3);
                    next = next.with_wake_latch(true).with_wake_rpcs_active(rpcs);
                } else {
                    next = next.with_wake_latch(true);
                }
            }
            out.push((Action::HoldGateArrive, next));
        }

        // DispatchWakeRpc(r): orchestrator single-flight wake handler pops wake_tx and calls Machine.Wake.
        for r in 0..2usize {
            let is_settled_hib = state.phase(r) == ReplicaPhase::Hibernated
                && state.vx_phase(r) == VirtaxPhase::Hibernated
                && state.vx_wanted(r) == VirtaxPhase::Hibernated;

            let m17_wedged = matches!(mutant, Some(MutantId::M17DeadlockMissingSigkillReconcile))
                && held == 0
                && state.wake_latch()
                && state.wake_rpcs_active() == 0;

            if is_settled_hib
                && state.wake_latch()
                && state.wake_rpcs_active() == 0
                && !m17_wedged
                && held > 0
            {
                let next = state
                    .with_vx_wanted(r, VirtaxPhase::Running)
                    .with_phase(r, ReplicaPhase::Warming)
                    .with_wake_rpcs_active(1);
                out.push((Action::DispatchWakeRpc(r as u8), next));
            } else if matches!(mutant, Some(MutantId::M13WakeNonHibernatedMachine))
                && state.wake_latch()
                && state.vx_phase(r) == VirtaxPhase::Running
            {
                // M13: calls Machine.Wake on a Running (non-hibernated) VM -> Virtax WrongPhase.
                let next = state.with_fault_flag(FAULT_WRONG_PHASE);
                out.push((Action::DispatchWakeRpc(r as u8), next));
            }
        }
    }

    // HoldGateClientCancel: client disconnects/times out while held.
    if held > 0 {
        let mut next = state.with_hold_gate_held(held - 1);
        if held == 1 {
            if matches!(mutant, Some(MutantId::M08ResetWakeInFlightOnClientDrop)) {
                // M08: clears wake_latch even while wake_rpcs_active == 1!
                next = next.with_wake_latch(false);
            } else if state.wake_rpcs_active() == 0
                && !matches!(mutant, Some(MutantId::M17DeadlockMissingSigkillReconcile))
            {
                // Safe to release latch only when no Machine.Wake RPC is active.
                next = next.with_wake_latch(false);
            }
        }
        out.push((Action::HoldGateClientCancel, next));
    }

    // HoldGateRelease: once routing_target has a healthy replica, release held requests.
    if held > 0 && target != RoutingTarget::NoneHeld {
        let mut next = state.with_hold_gate_held(held - 1);
        if held == 1 && next.wake_rpcs_active() == 0 {
            next = next.with_wake_latch(false);
        }
        out.push((Action::HoldGateRelease, next));
    }

    // -------------------------------------------------------------------------
    // 5. VM provisioning, Virtax RPCs, Readiness Beacons & Startup Faults
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let vx_p = state.vx_phase(r);
        let vx_w = state.vx_wanted(r);

        // 5a. CreateMachine(r): provision new VM on Virtax (sets wanted=Running automatically).
        if target != RoutingTarget::NoneHeld
            && vx_p == VirtaxPhase::Absent
            && vx_w == VirtaxPhase::Absent
            && state.total_active(r) == 0
        {
            let mut next = state
                .with_phase(r, ReplicaPhase::Warming)
                .with_vx_phase(r, VirtaxPhase::Stopped)
                .with_vx_wanted(r, VirtaxPhase::Running);
            if egress_none_allows_everything(mutant) {
                next = next.with_fault_flag(FAULT_EGRESS_ALLOW_ALL);
            }
            out.push((Action::CreateMachine(r as u8), next));
        }

        // M10: Spurious Machine.Start immediately after Machine.Create while wanted == Running.
        if matches!(mutant, Some(MutantId::M10CallStartAfterCreate))
            && vx_p == VirtaxPhase::Stopped
            && vx_w == VirtaxPhase::Running
        {
            let next = state.with_fault_flag(FAULT_WRONG_PHASE);
            out.push((Action::StartMachineSpurious(r as u8), next));
        }

        // 5b. BeaconPromoteHealthy(r): verified sluice-guestd/hostd beacon promotes Warming -> Healthy.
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
                    .bump_wal_epoch(cfg.max_wal_epoch);
                if next.hold_gate_held() == 0 && next.wake_rpcs_active() == 0 {
                    next = next.with_wake_latch(false);
                }
            }
            out.push((Action::BeaconPromoteHealthy(r as u8), next));
        }

        // 5c. ReplicaStartupFault(r): newly provisioned non-routed replica faults before promotion.
        if ph == ReplicaPhase::Warming
            && !target.routes_to(r)
            && target != RoutingTarget::NoneHeld
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && state.total_active(r) == 0
        {
            let next = state.with_phase(r, ReplicaPhase::Faulted);
            out.push((Action::ReplicaStartupFault(r as u8), next));
        }
    }

    // -------------------------------------------------------------------------
    // 6. Atomic ArcSwap Cutover, Weighted Canary Split & SLO Circuit-Breaker Rollback
    // -------------------------------------------------------------------------
    if target == RoutingTarget::V1Only
        && state.phase(0) == ReplicaPhase::Healthy
        && state.phase(1) == ReplicaPhase::Healthy
        && !state.slo_tripped()
    {
        let next = state
            .with_routing_target(RoutingTarget::CanarySplit)
            .with_wal_target(RoutingTarget::CanarySplit)
            .bump_wal_epoch(cfg.max_wal_epoch);
        out.push((Action::StartCanarySplit, next));
    }

    if target == RoutingTarget::CanarySplit && !state.slo_tripped() {
        out.push((Action::TripCanarySlo, state.with_slo_tripped(true)));
    }

    if target == RoutingTarget::CanarySplit && state.phase(0) == ReplicaPhase::Healthy {
        // Atomic ArcSwap back to V1Only FIRST, then mark canary v2 Draining.
        let next = state
            .with_routing_target(RoutingTarget::V1Only)
            .with_wal_target(RoutingTarget::V1Only)
            .bump_wal_epoch(cfg.max_wal_epoch)
            .with_slo_tripped(false)
            .with_phase(1, ReplicaPhase::Draining);
        out.push((Action::AutoRollbackCanary, next));
    }

    for to_r in 0..2usize {
        let old_r = 1 - to_r;
        let dst_target = RoutingTarget::for_single_replica(to_r);
        if target != RoutingTarget::NoneHeld
            && target != dst_target
            && state.phase(to_r) == ReplicaPhase::Healthy
            && state.vx_phase(to_r) == VirtaxPhase::Running
            && state.vx_wanted(to_r) == VirtaxPhase::Running
            && !state.ws_promoting(old_r)
        {
            if matches!(mutant, Some(MutantId::M05CutoverMarkDrainingBeforeArcSwap))
                && state.phase(old_r) == ReplicaPhase::Healthy
            {
                // M05: marks old replica Draining BEFORE swapping ArcSwap routing_target!
                let next = state.with_phase(old_r, ReplicaPhase::Draining);
                out.push((Action::AtomicCutover(to_r as u8), next));
            } else {
                let mut next = state
                    .with_routing_target(dst_target)
                    .with_slo_tripped(false);
                if !matches!(mutant, Some(MutantId::M20LoseWalRevisionOnSigkill)) {
                    next = next
                        .with_wal_target(dst_target)
                        .bump_wal_epoch(cfg.max_wal_epoch);
                }
                if state.phase(old_r) == ReplicaPhase::Healthy {
                    next = next.with_phase(old_r, ReplicaPhase::Draining);
                }
                out.push((Action::AtomicCutover(to_r as u8), next));
            }
        }
    }

    // -------------------------------------------------------------------------
    // 7. RFC 9113 Two-Step GOAWAY, Mechanical Drain Fence, Stop, Remove & Hibernate
    // -------------------------------------------------------------------------
    for r in 0..2usize {
        let ph = state.phase(r);
        let vx_p = state.vx_phase(r);
        let vx_w = state.vx_wanted(r);
        let active = state.total_active(r);
        let promoting = state.ws_promoting(r);

        // 7a. SendH2Goaway(r) during graceful drain.
        if ph == ReplicaPhase::Draining && active > 0 && !state.h2_goaway_sent() {
            out.push((Action::SendH2Goaway(r as u8), state.with_h2_goaway_sent(true)));
        }

        // 7b. FinishDrain(r): Draining -> Quiesced strictly once in_flight == 0 && active_ws == 0.
        if ph == ReplicaPhase::Draining && active == 0 && !promoting {
            let next = state
                .with_phase(r, ReplicaPhase::Quiesced)
                .with_h2_goaway_sent(false);
            out.push((Action::FinishDrain(r as u8), next));
        }

        // 7c. StopMachine(r): stop retired Quiesced or Faulted VM while other replica serves.
        let can_stop_clean = target != RoutingTarget::NoneHeld
            && !target.routes_to(r)
            && matches!(ph, ReplicaPhase::Quiesced | ReplicaPhase::Faulted)
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && active == 0
            && !promoting;

        if can_stop_clean {
            let next = state
                .with_phase(r, ReplicaPhase::Quiesced)
                .with_vx_wanted(r, VirtaxPhase::Stopped);
            out.push((Action::StopMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M01RemoveStopDrainFence))
            && ph == ReplicaPhase::Draining
            && active > 0
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M01: stops VM without waiting for drain fence (in_flight/active_ws > 0).
            let next = state
                .with_vx_wanted(r, VirtaxPhase::Stopped)
                .with_fault_flag(FAULT_DRAIN_FENCE);
            out.push((Action::StopMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M07DrainIgnoresActiveWs))
            && ph == ReplicaPhase::Draining
            && state.in_flight(r) == 0
            && state.active_ws(r) > 0
            && !promoting
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M07: drain fence checks only in_flight == 0 and stops VM while WebSockets are live!
            let next = state
                .with_vx_wanted(r, VirtaxPhase::Stopped)
                .with_fault_flag(FAULT_DRAIN_FENCE);
            out.push((Action::StopMachine(r as u8), next));
        }

        // 7d. RemoveMachine(r): requires settled Stopped (phase == Stopped && wanted == Stopped).
        if matches!(ph, ReplicaPhase::Quiesced | ReplicaPhase::Faulted)
            && vx_p == VirtaxPhase::Stopped
            && vx_w == VirtaxPhase::Stopped
            && active == 0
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
        {
            // M11: calls Machine.Remove before Virtax settles Stopped (WrongPhase).
            let next = state.with_fault_flag(FAULT_WRONG_PHASE);
            out.push((Action::RemoveMachine(r as u8), next));
        }

        // 7e. HibernateMachine(r): requires NoneHeld, Quiesced, settled Running, and drained.
        if target == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Quiesced
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
            && active == 0
            && !promoting
        {
            let next = state
                .with_phase(r, ReplicaPhase::Hibernated)
                .with_vx_wanted(r, VirtaxPhase::Hibernated);
            out.push((Action::HibernateMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M02RemoveHibernateDrainFence))
            && target == RoutingTarget::NoneHeld
            && ph == ReplicaPhase::Draining
            && active > 0
            && vx_p == VirtaxPhase::Running
            && vx_w == VirtaxPhase::Running
        {
            // M02: calls Machine.Hibernate while active HTTP/WS streams are still open.
            let next = state
                .with_phase(r, ReplicaPhase::Hibernated)
                .with_vx_wanted(r, VirtaxPhase::Hibernated)
                .with_fault_flag(FAULT_DRAIN_FENCE);
            out.push((Action::HibernateMachine(r as u8), next));
        } else if matches!(mutant, Some(MutantId::M12OmitSettledBeforeHibernate))
            && !state.vx_settled(r)
            && vx_w == VirtaxPhase::Running
        {
            // M12: calls Machine.Hibernate before machine settles Running (WrongPhase).
            let next = state.with_fault_flag(FAULT_WRONG_PHASE);
            out.push((Action::HibernateMachine(r as u8), next));
        }
    }

    // 7f. BeginHibernateService: transition single active revision to NoneHeld + Draining.
    if let Some(active_r) = single_active_replica(target) {
        let other_r = 1 - active_r;
        let other_cleared = state.vx_phase(other_r) == VirtaxPhase::Absent
            && state.vx_wanted(other_r) == VirtaxPhase::Absent
            && state.total_active(other_r) == 0;
        if other_cleared
            && state.phase(active_r) == ReplicaPhase::Healthy
            && state.vx_phase(active_r) == VirtaxPhase::Running
            && state.vx_wanted(active_r) == VirtaxPhase::Running
        {
            let next = state
                .with_routing_target(RoutingTarget::NoneHeld)
                .with_wal_target(RoutingTarget::NoneHeld)
                .bump_wal_epoch(cfg.max_wal_epoch)
                .with_phase(active_r, ReplicaPhase::Draining);
            out.push((Action::BeginHibernateService, next));
        }
    }

    // -------------------------------------------------------------------------
    // 8. Golden Point capture, kernel ABI v2 *4096 CoW verification, pin & drill
    // -------------------------------------------------------------------------
    let has_settled_healthy = (0..2).any(|r| {
        state.phase(r) == ReplicaPhase::Healthy
            && state.vx_phase(r) == VirtaxPhase::Running
            && state.vx_wanted(r) == VirtaxPhase::Running
    });
    match state.point_state() {
        PointState::None if has_settled_healthy => {
            // Verify /dev/virtax-control ABI v2 page-to-byte conversion (64 MiB = 16,384 pages).
            const SAMPLE_COW_PAGES: u64 = 16_384;
            const EXPECTED_BYTES: u64 = SAMPLE_COW_PAGES * 4096;
            let reported_bytes = cow_pages_to_bytes(SAMPLE_COW_PAGES, mutant);
            let mut next = state.with_point_state(PointState::Capturing);
            if reported_bytes != EXPECTED_BYTES {
                next = next.with_fault_flag(FAULT_PAGE_SCALE_4096);
            }
            out.push((Action::CapturePointStart, next));
        }
        PointState::Capturing => {
            out.push((
                Action::PointReadyAndPin,
                state.with_point_state(PointState::PinnedUndrilled),
            ));
        }
        PointState::PinnedUndrilled => {
            out.push((
                Action::PointDrillPromoteGolden,
                state.with_point_state(PointState::GoldenDrilled),
            ));
        }
        PointState::GoldenDrilled => {
            out.push((
                Action::PointUnpinAndGc,
                state.with_point_state(PointState::None),
            ));
        }
        _ => {}
    }

    // -------------------------------------------------------------------------
    // 9. Sudden SIGKILL of sluiced at any live control-plane state
    // -------------------------------------------------------------------------
    let crashed = state
        .with_sluiced_alive(false)
        .with_in_flight(0, 0)
        .with_in_flight(1, 0)
        .with_active_ws(0, 0)
        .with_active_ws(1, 0)
        .with_ws_promoting(0, false)
        .with_ws_promoting(1, false)
        .with_hold_gate_held(0)
        .with_h2_goaway_sent(false);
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
const fn find_settled_hibernated_or_waking(state: CompactState) -> Option<usize> {
    if matches!(state.vx_phase(0), VirtaxPhase::Hibernated) {
        Some(0)
    } else if matches!(state.vx_phase(1), VirtaxPhase::Hibernated) {
        Some(1)
    } else {
        None
    }
}
