use std::sync::{Arc, Mutex, PoisonError};

use sluice_proto::{CowSnapshot, DropsSnapshot};

use crate::error::CtrlError;

/// Pluggable host kernel telemetry source for CoW memory and eBPF packet drop snapshots.
pub trait TelemetryProvider: Send + Sync + 'static {
    fn read_cow(&self) -> Result<CowSnapshot, CtrlError>;
    fn read_drops(&self) -> Result<DropsSnapshot, CtrlError>;
}

/// Reads live `/dev/virtax-control` ABI v2 ioctls and unpinned `VIRTAX_DROPS` eBPF maps via `sluice-sys`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostKernelTelemetryProvider;

impl TelemetryProvider for HostKernelTelemetryProvider {
    fn read_cow(&self) -> Result<CowSnapshot, CtrlError> {
        sluice_sys::abi::read_cow_snapshot()
            .map_err(|err| CtrlError::TelemetryUnavailable(err.to_string()))
    }

    fn read_drops(&self) -> Result<DropsSnapshot, CtrlError> {
        sluice_sys::ebpf::read_virtax_drops()
            .map_err(|err| CtrlError::TelemetryUnavailable(err.to_string()))
    }
}

/// Deterministic in-memory telemetry provider for tests and local development without `/dev/virtax-control`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryTelemetryProvider {
    cow: Arc<Mutex<Option<CowSnapshot>>>,
    drops: Arc<Mutex<Option<DropsSnapshot>>>,
}

impl InMemoryTelemetryProvider {
    pub fn new(cow: Option<CowSnapshot>, drops: Option<DropsSnapshot>) -> Self {
        Self {
            cow: Arc::new(Mutex::new(cow)),
            drops: Arc::new(Mutex::new(drops)),
        }
    }

    pub fn set_cow(&self, snapshot: Option<CowSnapshot>) {
        *self.cow.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    pub fn set_drops(&self, snapshot: Option<DropsSnapshot>) {
        *self.drops.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
    }
}

impl TelemetryProvider for InMemoryTelemetryProvider {
    fn read_cow(&self) -> Result<CowSnapshot, CtrlError> {
        self.cow
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| CtrlError::TelemetryUnavailable("no CoW snapshot configured".to_owned()))
    }

    fn read_drops(&self) -> Result<DropsSnapshot, CtrlError> {
        self.drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                CtrlError::TelemetryUnavailable("no drops snapshot configured".to_owned())
            })
    }
}
