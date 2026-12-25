use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sluice_proto::{ReceiptEvent, ReceiptEventKind};
use tokio::sync::broadcast;

use crate::error::CtrlError;
use crate::store::StateStore;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Persists `ReceiptEvent` entries to SQLite WAL and fans them out to live SSE subscribers.
#[derive(Clone)]
pub struct EventBus {
    store: Arc<StateStore>,
    tx: broadcast::Sender<ReceiptEvent>,
}

impl std::fmt::Debug for EventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBus").finish_non_exhaustive()
    }
}

impl EventBus {
    pub fn new(store: Arc<StateStore>) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self { store, tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ReceiptEvent> {
        self.tx.subscribe()
    }

    pub fn emit(
        &self,
        service: &str,
        kind: ReceiptEventKind,
        machine_id: Option<String>,
        revision_id: Option<String>,
        detail: serde_json::Value,
    ) -> Result<ReceiptEvent, CtrlError> {
        let event = self.store.append_event(
            now_unix_ms(),
            service,
            kind,
            machine_id,
            revision_id,
            detail,
        )?;
        let _ = self.tx.send(event.clone());
        Ok(event)
    }

    pub fn list_events(
        &self,
        after_seq: Option<u64>,
        service_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.store.list_events(after_seq, service_filter, limit)
    }

    pub fn list_events_filtered(
        &self,
        after_seq: Option<u64>,
        service_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.store
            .list_events_filtered(after_seq, service_filter, kind_filter, limit)
    }

    pub fn list_recent_events(
        &self,
        service_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.store.list_recent_events(service_filter, limit)
    }

    pub fn list_recent_events_filtered(
        &self,
        service_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.store
            .list_recent_events_filtered(service_filter, kind_filter, limit)
    }
}
