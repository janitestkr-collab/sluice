use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rusqlite::{Connection, OptionalExtension, params};
use sluice_proto::{ReceiptEvent, ReceiptEventKind, ReplicaPhase, ServiceSpec, TransportMode};

use crate::error::CtrlError;

/// Persisted service control-plane state stored in SQLite WAL.
#[derive(Debug, Clone)]
pub struct StoredService {
    pub spec: ServiceSpec,
    pub active_revision: String,
    pub canary_revision: Option<String>,
    pub canary_weight: u32,
    pub sticky_header: Option<String>,
    pub sticky_mode: Option<String>,
    pub golden_point_id: Option<String>,
    pub golden_source_disk_id: Option<String>,
    pub base_image: String,
    pub updated_at_ms: u64,
}

/// Persisted replica record stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReplica {
    pub machine_id: String,
    pub service_name: String,
    pub revision_id: String,
    pub role: String,
    pub overlay_ip: Ipv4Addr,
    pub app_port: u16,
    pub phase: ReplicaPhase,
    pub origin_point_id: Option<String>,
    pub boot_disk_id: Option<String>,
    pub transport: TransportMode,
    pub created_at_ms: u64,
}

/// Persisted Point metadata stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPoint {
    pub point_id: String,
    pub service_name: String,
    pub revision_id: String,
    pub frozen_disk_id: String,
    pub pinned: bool,
    pub drill_passed: bool,
    pub is_golden: bool,
    pub created_at_ms: u64,
}

/// Persisted pre-copied DiskBank entry stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDiskBankEntry {
    pub disk_id: String,
    pub service_name: String,
    pub point_id: String,
    pub created_at_ms: u64,
}

/// Crash-safe SQLite WAL state store for `sluiced`.
pub struct StateStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for StateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateStore").finish_non_exhaustive()
    }
}

impl StateStore {
    /// Opens a file-backed SQLite database configured with `journal_mode=WAL` and `synchronous=FULL`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CtrlError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    /// Opens an in-memory SQLite database for ephemeral unit tests.
    pub fn open_in_memory() -> Result<Self, CtrlError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, CtrlError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS services (
                name TEXT PRIMARY KEY,
                spec_json TEXT NOT NULL,
                active_revision TEXT NOT NULL,
                canary_revision TEXT,
                canary_weight INTEGER NOT NULL DEFAULT 0,
                sticky_header TEXT,
                sticky_mode TEXT,
                golden_point_id TEXT,
                golden_source_disk_id TEXT,
                base_image TEXT NOT NULL DEFAULT '',
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS replicas (
                machine_id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                revision_id TEXT NOT NULL,
                role TEXT NOT NULL,
                overlay_ip TEXT NOT NULL,
                app_port INTEGER NOT NULL,
                phase INTEGER NOT NULL,
                origin_point_id TEXT,
                boot_disk_id TEXT,
                transport TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS points (
                point_id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                revision_id TEXT NOT NULL,
                frozen_disk_id TEXT NOT NULL,
                pinned INTEGER NOT NULL,
                drill_passed INTEGER NOT NULL,
                is_golden INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS disk_bank (
                disk_id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                point_id TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                service TEXT NOT NULL,
                kind TEXT NOT NULL,
                machine_id TEXT,
                revision_id TEXT,
                detail_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_replicas_service ON replicas(service_name);
            CREATE INDEX IF NOT EXISTS idx_points_service ON points(service_name, created_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_disk_bank_service ON disk_bank(service_name, point_id);
            CREATE INDEX IF NOT EXISTS idx_events_service ON events(service, seq);
            ",
        )?;

        // Idempotent migration for pre-existing WAL databases created before sticky columns existed.
        let mut has_sticky_header = false;
        let mut has_sticky_mode = false;
        {
            let mut stmt = conn.prepare("PRAGMA table_info(services)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for col in cols {
                match col?.as_str() {
                    "sticky_header" => has_sticky_header = true,
                    "sticky_mode" => has_sticky_mode = true,
                    _ => {}
                }
            }
        }
        if !has_sticky_header {
            conn.execute("ALTER TABLE services ADD COLUMN sticky_header TEXT", [])?;
        }
        if !has_sticky_mode {
            conn.execute("ALTER TABLE services ADD COLUMN sticky_mode TEXT", [])?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn journal_mode(&self) -> Result<String, CtrlError> {
        let conn = self.lock();
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    pub fn upsert_service(&self, svc: &StoredService) -> Result<(), CtrlError> {
        let spec_json = serde_json::to_string(&svc.spec)?;
        let conn = self.lock();
        conn.execute(
            "
            INSERT INTO services (
                name, spec_json, active_revision, canary_revision, canary_weight,
                sticky_header, sticky_mode,
                golden_point_id, golden_source_disk_id, base_image, updated_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(name) DO UPDATE SET
                spec_json = excluded.spec_json,
                active_revision = excluded.active_revision,
                canary_revision = excluded.canary_revision,
                canary_weight = excluded.canary_weight,
                sticky_header = excluded.sticky_header,
                sticky_mode = excluded.sticky_mode,
                golden_point_id = excluded.golden_point_id,
                golden_source_disk_id = excluded.golden_source_disk_id,
                base_image = excluded.base_image,
                updated_at_ms = excluded.updated_at_ms
            ",
            params![
                svc.spec.name,
                spec_json,
                svc.active_revision,
                svc.canary_revision,
                svc.canary_weight,
                svc.sticky_header,
                svc.sticky_mode,
                svc.golden_point_id,
                svc.golden_source_disk_id,
                svc.base_image,
                svc.updated_at_ms as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_service(&self, name: &str) -> Result<Option<StoredService>, CtrlError> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "
                SELECT spec_json, active_revision, canary_revision, canary_weight,
                       sticky_header, sticky_mode,
                       golden_point_id, golden_source_disk_id, base_image, updated_at_ms
                FROM services WHERE name = ?1
                ",
                params![name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((
                spec_json,
                active_revision,
                canary_revision,
                canary_weight,
                sticky_header,
                sticky_mode,
                golden_point_id,
                golden_source_disk_id,
                base_image,
                updated_at_ms,
            )) => {
                let spec: ServiceSpec = serde_json::from_str(&spec_json)?;
                Ok(Some(StoredService {
                    spec,
                    active_revision,
                    canary_revision,
                    canary_weight,
                    sticky_header,
                    sticky_mode,
                    golden_point_id,
                    golden_source_disk_id,
                    base_image,
                    updated_at_ms: updated_at_ms.max(0) as u64,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn list_services(&self) -> Result<Vec<StoredService>, CtrlError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "
            SELECT spec_json, active_revision, canary_revision, canary_weight,
                   sticky_header, sticky_mode,
                   golden_point_id, golden_source_disk_id, base_image, updated_at_ms
            FROM services ORDER BY name ASC
            ",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (
                spec_json,
                active_revision,
                canary_revision,
                canary_weight,
                sticky_header,
                sticky_mode,
                golden_point_id,
                golden_source_disk_id,
                base_image,
                updated_at_ms,
            ) = item?;
            let spec: ServiceSpec = serde_json::from_str(&spec_json)?;
            out.push(StoredService {
                spec,
                active_revision,
                canary_revision,
                canary_weight,
                sticky_header,
                sticky_mode,
                golden_point_id,
                golden_source_disk_id,
                base_image,
                updated_at_ms: updated_at_ms.max(0) as u64,
            });
        }
        Ok(out)
    }

    pub fn upsert_replica(&self, rep: &StoredReplica) -> Result<(), CtrlError> {
        let transport_str = transport_to_str(rep.transport);
        let conn = self.lock();
        conn.execute(
            "
            INSERT INTO replicas (
                machine_id, service_name, revision_id, role, overlay_ip, app_port,
                phase, origin_point_id, boot_disk_id, transport, created_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(machine_id) DO UPDATE SET
                service_name = excluded.service_name,
                revision_id = excluded.revision_id,
                role = excluded.role,
                overlay_ip = excluded.overlay_ip,
                app_port = excluded.app_port,
                phase = excluded.phase,
                origin_point_id = excluded.origin_point_id,
                boot_disk_id = excluded.boot_disk_id,
                transport = excluded.transport
            ",
            params![
                rep.machine_id,
                rep.service_name,
                rep.revision_id,
                rep.role,
                rep.overlay_ip.to_string(),
                u32::from(rep.app_port),
                u32::from(rep.phase.as_u8()),
                rep.origin_point_id,
                rep.boot_disk_id,
                transport_str,
                rep.created_at_ms as i64,
            ],
        )?;
        Ok(())
    }

    pub fn update_replica_phase(
        &self,
        machine_id: &str,
        phase: ReplicaPhase,
    ) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE replicas SET phase = ?1 WHERE machine_id = ?2",
            params![u32::from(phase.as_u8()), machine_id],
        )?;
        Ok(())
    }

    pub fn delete_replica(&self, machine_id: &str) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM replicas WHERE machine_id = ?1",
            params![machine_id],
        )?;
        Ok(())
    }

    pub fn list_replicas(&self, service_name: Option<&str>) -> Result<Vec<StoredReplica>, CtrlError> {
        let conn = self.lock();
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, u32>(5)?,
                r.get::<_, u32>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, i64>(10)?,
            ))
        };

        let raw = if let Some(svc) = service_name {
            let mut stmt = conn.prepare(
                "
                SELECT machine_id, service_name, revision_id, role, overlay_ip, app_port,
                       phase, origin_point_id, boot_disk_id, transport, created_at_ms
                FROM replicas WHERE service_name = ?1 ORDER BY created_at_ms ASC
                ",
            )?;
            let iter = stmt.query_map(params![svc], map_row)?;
            iter.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "
                SELECT machine_id, service_name, revision_id, role, overlay_ip, app_port,
                       phase, origin_point_id, boot_disk_id, transport, created_at_ms
                FROM replicas ORDER BY created_at_ms ASC
                ",
            )?;
            let iter = stmt.query_map([], map_row)?;
            iter.collect::<Result<Vec<_>, _>>()?
        };

        let mut out = Vec::with_capacity(raw.len());
        for (
            machine_id,
            service_name,
            revision_id,
            role,
            overlay_ip_str,
            app_port,
            phase_raw,
            origin_point_id,
            boot_disk_id,
            transport_str,
            created_at_ms,
        ) in raw
        {
            let overlay_ip = overlay_ip_str
                .parse::<Ipv4Addr>()
                .unwrap_or(Ipv4Addr::LOCALHOST);
            let phase = ReplicaPhase::from_u8(phase_raw as u8).unwrap_or(ReplicaPhase::Faulted);
            out.push(StoredReplica {
                machine_id,
                service_name,
                revision_id,
                role,
                overlay_ip,
                app_port: app_port as u16,
                phase,
                origin_point_id,
                boot_disk_id,
                transport: str_to_transport(&transport_str),
                created_at_ms: created_at_ms.max(0) as u64,
            });
        }
        Ok(out)
    }

    pub fn upsert_point(&self, point: &StoredPoint) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute(
            "
            INSERT INTO points (
                point_id, service_name, revision_id, frozen_disk_id,
                pinned, drill_passed, is_golden, created_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(point_id) DO UPDATE SET
                pinned = excluded.pinned,
                drill_passed = excluded.drill_passed,
                is_golden = excluded.is_golden
            ",
            params![
                point.point_id,
                point.service_name,
                point.revision_id,
                point.frozen_disk_id,
                i32::from(point.pinned),
                i32::from(point.drill_passed),
                i32::from(point.is_golden),
                point.created_at_ms as i64,
            ],
        )?;
        Ok(())
    }

    pub fn set_golden_point(
        &self,
        service_name: &str,
        point_id: &str,
        frozen_disk_id: &str,
        updated_at_ms: u64,
    ) -> Result<(), CtrlError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE points SET is_golden = 0 WHERE service_name = ?1",
            params![service_name],
        )?;
        tx.execute(
            "UPDATE points SET is_golden = 1, drill_passed = 1 WHERE point_id = ?1",
            params![point_id],
        )?;
        tx.execute(
            "
            UPDATE services
            SET golden_point_id = ?1, golden_source_disk_id = ?2, updated_at_ms = ?3
            WHERE name = ?4
            ",
            params![point_id, frozen_disk_id, updated_at_ms as i64, service_name],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_point(&self, point_id: &str) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute("DELETE FROM points WHERE point_id = ?1", params![point_id])?;
        Ok(())
    }

    pub fn list_points(&self, service_name: Option<&str>) -> Result<Vec<StoredPoint>, CtrlError> {
        let conn = self.lock();
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(StoredPoint {
                point_id: r.get(0)?,
                service_name: r.get(1)?,
                revision_id: r.get(2)?,
                frozen_disk_id: r.get(3)?,
                pinned: r.get::<_, i32>(4)? != 0,
                drill_passed: r.get::<_, i32>(5)? != 0,
                is_golden: r.get::<_, i32>(6)? != 0,
                created_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
            })
        };
        if let Some(svc) = service_name {
            let mut stmt = conn.prepare(
                "
                SELECT point_id, service_name, revision_id, frozen_disk_id,
                       pinned, drill_passed, is_golden, created_at_ms
                FROM points WHERE service_name = ?1
                ORDER BY created_at_ms DESC, point_id DESC
                ",
            )?;
            let rows = stmt.query_map(params![svc], map_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        } else {
            let mut stmt = conn.prepare(
                "
                SELECT point_id, service_name, revision_id, frozen_disk_id,
                       pinned, drill_passed, is_golden, created_at_ms
                FROM points ORDER BY created_at_ms DESC, point_id DESC
                ",
            )?;
            let rows = stmt.query_map([], map_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }

    pub fn insert_disk_bank_entry(&self, entry: &StoredDiskBankEntry) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute(
            "
            INSERT OR REPLACE INTO disk_bank (disk_id, service_name, point_id, created_at_ms)
            VALUES (?1, ?2, ?3, ?4)
            ",
            params![
                entry.disk_id,
                entry.service_name,
                entry.point_id,
                entry.created_at_ms as i64,
            ],
        )?;
        Ok(())
    }

    pub fn delete_disk_bank_entry(&self, disk_id: &str) -> Result<(), CtrlError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM disk_bank WHERE disk_id = ?1",
            params![disk_id],
        )?;
        Ok(())
    }

    pub fn list_disk_bank(
        &self,
        service_name: Option<&str>,
    ) -> Result<Vec<StoredDiskBankEntry>, CtrlError> {
        let conn = self.lock();
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(StoredDiskBankEntry {
                disk_id: r.get(0)?,
                service_name: r.get(1)?,
                point_id: r.get(2)?,
                created_at_ms: r.get::<_, i64>(3)?.max(0) as u64,
            })
        };
        if let Some(svc) = service_name {
            let mut stmt = conn.prepare(
                "
                SELECT disk_id, service_name, point_id, created_at_ms
                FROM disk_bank WHERE service_name = ?1 ORDER BY created_at_ms ASC
                ",
            )?;
            let rows = stmt.query_map(params![svc], map_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        } else {
            let mut stmt = conn.prepare(
                "
                SELECT disk_id, service_name, point_id, created_at_ms
                FROM disk_bank ORDER BY created_at_ms ASC
                ",
            )?;
            let rows = stmt.query_map([], map_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }

    pub fn append_event(
        &self,
        timestamp_ms: u64,
        service: &str,
        kind: ReceiptEventKind,
        machine_id: Option<String>,
        revision_id: Option<String>,
        detail: serde_json::Value,
    ) -> Result<ReceiptEvent, CtrlError> {
        let kind_str = serde_json::to_string(&kind)?;
        let kind_clean = kind_str.trim_matches('"').to_owned();
        let detail_json = serde_json::to_string(&detail)?;
        let conn = self.lock();
        conn.execute(
            "
            INSERT INTO events (timestamp_ms, service, kind, machine_id, revision_id, detail_json)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ",
            params![
                timestamp_ms as i64,
                service,
                kind_clean,
                machine_id,
                revision_id,
                detail_json,
            ],
        )?;
        let seq = conn.last_insert_rowid().max(1) as u64;
        Ok(ReceiptEvent {
            seq,
            timestamp_ms,
            service: service.to_owned(),
            kind,
            machine_id,
            revision_id,
            detail,
        })
    }

    pub fn list_events(
        &self,
        after_seq: Option<u64>,
        service_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.list_events_filtered(after_seq, service_filter, None, limit)
    }

    pub fn list_events_filtered(
        &self,
        after_seq: Option<u64>,
        service_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        let conn = self.lock();
        let after = after_seq.unwrap_or(0) as i64;
        let limit = limit.clamp(1, 2_000) as i64;
        let kind_clean = kind_filter.map(str::trim).filter(|k| !k.is_empty());

        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
            ))
        };

        let raw = match (service_filter, kind_clean) {
            (Some(svc), Some(kind)) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM events WHERE seq > ?1 AND service = ?2 AND LOWER(kind) = LOWER(?3)
                    ORDER BY seq ASC LIMIT ?4
                    ",
                )?;
                let iter = stmt.query_map(params![after, svc, kind, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (Some(svc), None) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM events WHERE seq > ?1 AND service = ?2
                    ORDER BY seq ASC LIMIT ?3
                    ",
                )?;
                let iter = stmt.query_map(params![after, svc, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (None, Some(kind)) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM events WHERE seq > ?1 AND LOWER(kind) = LOWER(?2)
                    ORDER BY seq ASC LIMIT ?3
                    ",
                )?;
                let iter = stmt.query_map(params![after, kind, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM events WHERE seq > ?1
                    ORDER BY seq ASC LIMIT ?2
                    ",
                )?;
                let iter = stmt.query_map(params![after, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
        };

        let mut out = Vec::with_capacity(raw.len());
        for (seq, timestamp_ms, service, kind_str, machine_id, revision_id, detail_json) in raw {
            let kind: ReceiptEventKind = serde_json::from_str(&format!("\"{kind_str}\""))?;
            let detail: serde_json::Value = serde_json::from_str(&detail_json)?;
            out.push(ReceiptEvent {
                seq: seq.max(0) as u64,
                timestamp_ms: timestamp_ms.max(0) as u64,
                service,
                kind,
                machine_id,
                revision_id,
                detail,
            });
        }
        Ok(out)
    }

    /// Returns the most recent `limit` receipt events in ascending `seq` order.
    pub fn list_recent_events(
        &self,
        service_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        self.list_recent_events_filtered(service_filter, None, limit)
    }

    /// Returns the most recent `limit` receipt events matching optional service and case-insensitive
    /// event kind filters (applied in SQL before `LIMIT`), ordered ascending by `seq`.
    pub fn list_recent_events_filtered(
        &self,
        service_filter: Option<&str>,
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReceiptEvent>, CtrlError> {
        let conn = self.lock();
        let limit = limit.clamp(1, 2_000) as i64;
        let kind_clean = kind_filter.map(str::trim).filter(|k| !k.is_empty());

        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
            ))
        };

        let raw = match (service_filter, kind_clean) {
            (Some(svc), Some(kind)) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM (
                        SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                        FROM events WHERE service = ?1 AND LOWER(kind) = LOWER(?2)
                        ORDER BY seq DESC LIMIT ?3
                    ) ORDER BY seq ASC
                    ",
                )?;
                let iter = stmt.query_map(params![svc, kind, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (Some(svc), None) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM (
                        SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                        FROM events WHERE service = ?1
                        ORDER BY seq DESC LIMIT ?2
                    ) ORDER BY seq ASC
                    ",
                )?;
                let iter = stmt.query_map(params![svc, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (None, Some(kind)) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM (
                        SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                        FROM events WHERE LOWER(kind) = LOWER(?1)
                        ORDER BY seq DESC LIMIT ?2
                    ) ORDER BY seq ASC
                    ",
                )?;
                let iter = stmt.query_map(params![kind, limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "
                    SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                    FROM (
                        SELECT seq, timestamp_ms, service, kind, machine_id, revision_id, detail_json
                        FROM events
                        ORDER BY seq DESC LIMIT ?1
                    ) ORDER BY seq ASC
                    ",
                )?;
                let iter = stmt.query_map(params![limit], map_row)?;
                iter.collect::<Result<Vec<_>, _>>()?
            }
        };

        let mut out = Vec::with_capacity(raw.len());
        for (seq, timestamp_ms, service, kind_str, machine_id, revision_id, detail_json) in raw {
            let kind: ReceiptEventKind = serde_json::from_str(&format!("\"{kind_str}\""))?;
            let detail: serde_json::Value = serde_json::from_str(&detail_json)?;
            out.push(ReceiptEvent {
                seq: seq.max(0) as u64,
                timestamp_ms: timestamp_ms.max(0) as u64,
                service,
                kind,
                machine_id,
                revision_id,
                detail,
            });
        }
        Ok(out)
    }
}

fn transport_to_str(t: TransportMode) -> &'static str {
    match t {
        TransportMode::DirectOverlay => "direct_overlay",
        TransportMode::InsideTunnel => "inside_tunnel",
    }
}

fn str_to_transport(s: &str) -> TransportMode {
    match s {
        "inside_tunnel" => TransportMode::InsideTunnel,
        _ => TransportMode::DirectOverlay,
    }
}
