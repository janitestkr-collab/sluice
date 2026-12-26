use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::machine::{Phase, Point};
use sluice_proto::{ProbeKind, ProbeSpec, ReceiptEventKind, ServiceSpec, TransportMode};
use sluice_proxy::{BoxedIo, InsideTunnelDialer};
use tokio::net::TcpStream;

use crate::backend::{
    CreateMachineSpec, FS_WRITE_CHUNK_BYTES, FsWriteReport, LABEL_APP_PORT, LABEL_MANAGED,
    LABEL_ORIGIN_POINT, LABEL_REVISION, LABEL_ROLE, LABEL_SERVICE, MachineSource, PoolUsage,
    VirtaxControlBackend, extract_boot_disk_id, extract_overlay_ip,
    stop_and_remove_machine_settled, wait_for_machine_phase,
};
use crate::error::CtrlError;
use crate::events::{EventBus, now_unix_ms};
use crate::metrics::{
    MetricsRegistry, OtlpAttrValue, OtlpExporter, OtlpSpan, OtlpSpanStatus, now_unix_nanos,
};
use crate::store::{StateStore, StoredDiskBankEntry, StoredPoint};

/// Default post-boot settle delay before capturing a golden Point.
pub const DEFAULT_SETTLE_DELAY: Duration = Duration::from_secs(3);

/// Default maximum pool utilization ratio above which new Point captures are blocked.
pub const DEFAULT_POOL_BUDGET_LIMIT: f64 = 0.75;

/// Hard upper bound on retained golden Points per service.
pub const MAX_RETAINED_POINTS_CAP: usize = 3;

/// Maximum response body size buffered from an L7 HTTP or gRPC health probe.
pub const MAX_PROBE_RESPONSE_BODY_BYTES: usize = 64 * 1024;

pub type DrillProbeFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// Pluggable probe used during mandatory dry-boot restore drills before golden promotion.
pub trait DrillReadinessProbe: Send + Sync + 'static {
    fn verify_booted<'a>(
        &'a self,
        backend: &'a dyn VirtaxControlBackend,
        drill_machine: &'a Placed,
        spec: &'a ServiceSpec,
    ) -> DrillProbeFuture<'a>;
}

/// Phase-only drill verifier asserting that the throwaway restore VM settles in `Phase::Running`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RunningPhaseDrillProbe;

impl DrillReadinessProbe for RunningPhaseDrillProbe {
    fn verify_booted<'a>(
        &'a self,
        backend: &'a dyn VirtaxControlBackend,
        drill_machine: &'a Placed,
        _spec: &'a ServiceSpec,
    ) -> DrillProbeFuture<'a> {
        let machine_id = drill_machine.id.clone();
        Box::pin(async move {
            wait_for_machine_phase(backend, &machine_id, Phase::Running, Duration::from_secs(30))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Real L7/L4 drill verifier executing `ServiceSpec.health_probe` (`Http`, `Grpc`, or `Tcp`)
/// against the restored drill VM after it reaches settled `Phase::Running`.
#[derive(Debug, Clone, Copy)]
pub struct L7HealthDrillProbe {
    pub overall_timeout: Duration,
}

/// Alias emphasizing live L7 HTTP/`grpc.health.v1`/TCP dry-boot restore-drill verification.
pub type LiveL7DrillProbe = L7HealthDrillProbe;

impl Default for L7HealthDrillProbe {
    fn default() -> Self {
        Self {
            overall_timeout: Duration::from_secs(15),
        }
    }
}

impl DrillReadinessProbe for L7HealthDrillProbe {
    fn verify_booted<'a>(
        &'a self,
        backend: &'a dyn VirtaxControlBackend,
        drill_machine: &'a Placed,
        spec: &'a ServiceSpec,
    ) -> DrillProbeFuture<'a> {
        let machine_id = drill_machine.id.clone();
        let probe_spec = spec.health_probe.clone();
        let app_port = spec.app_port;
        let transport = spec.transport;
        let overall_timeout = self.overall_timeout;

        Box::pin(async move {
            let running = wait_for_machine_phase(
                backend,
                &machine_id,
                Phase::Running,
                overall_timeout.max(Duration::from_secs(10)),
            )
            .await
            .map_err(|e| e.to_string())?;

            let overlay_ip = extract_overlay_ip(&running).ok_or_else(|| {
                format!("drill machine {machine_id} has no assigned IPv4 overlay address")
            })?;
            let addr = SocketAddr::new(IpAddr::V4(overlay_ip), app_port);
            let tunnel = backend.inside_tunnel_dialer();
            let interval = Duration::from_millis(probe_spec.interval_ms.clamp(50, 500));
            let deadline = Instant::now() + overall_timeout;

            loop {
                let last_err = match execute_l7_health_probe(
                    addr,
                    &probe_spec,
                    transport,
                    tunnel.as_ref(),
                    &machine_id,
                )
                .await
                {
                    Ok(()) => return Ok(()),
                    Err(err) => err,
                };

                // Abort early if the guest crashed or stopped while probing.
                if let Ok(latest) = backend.get_machine(&machine_id).await {
                    if let Some(called_off) = latest.called_off {
                        return Err(format!(
                            "drill machine {machine_id} called off during L7 probe: {}",
                            called_off.why
                        ));
                    }
                    if latest.ended.is_some() || latest.phase() == Phase::Stopped {
                        return Err(format!(
                            "drill machine {machine_id} exited during L7 probe (last_err={last_err})"
                        ));
                    }
                }

                if Instant::now() >= deadline {
                    return Err(format!(
                        "L7 health probe failed for drill machine {machine_id} at {addr} after {}ms: {last_err}",
                        overall_timeout.as_millis()
                    ));
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

async fn open_probe_stream(
    addr: SocketAddr,
    transport: TransportMode,
    tunnel_dialer: Option<&Arc<dyn InsideTunnelDialer>>,
    machine_id: &str,
    per_attempt_timeout: Duration,
) -> Result<BoxedIo, String> {
    if transport == TransportMode::InsideTunnel
        && let Some(dialer) = tunnel_dialer
    {
        let io = dialer
            .open_tunnel(machine_id, addr.port())
            .await
            .map_err(|e| format!("tunnel connect failed: {e}"))?;
        sluice_proxy::connector::ensure_tcp_nodelay(&io);
        return Ok(io);
    }

    let direct_attempt = if tunnel_dialer.is_some() {
        let direct_budget = (per_attempt_timeout / 2).max(Duration::from_millis(100));
        match tokio::time::timeout(direct_budget, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Err(format!("timed out after {}ms", direct_budget.as_millis())),
        }
    } else {
        TcpStream::connect(addr).await.map_err(|e| e.to_string())
    };

    match direct_attempt {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            Ok(Box::pin(stream))
        }
        Err(err) => {
            if let Some(dialer) = tunnel_dialer {
                let io = dialer
                    .open_tunnel(machine_id, addr.port())
                    .await
                    .map_err(|te| format!("tcp connect {addr} failed ({err}); tunnel failed ({te})"))?;
                sluice_proxy::connector::ensure_tcp_nodelay(&io);
                Ok(io)
            } else {
                Err(format!("tcp connect {addr} failed: {err}"))
            }
        }
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct GrpcHealthCheckRequest {
    #[prost(string, tag = "1")]
    service: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct GrpcHealthCheckResponse {
    #[prost(int32, tag = "1")]
    status: i32,
}

const GRPC_HEALTH_STATUS_UNKNOWN: i32 = 0;
const GRPC_HEALTH_STATUS_SERVING: i32 = 1;
const GRPC_HEALTH_STATUS_NOT_SERVING: i32 = 2;
const GRPC_HEALTH_STATUS_SERVICE_UNKNOWN: i32 = 3;

fn encode_grpc_frame(msg: &impl prost::Message) -> Bytes {
    let payload = msg.encode_to_vec();
    let mut framed = Vec::with_capacity(5 + payload.len());
    framed.push(0u8);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(&payload);
    Bytes::from(framed)
}

fn is_grpc_content_type(ct: &str) -> bool {
    let ct = ct.trim();
    if ct.len() < "application/grpc".len() {
        return false;
    }
    let (prefix, rest) = ct.split_at("application/grpc".len());
    prefix.eq_ignore_ascii_case("application/grpc")
        && (rest.is_empty() || rest.starts_with('+') || rest.starts_with(';'))
}

fn decode_grpc_health_response(body: &[u8]) -> Result<i32, String> {
    if body.len() < 5 {
        return Err(format!(
            "grpc.health.v1.Health/Check returned truncated gRPC frame ({} bytes)",
            body.len()
        ));
    }
    if body[0] != 0 {
        return Err(format!(
            "grpc.health.v1.Health/Check returned unsupported compressed flag {}",
            body[0]
        ));
    }
    let msg_len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    let expected = 5usize.checked_add(msg_len).ok_or_else(|| {
        format!("grpc.health.v1.Health/Check frame length overflow (msg_len={msg_len})")
    })?;
    if body.len() != expected {
        return Err(format!(
            "grpc.health.v1.Health/Check frame length mismatch (expected {expected}, got {})",
            body.len()
        ));
    }
    let decoded = GrpcHealthCheckResponse::decode(&body[5..expected])
        .map_err(|e| format!("failed to decode grpc.health.v1.HealthCheckResponse: {e}"))?;
    Ok(decoded.status)
}

fn grpc_serving_status_name(status: i32) -> &'static str {
    match status {
        GRPC_HEALTH_STATUS_UNKNOWN => "UNKNOWN",
        GRPC_HEALTH_STATUS_SERVING => "SERVING",
        GRPC_HEALTH_STATUS_NOT_SERVING => "NOT_SERVING",
        GRPC_HEALTH_STATUS_SERVICE_UNKNOWN => "SERVICE_UNKNOWN",
        _ => "INVALID",
    }
}

/// Executes a single L7/L4 health probe (`ProbeKind::Http`, `ProbeKind::Grpc`, or `ProbeKind::Tcp`).
pub async fn execute_l7_health_probe(
    addr: SocketAddr,
    probe: &ProbeSpec,
    transport: TransportMode,
    tunnel_dialer: Option<&Arc<dyn InsideTunnelDialer>>,
    machine_id: &str,
) -> Result<(), String> {
    let per_attempt_timeout = Duration::from_millis(probe.timeout_ms.clamp(100, 10_000));
    match &probe.probe {
        ProbeKind::Tcp => {
            let fut = async move {
                open_probe_stream(
                    addr,
                    transport,
                    tunnel_dialer,
                    machine_id,
                    per_attempt_timeout,
                )
                .await
                .map(|_| ())
            };
            tokio::time::timeout(per_attempt_timeout, fut)
                .await
                .map_err(|_| format!("tcp probe timed out after {}ms", per_attempt_timeout.as_millis()))?
        }
        ProbeKind::Http { path } => {
            let path = if path.starts_with('/') {
                path.clone()
            } else {
                format!("/{path}")
            };
            let fut = async move {
                let stream = open_probe_stream(
                    addr,
                    transport,
                    tunnel_dialer,
                    machine_id,
                    per_attempt_timeout,
                )
                .await
                .map_err(|e| format!("http connect {addr}: {e}"))?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| format!("http1 handshake {addr}: {e}"))?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .ready()
                    .await
                    .map_err(|e| format!("http1 ready {addr}: {e}"))?;
                let req = Request::builder()
                    .method(Method::GET)
                    .uri(&path)
                    .header(http::header::HOST, addr.to_string())
                    .header(http::header::CONNECTION, "close")
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| format!("build http probe request: {e}"))?;
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| format!("send http probe {path}: {e}"))?;
                let status = resp.status();
                let body_read = Limited::new(resp.into_body(), MAX_PROBE_RESPONSE_BODY_BYTES)
                    .collect()
                    .await;
                conn_task.abort();
                if !status.is_success() {
                    return Err(format!("GET {path} returned HTTP {}", status.as_u16()));
                }
                body_read.map_err(|e| {
                    format!(
                        "read http probe {path} body (limit {MAX_PROBE_RESPONSE_BODY_BYTES} bytes): {e}"
                    )
                })?;
                Ok(())
            };
            tokio::time::timeout(per_attempt_timeout, fut)
                .await
                .map_err(|_| format!("http probe timed out after {}ms", per_attempt_timeout.as_millis()))?
        }
        ProbeKind::Grpc { service } => {
            let trimmed = service.trim().trim_start_matches('/');
            let (rpc_path, is_std_health_check, health_service_name) =
                if trimmed == "sluice.probe.Probe" {
                    ("/sluice.probe.Probe/Status".to_owned(), false, String::new())
                } else if trimmed == "grpc.health.v1.Health/Check"
                    || trimmed == "grpc.health.v1.Health"
                    || trimmed.is_empty()
                {
                    ("/grpc.health.v1.Health/Check".to_owned(), true, String::new())
                } else if trimmed.contains('/') {
                    (format!("/{trimmed}"), false, String::new())
                } else {
                    (
                        "/grpc.health.v1.Health/Check".to_owned(),
                        true,
                        trimmed.to_owned(),
                    )
                };
            let request_frame = if is_std_health_check {
                encode_grpc_frame(&GrpcHealthCheckRequest {
                    service: health_service_name,
                })
            } else {
                Bytes::from_static(&[0u8, 0, 0, 0, 0])
            };
            let fut = async move {
                let stream = open_probe_stream(
                    addr,
                    transport,
                    tunnel_dialer,
                    machine_id,
                    per_attempt_timeout,
                )
                .await
                .map_err(|e| format!("grpc h2c connect {addr}: {e}"))?;
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                        .await
                        .map_err(|e| format!("grpc h2c handshake {addr}: {e}"))?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .ready()
                    .await
                    .map_err(|e| format!("grpc h2c ready {addr}: {e}"))?;
                let req = Request::builder()
                    .method(Method::POST)
                    .version(Version::HTTP_2)
                    .uri(format!("http://{addr}{rpc_path}"))
                    .header(http::header::CONTENT_TYPE, "application/grpc")
                    .header(http::header::TE, "trailers")
                    .body(Full::new(request_frame))
                    .map_err(|e| format!("build grpc probe request: {e}"))?;
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| format!("send grpc probe {rpc_path}: {e}"))?;
                let status = resp.status();
                let content_type = resp
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let header_grpc_status = resp
                    .headers()
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let header_grpc_message = resp
                    .headers()
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let collected = Limited::new(resp.into_body(), MAX_PROBE_RESPONSE_BODY_BYTES)
                    .collect()
                    .await
                    .map_err(|e| {
                        format!(
                            "read grpc probe body (limit {MAX_PROBE_RESPONSE_BODY_BYTES} bytes): {e}"
                        )
                    })?;
                let trailer_grpc_status = collected
                    .trailers()
                    .and_then(|t| t.get("grpc-status"))
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let trailer_grpc_message = collected
                    .trailers()
                    .and_then(|t| t.get("grpc-message"))
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body_bytes = collected.to_bytes();
                conn_task.abort();

                let grpc_code = trailer_grpc_status.or(header_grpc_status);
                let grpc_msg = trailer_grpc_message.or(header_grpc_message);

                if status != StatusCode::OK {
                    return Err(format!(
                        "gRPC {rpc_path} returned HTTP {} (grpc-status={grpc_code:?})",
                        status.as_u16()
                    ));
                }

                if is_std_health_check {
                    if !content_type.as_deref().is_some_and(is_grpc_content_type) {
                        return Err(format!(
                            "gRPC {rpc_path} returned invalid content-type {content_type:?}, expected application/grpc"
                        ));
                    }
                    match grpc_code.as_deref() {
                        Some("0") => {}
                        Some(code) => {
                            return Err(format!(
                                "gRPC {rpc_path} failed with grpc-status={code}{}",
                                grpc_msg
                                    .as_deref()
                                    .map(|m| format!(" ({m})"))
                                    .unwrap_or_default()
                            ));
                        }
                        None => {
                            return Err(format!(
                                "gRPC {rpc_path} missing grpc-status header/trailer"
                            ));
                        }
                    }

                    let serving_status = decode_grpc_health_response(&body_bytes)?;
                    if serving_status == GRPC_HEALTH_STATUS_SERVING {
                        Ok(())
                    } else {
                        Err(format!(
                            "gRPC {rpc_path} reported {} (status={serving_status}), expected SERVING",
                            grpc_serving_status_name(serving_status)
                        ))
                    }
                } else if grpc_code.as_deref().is_none_or(|c| c == "0") {
                    Ok(())
                } else {
                    Err(format!(
                        "gRPC {rpc_path} returned HTTP {} (grpc-status={grpc_code:?})",
                        status.as_u16()
                    ))
                }
            };
            tokio::time::timeout(per_attempt_timeout, fut)
                .await
                .map_err(|_| format!("grpc probe timed out after {}ms", per_attempt_timeout.as_millis()))?
        }
    }
}

/// Summary returned by `PoolBudgetGuard::enforce_retention_and_gc`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionGcReport {
    pub retained_points: Vec<String>,
    pub removed_points: Vec<String>,
    pub removed_orphan_disks: Vec<String>,
}

/// Enforces storage-pool capture budget (`<= 75%` usable headroom), retention cap (`<= 3` Points,
/// strictly `Unpin -> Remove`), and orphan disk garbage collection.
#[derive(Debug, Clone)]
pub struct PoolBudgetGuard {
    max_utilization: f64,
}

impl Default for PoolBudgetGuard {
    fn default() -> Self {
        Self::new(DEFAULT_POOL_BUDGET_LIMIT)
    }
}

impl PoolBudgetGuard {
    pub fn new(max_utilization: f64) -> Self {
        let clamped = if max_utilization.is_finite() {
            max_utilization.clamp(0.10, 0.95)
        } else {
            DEFAULT_POOL_BUDGET_LIMIT
        };
        Self {
            max_utilization: clamped,
        }
    }

    pub fn max_utilization(&self) -> f64 {
        self.max_utilization
    }

    pub async fn check_capture_budget(
        &self,
        service: &str,
        backend: &dyn VirtaxControlBackend,
        events: &EventBus,
    ) -> Result<PoolUsage, CtrlError> {
        let usage = backend.cluster_pool().await?;
        let utilization = usage.utilization();
        if utilization > self.max_utilization {
            let _ = events.emit(
                service,
                ReceiptEventKind::PoolBudgetBlocked,
                None,
                None,
                json!({
                    "used_bytes": usage.used_bytes,
                    "usable_bytes": usage.usable_bytes(),
                    "reserve_bytes": usage.reserve_bytes,
                    "utilization": utilization,
                    "limit": self.max_utilization,
                }),
            );
            return Err(CtrlError::PoolBudgetBlocked {
                used_bytes: usage.used_bytes,
                usable_bytes: usage.usable_bytes(),
                utilization,
                limit: self.max_utilization,
            });
        }
        Ok(usage)
    }

    pub async fn enforce_retention_and_gc(
        &self,
        service: &str,
        max_retained_points: usize,
        protected_points: &HashSet<String>,
        protected_disks: &HashSet<String>,
        backend: &dyn VirtaxControlBackend,
        store: &StateStore,
    ) -> Result<RetentionGcReport, CtrlError> {
        let cap = max_retained_points.clamp(1, MAX_RETAINED_POINTS_CAP);

        let mut stored_points = store.list_points(Some(service))?;
        let filter = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), service.to_owned()),
        ]);
        let backend_points = backend.list_points(filter.clone()).await?;

        // Merge any untracked backend points for this service so retention enforces the global cap.
        let known_ids: HashSet<String> = stored_points.iter().map(|p| p.point_id.clone()).collect();
        for bp in &backend_points {
            if !known_ids.contains(&bp.id) {
                let frozen_disk = bp
                    .disks
                    .first()
                    .map(|d| d.disk.clone())
                    .unwrap_or_default();
                let revision = bp
                    .labels
                    .get(LABEL_REVISION)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_owned());
                stored_points.push(StoredPoint {
                    point_id: bp.id.clone(),
                    service_name: service.to_owned(),
                    revision_id: revision,
                    frozen_disk_id: frozen_disk,
                    pinned: bp.pinned.is_some(),
                    drill_passed: false,
                    is_golden: false,
                    created_at_ms: 0,
                });
            }
        }

        // Order protected/golden points first, then newest by created_at_ms & point_id.
        stored_points.sort_by(|a, b| {
            let a_prot = a.is_golden || protected_points.contains(&a.point_id);
            let b_prot = b.is_golden || protected_points.contains(&b.point_id);
            b_prot
                .cmp(&a_prot)
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
                .then_with(|| b.point_id.cmp(&a.point_id))
        });

        let mut report = RetentionGcReport::default();
        let mut retained_disks: HashSet<String> = protected_disks.clone();

        for (idx, pt) in stored_points.into_iter().enumerate() {
            if idx < cap {
                report.retained_points.push(pt.point_id);
                if !pt.frozen_disk_id.is_empty() {
                    retained_disks.insert(pt.frozen_disk_id);
                }
            } else {
                // Strictly Unpin before Remove; only delete from SQLite after backend removal succeeds (or NotFound).
                let removed_ok = match backend.get_point(&pt.point_id).await {
                    Ok(existing) => {
                        let unpin_ok = if existing.pinned.is_some() {
                            match backend.unpin_point(&pt.point_id).await {
                                Ok(_) => true,
                                Err(err) => {
                                    tracing::warn!(
                                        point_id = %pt.point_id,
                                        %err,
                                        "failed to unpin point during retention GC; keeping SQLite row"
                                    );
                                    false
                                }
                            }
                        } else {
                            true
                        };
                        if unpin_ok {
                            match backend.remove_point(&pt.point_id).await {
                                Ok(()) | Err(CtrlError::PointNotFound(_)) => true,
                                Err(err) => {
                                    tracing::warn!(
                                        point_id = %pt.point_id,
                                        %err,
                                        "failed to remove point during retention GC; keeping SQLite row"
                                    );
                                    false
                                }
                            }
                        } else {
                            false
                        }
                    }
                    Err(CtrlError::PointNotFound(_)) => true,
                    Err(err) => {
                        tracing::warn!(
                            point_id = %pt.point_id,
                            %err,
                            "failed to inspect point during retention GC; keeping SQLite row"
                        );
                        false
                    }
                };
                if removed_ok {
                    store.delete_point(&pt.point_id)?;
                    report.removed_points.push(pt.point_id);
                } else if !pt.frozen_disk_id.is_empty() {
                    retained_disks.insert(pt.frozen_disk_id);
                }
            }
        }

        // Protect disks attached to live machines and active DiskBank entries.
        let machines = backend.list_machines(filter.clone()).await?;
        for m in &machines {
            if let Some(disk_id) = extract_boot_disk_id(m) {
                retained_disks.insert(disk_id);
            }
        }
        for pt in backend.list_points(filter.clone()).await? {
            for pd in pt.disks {
                retained_disks.insert(pd.disk);
            }
        }
        for entry in store.list_disk_bank(Some(service))? {
            if report.retained_points.contains(&entry.point_id) {
                retained_disks.insert(entry.disk_id);
            }
        }

        // Collect all unused disks labeled for this service that are no longer referenced.
        let unused_disks = backend.list_disks(Some(true), filter).await?;
        for disk in unused_disks {
            if !retained_disks.contains(&disk.id) && backend.remove_disk(&disk.id).await.is_ok() {
                let _ = store.delete_disk_bank_entry(&disk.id);
                report.removed_orphan_disks.push(disk.id);
            }
        }

        Ok(report)
    }
}

/// Handle returned by [`DiskBank::spawn_replenish_for_point`] for observing background disk copies.
pub type ReplenishTaskHandle = tokio::task::JoinHandle<Result<Vec<String>, CtrlError>>;

/// Outcome of creating a VM from a golden Point via `DiskBank` or inline fallback.
#[derive(Debug, Clone)]
pub struct ForkCreationResult {
    pub placed: Placed,
    pub disk_id: String,
    pub disk_bank_hit: bool,
    pub used_inline_fallback: bool,
}

#[derive(Default)]
struct DiskBankSlots {
    /// Keyed by `(service_name, point_id)` -> FIFO queue of pre-copied disk IDs.
    queues: HashMap<(String, String), VecDeque<String>>,
    /// Per-`(service_name, point_id)` purge generation preventing stale background copies from
    /// being inserted after `purge_stale_for_service` has superseded that Point.
    purge_epochs: HashMap<(String, String), u64>,
    /// Single-flight per-`(service_name, point_id)` replenishment guard consolidated under the
    /// `slots` mutex so admission, epoch capture, purge invalidation, and loop exit are atomic.
    in_flight: HashSet<(String, String)>,
}

struct BorrowedReplenishGuard<'a> {
    bank: &'a DiskBank,
    key: (String, String),
    released: bool,
}

impl Drop for BorrowedReplenishGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.bank.finish_replenish(&self.key);
        }
    }
}

struct OwnedReplenishGuard {
    bank: Arc<DiskBank>,
    key: (String, String),
    released: bool,
}

impl Drop for OwnedReplenishGuard {
    fn drop(&mut self) {
        if !self.released {
            self.bank.finish_replenish(&self.key);
        }
    }
}

/// Pre-copies frozen `Point.disks[0].disk` strictly after `Point.Ready` so burst forks avoid
/// cold disk-copy stalls, automatically falling back to inline `Disk.Copy + Create(FromPoint)`.
pub struct DiskBank {
    store: Arc<StateStore>,
    slots: Mutex<DiskBankSlots>,
    /// `#1936` storage-pool utilization ceiling (`f64::to_bits`, defaults to 0.75).
    max_pool_utilization_bits: AtomicU64,
}

impl std::fmt::Debug for DiskBank {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskBank")
            .field("pool_budget_limit", &self.pool_budget_limit())
            .finish_non_exhaustive()
    }
}

impl DiskBank {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self {
            store,
            slots: Mutex::new(DiskBankSlots::default()),
            max_pool_utilization_bits: AtomicU64::new(DEFAULT_POOL_BUDGET_LIMIT.to_bits()),
        }
    }

    /// Configures the `#1936` storage-pool utilization ceiling enforced before each copy.
    pub fn with_pool_budget_limit(self, max_utilization: f64) -> Self {
        self.set_pool_budget_limit(max_utilization);
        self
    }

    /// Updates the `#1936` storage-pool utilization ceiling (clamped to `0.10..=0.95`).
    pub fn set_pool_budget_limit(&self, max_utilization: f64) {
        let clamped = if max_utilization.is_finite() {
            max_utilization.clamp(0.10, 0.95)
        } else {
            DEFAULT_POOL_BUDGET_LIMIT
        };
        self.max_pool_utilization_bits
            .store(clamped.to_bits(), Ordering::Release);
    }

    pub fn pool_budget_limit(&self) -> f64 {
        f64::from_bits(self.max_pool_utilization_bits.load(Ordering::Acquire))
    }

    fn lock_slots(&self) -> std::sync::MutexGuard<'_, DiskBankSlots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Atomically verifies `queues[key].len() < target_size`, inserts `key` into
    /// `slots.in_flight`, and captures `start_epoch` under the single `slots` mutex.
    fn try_begin_replenish(
        &self,
        service: &str,
        point_id: &str,
        target_size: usize,
    ) -> Option<((String, String), u64)> {
        if target_size == 0 {
            return None;
        }
        let key = (service.to_owned(), point_id.to_owned());
        let mut slots = self.lock_slots();
        if slots.queues.get(&key).map_or(0, VecDeque::len) >= target_size {
            return None;
        }
        if !slots.in_flight.insert(key.clone()) {
            return None;
        }
        let start_epoch = slots.purge_epochs.get(&key).copied().unwrap_or(0);
        Some((key, start_epoch))
    }

    fn finish_replenish(&self, key: &(String, String)) {
        self.lock_slots().in_flight.remove(key);
    }

    /// Returns `true` if a single-flight replenishment is currently running for `(service, point_id)`.
    pub fn is_replenish_in_flight(&self, service: &str, point_id: &str) -> bool {
        self.lock_slots()
            .in_flight
            .contains(&(service.to_owned(), point_id.to_owned()))
    }

    /// Reloads persisted pre-copied disk entries from SQLite WAL after restart.
    pub fn load_from_store(&self) -> Result<usize, CtrlError> {
        let entries = self.store.list_disk_bank(None)?;
        let mut slots = self.lock_slots();
        slots.queues.clear();
        let count = entries.len();
        for entry in entries {
            slots
                .queues
                .entry((entry.service_name, entry.point_id))
                .or_default()
                .push_back(entry.disk_id);
        }
        Ok(count)
    }

    pub fn available_for(&self, service: &str, point_id: &str) -> usize {
        self.lock_slots()
            .queues
            .get(&(service.to_owned(), point_id.to_owned()))
            .map_or(0, VecDeque::len)
    }

    pub fn all_tracked_disks(&self) -> HashSet<String> {
        self.lock_slots()
            .queues
            .values()
            .flat_map(|q| q.iter().cloned())
            .collect()
    }

    fn validate_replenish_args(point: &Point, target_size: usize) -> Result<&str, CtrlError> {
        if !point.ready || point.failed.is_some() {
            return Err(CtrlError::PointNotReady {
                point_id: point.id.clone(),
                reason: point
                    .failed
                    .clone()
                    .unwrap_or_else(|| "Point.Ready has not completed".to_owned()),
            });
        }
        let Some(frozen) = point.disks.first() else {
            return Err(CtrlError::PointNotReady {
                point_id: point.id.clone(),
                reason: "point has no frozen root disk".to_owned(),
            });
        };
        if target_size > sluice_proto::MAX_DISK_BANK_SIZE {
            return Err(CtrlError::InvalidArgument(format!(
                "disk_bank_size ({target_size}) exceeds maximum allowed ({})",
                sluice_proto::MAX_DISK_BANK_SIZE
            )));
        }
        Ok(frozen.disk.as_str())
    }

    #[allow(clippy::too_many_arguments)]
    async fn replenish_loop(
        &self,
        service: &str,
        point: &Point,
        frozen_disk_id: &str,
        target_size: usize,
        start_epoch: u64,
        guard_released: &mut bool,
        backend: &dyn VirtaxControlBackend,
    ) -> Result<Vec<String>, CtrlError> {
        let key = (service.to_owned(), point.id.clone());
        let mut created = Vec::new();
        let mut copies_done = 0usize;

        loop {
            let should_exit = {
                let mut slots = self.lock_slots();
                let current_epoch = slots.purge_epochs.get(&key).copied().unwrap_or(0);
                let existing = slots.queues.get(&key).map_or(0, VecDeque::len);
                if current_epoch != start_epoch
                    || existing >= target_size
                    || copies_done >= sluice_proto::MAX_DISK_BANK_SIZE
                {
                    slots.in_flight.remove(&key);
                    *guard_released = true;
                    true
                } else {
                    false
                }
            };
            if should_exit {
                break;
            }

            // Enforce #1936 storage-pool headroom budget before copying each scratch disk.
            let usage = backend.cluster_pool().await?;
            let utilization = usage.utilization();
            let limit = self.pool_budget_limit();
            if utilization > limit {
                return Err(CtrlError::PoolBudgetBlocked {
                    used_bytes: usage.used_bytes,
                    usable_bytes: usage.usable_bytes(),
                    utilization,
                    limit,
                });
            }

            let labels = BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_SERVICE.to_owned(), service.to_owned()),
                (LABEL_ROLE.to_owned(), "disk-bank".to_owned()),
                (LABEL_ORIGIN_POINT.to_owned(), point.id.clone()),
            ]);
            let copy_name = format!("{service}-bank-{}-{copies_done}", point.id);
            let copied = backend
                .copy_disk(frozen_disk_id, Some(copy_name), labels)
                .await?;
            let ready_disk = backend.wait_disk_ready(&copied.id).await?;
            copies_done += 1;

            // Persist to SQLite WAL before exposing in-memory so concurrent pops never race ahead.
            self.store.insert_disk_bank_entry(&StoredDiskBankEntry {
                disk_id: ready_disk.id.clone(),
                service_name: service.to_owned(),
                point_id: point.id.clone(),
                created_at_ms: now_unix_ms(),
            })?;

            let (accepted, finished) = {
                let mut slots = self.lock_slots();
                let current_epoch = slots.purge_epochs.get(&key).copied().unwrap_or(0);
                if current_epoch != start_epoch {
                    (false, false)
                } else {
                    let queue = slots.queues.entry(key.clone()).or_default();
                    if queue.len() < target_size {
                        queue.push_back(ready_disk.id.clone());
                        let done = queue.len() >= target_size
                            || copies_done >= sluice_proto::MAX_DISK_BANK_SIZE;
                        if done {
                            slots.in_flight.remove(&key);
                            *guard_released = true;
                        }
                        (true, done)
                    } else {
                        (false, false)
                    }
                }
            };

            if accepted {
                created.push(ready_disk.id);
                if finished {
                    break;
                }
            } else {
                let _ = self.store.delete_disk_bank_entry(&ready_disk.id);
                let _ = backend.remove_disk(&ready_disk.id).await;
                // Re-enter the top-of-loop atomic exit check so `in_flight` is released only
                // after SQLite and backend cleanup complete (and continues if a concurrent burst
                // popped a slot while cleanup ran on a non-purged Point).
            }
        }

        Ok(created)
    }

    /// Pre-copies scratch disks from `point.disks[0].disk`, strictly refusing unready Points,
    /// enforcing `#1936` pool budget and `disk_bank_size <= 32`, and deduplicating concurrent
    /// replenishment runs with a single-flight per-point guard.
    pub async fn replenish_for_point(
        &self,
        service: &str,
        point: &Point,
        target_size: usize,
        backend: &dyn VirtaxControlBackend,
    ) -> Result<Vec<String>, CtrlError> {
        let frozen_disk = Self::validate_replenish_args(point, target_size)?.to_owned();
        let Some((key, start_epoch)) = self.try_begin_replenish(service, &point.id, target_size)
        else {
            return Ok(Vec::new());
        };
        let mut guard = BorrowedReplenishGuard {
            bank: self,
            key,
            released: false,
        };
        self.replenish_loop(
            service,
            point,
            &frozen_disk,
            target_size,
            start_epoch,
            &mut guard.released,
            backend,
        )
        .await
    }

    /// Non-blocking single-flight background replenishment helper.
    ///
    /// Validates `Point.Ready`, `disk_bank_size <= 32`, and atomically acquires the
    /// per-`(service, point_id)` single-flight guard and `purge_epoch` under the single `slots`
    /// mutex before spawning a background copy task. Returns immediately with `Ok(None)` if the
    /// bank is already full or another replenishment is already in flight for the same Point,
    /// ensuring concurrent bursts never spawn duplicate disk copies or exceed `disk_bank_size`.
    pub fn spawn_replenish_for_point(
        self: &Arc<Self>,
        service: impl Into<String>,
        point: Point,
        target_size: usize,
        backend: Arc<dyn VirtaxControlBackend>,
    ) -> Result<Option<ReplenishTaskHandle>, CtrlError> {
        let frozen_disk = Self::validate_replenish_args(&point, target_size)?.to_owned();
        let service = service.into();
        let Some((key, start_epoch)) = self.try_begin_replenish(&service, &point.id, target_size)
        else {
            return Ok(None);
        };
        let mut guard = OwnedReplenishGuard {
            bank: Arc::clone(self),
            key,
            released: false,
        };
        let bank = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let res = bank
                .replenish_loop(
                    &service,
                    &point,
                    &frozen_disk,
                    target_size,
                    start_epoch,
                    &mut guard.released,
                    backend.as_ref(),
                )
                .await;
            drop(guard);
            if let Err(ref err) = res {
                tracing::warn!(
                    service = %service,
                    point_id = %point.id,
                    error = %err,
                    "background DiskBank replenishment stopped"
                );
            }
            res
        });
        Ok(Some(handle))
    }

    /// Immediately claims one pre-copied scratch disk for a burst fork without blocking on
    /// replacement disk copy, spawning a single-flight background replenishment if needed.
    pub fn claim_disk_for_burst(
        self: &Arc<Self>,
        service: &str,
        point: &Point,
        target_size: usize,
        backend: Arc<dyn VirtaxControlBackend>,
    ) -> Option<String> {
        let claimed = self.pop_disk(service, &point.id)?;
        if target_size > 0 {
            let _ = self.spawn_replenish_for_point(service, point.clone(), target_size, backend);
        }
        Some(claimed)
    }

    fn pop_disk(&self, service: &str, point_id: &str) -> Option<String> {
        let key = (service.to_owned(), point_id.to_owned());
        let mut slots = self.lock_slots();
        let disk_id = slots.queues.get_mut(&key).and_then(VecDeque::pop_front);
        if slots.queues.get(&key).is_some_and(VecDeque::is_empty) {
            slots.queues.remove(&key);
        }
        if let Some(ref id) = disk_id {
            let _ = self.store.delete_disk_bank_entry(id);
        }
        disk_id
    }

    /// Removes pre-copied disks belonging to superseded Points for a service and invalidates
    /// any in-flight background replenishment targeting those superseded Points.
    pub async fn purge_stale_for_service(
        &self,
        service: &str,
        active_point_id: Option<&str>,
        backend: &dyn VirtaxControlBackend,
    ) -> Vec<String> {
        let stale: Vec<String> = {
            let mut slots = self.lock_slots();
            let mut stale_keys: HashSet<(String, String)> = slots
                .queues
                .keys()
                .filter(|(svc, pt)| svc == service && active_point_id != Some(pt.as_str()))
                .cloned()
                .collect();
            stale_keys.extend(
                slots
                    .in_flight
                    .iter()
                    .filter(|(svc, pt)| svc == service && active_point_id != Some(pt.as_str()))
                    .cloned(),
            );
            let mut disks = Vec::new();
            for key in stale_keys {
                let epoch = slots.purge_epochs.entry(key.clone()).or_insert(0);
                *epoch = epoch.wrapping_add(1);
                if let Some(q) = slots.queues.remove(&key) {
                    disks.extend(q);
                }
            }
            disks
        };

        let mut removed = Vec::new();
        for disk_id in stale {
            let _ = self.store.delete_disk_bank_entry(&disk_id);
            if backend.remove_disk(&disk_id).await.is_ok() {
                removed.push(disk_id);
            }
        }
        removed
    }

    fn validate_from_point_frozen_disk(point: &Point) -> Result<&str, CtrlError> {
        if !point.ready || point.failed.is_some() {
            return Err(CtrlError::PointNotReady {
                point_id: point.id.clone(),
                reason: "point is not ready for FromPoint fork".to_owned(),
            });
        }
        let Some(frozen) = point.disks.first() else {
            return Err(CtrlError::PointNotReady {
                point_id: point.id.clone(),
                reason: "point has no frozen disk".to_owned(),
            });
        };
        Ok(frozen.disk.as_str())
    }

    fn build_from_point_machine_spec(
        spec: &ServiceSpec,
        point: &Point,
        revision_id: &str,
        role: &str,
        vm_name: &str,
        disk_id: String,
    ) -> CreateMachineSpec {
        let labels = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), spec.name.clone()),
            (LABEL_REVISION.to_owned(), revision_id.to_owned()),
            (LABEL_ROLE.to_owned(), role.to_owned()),
            (LABEL_ORIGIN_POINT.to_owned(), point.id.clone()),
            (LABEL_APP_PORT.to_owned(), spec.app_port.to_string()),
        ]);
        CreateMachineSpec {
            name: vm_name.to_owned(),
            source: MachineSource::FromPoint {
                point_id: point.id.clone(),
                disk_id,
            },
            network_id: spec.network_id.clone(),
            egress: spec.egress_mode.clone(),
            labels,
            tags: vec!["sluice".to_owned(), role.to_owned()],
            on_worker: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_from_point_inline_fallback(
        spec: &ServiceSpec,
        point: &Point,
        frozen_disk: &str,
        revision_id: &str,
        role: &str,
        vm_name: &str,
        backend: &dyn VirtaxControlBackend,
    ) -> Result<ForkCreationResult, CtrlError> {
        let copy_labels = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), spec.name.clone()),
            (LABEL_REVISION.to_owned(), revision_id.to_owned()),
            (LABEL_ROLE.to_owned(), "inline-copy".to_owned()),
            (LABEL_ORIGIN_POINT.to_owned(), point.id.clone()),
        ]);
        let copied = backend
            .copy_disk(
                frozen_disk,
                Some(format!("{}-inline-{}", spec.name, point.id)),
                copy_labels,
            )
            .await?;
        let ready_disk = backend.wait_disk_ready(&copied.id).await?;
        let placed = backend
            .create_machine(Self::build_from_point_machine_spec(
                spec,
                point,
                revision_id,
                role,
                vm_name,
                ready_disk.id.clone(),
            ))
            .await?;

        Ok(ForkCreationResult {
            placed,
            disk_id: ready_disk.id,
            disk_bank_hit: false,
            used_inline_fallback: true,
        })
    }

    /// Creates a VM from `point` using a pre-copied `DiskBank` scratch disk when available,
    /// immediately scheduling single-flight background replenishment right after `pop_disk` so
    /// replacement disk copies overlap with `Machine.Create(FromPoint)` and never block the burst.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_from_point_with_background_replenish(
        self: &Arc<Self>,
        spec: &ServiceSpec,
        point: &Point,
        revision_id: &str,
        role: &str,
        vm_name: String,
        backend: Arc<dyn VirtaxControlBackend>,
    ) -> Result<ForkCreationResult, CtrlError> {
        let frozen_disk = Self::validate_from_point_frozen_disk(point)?.to_owned();

        // Fast path: consume a pre-copied DiskBank disk and immediately trigger non-blocking
        // single-flight background replenishment so replacement copies overlap Machine.Create.
        if let Some(pre_copied) = self.pop_disk(&spec.name, &point.id) {
            if spec.scale.disk_bank_size > 0 {
                let _ = self.spawn_replenish_for_point(
                    &spec.name,
                    point.clone(),
                    spec.scale.disk_bank_size,
                    Arc::clone(&backend),
                );
            }
            match backend
                .create_machine(Self::build_from_point_machine_spec(
                    spec,
                    point,
                    revision_id,
                    role,
                    &vm_name,
                    pre_copied.clone(),
                ))
                .await
            {
                Ok(placed) => {
                    return Ok(ForkCreationResult {
                        placed,
                        disk_id: pre_copied,
                        disk_bank_hit: true,
                        used_inline_fallback: false,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        service = %spec.name,
                        point_id = %point.id,
                        disk_id = %pre_copied,
                        error = %err,
                        "FromPoint rejected pre-copied DiskBank disk; falling back to inline Disk.Copy"
                    );
                    let _ = backend.remove_disk(&pre_copied).await;
                }
            }
        }

        // Fallback path: inline Disk.Copy(point.disks[0].disk) + Disk.Ready + Machine.Create(FromPoint).
        let res = Self::create_from_point_inline_fallback(
            spec,
            point,
            &frozen_disk,
            revision_id,
            role,
            &vm_name,
            backend.as_ref(),
        )
        .await?;
        if spec.scale.disk_bank_size > 0 {
            let _ = self.spawn_replenish_for_point(
                &spec.name,
                point.clone(),
                spec.scale.disk_bank_size,
                backend,
            );
        }
        Ok(res)
    }

    /// Creates a VM from `point` using a pre-copied `DiskBank` scratch disk when available,
    /// falling back automatically to inline `Disk.Copy + Machine.Create(FromPoint)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_from_point_with_fallback(
        &self,
        spec: &ServiceSpec,
        point: &Point,
        revision_id: &str,
        role: &str,
        vm_name: String,
        backend: &dyn VirtaxControlBackend,
    ) -> Result<ForkCreationResult, CtrlError> {
        let frozen_disk = Self::validate_from_point_frozen_disk(point)?.to_owned();

        // Fast path: consume a pre-copied DiskBank disk.
        if let Some(pre_copied) = self.pop_disk(&spec.name, &point.id) {
            match backend
                .create_machine(Self::build_from_point_machine_spec(
                    spec,
                    point,
                    revision_id,
                    role,
                    &vm_name,
                    pre_copied.clone(),
                ))
                .await
            {
                Ok(placed) => {
                    return Ok(ForkCreationResult {
                        placed,
                        disk_id: pre_copied,
                        disk_bank_hit: true,
                        used_inline_fallback: false,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        service = %spec.name,
                        point_id = %point.id,
                        disk_id = %pre_copied,
                        error = %err,
                        "FromPoint rejected pre-copied DiskBank disk; falling back to inline Disk.Copy"
                    );
                    let _ = backend.remove_disk(&pre_copied).await;
                }
            }
        }

        // Fallback path: inline Disk.Copy(point.disks[0].disk) + Disk.Ready + Machine.Create(FromPoint).
        Self::create_from_point_inline_fallback(
            spec,
            point,
            &frozen_disk,
            revision_id,
            role,
            &vm_name,
            backend,
        )
        .await
    }
}

/// Result of running a dry-boot restore drill against a Point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreDrillReport {
    pub service: String,
    pub point_id: String,
    pub passed: bool,
    pub drill_machine_id: Option<String>,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Manages Point capture, configurable settle delay, pinning, mandatory dry-boot restore drills,
/// pool-budget retention GC, live-shrink rejection, and chunked `Fs.Write`.
pub struct PointManager {
    backend: Arc<dyn VirtaxControlBackend>,
    store: Arc<StateStore>,
    events: EventBus,
    disk_bank: Arc<DiskBank>,
    budget_guard: PoolBudgetGuard,
    drill_probe: Arc<dyn DrillReadinessProbe>,
    settle_delay: Duration,
    metrics: Option<Arc<MetricsRegistry>>,
    otlp: Option<Arc<OtlpExporter>>,
}

impl std::fmt::Debug for PointManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PointManager")
            .field("settle_delay", &self.settle_delay)
            .field("budget_guard", &self.budget_guard)
            .finish()
    }
}

impl PointManager {
    pub fn new(
        backend: Arc<dyn VirtaxControlBackend>,
        store: Arc<StateStore>,
        events: EventBus,
        disk_bank: Arc<DiskBank>,
        budget_guard: PoolBudgetGuard,
        drill_probe: Arc<dyn DrillReadinessProbe>,
        settle_delay: Duration,
    ) -> Self {
        disk_bank.set_pool_budget_limit(budget_guard.max_utilization());
        Self {
            backend,
            store,
            events,
            disk_bank,
            budget_guard,
            drill_probe,
            settle_delay,
            metrics: None,
            otlp: None,
        }
    }

    pub fn with_observability(
        mut self,
        metrics: Arc<MetricsRegistry>,
        otlp: Option<Arc<OtlpExporter>>,
    ) -> Self {
        self.metrics = Some(metrics);
        self.otlp = otlp;
        self
    }

    pub fn settle_delay(&self) -> Duration {
        self.settle_delay
    }

    pub fn budget_guard(&self) -> &PoolBudgetGuard {
        &self.budget_guard
    }

    pub fn disk_bank(&self) -> &Arc<DiskBank> {
        &self.disk_bank
    }

    /// Captures a Point from `source_machine_id`, waits for `Point.Ready`, pins it, executes a
    /// mandatory dry-boot restore drill, and ONLY promotes it to golden if the drill passes.
    pub async fn capture_and_promote_golden(
        &self,
        spec: &ServiceSpec,
        source_machine_id: &str,
        revision_id: &str,
    ) -> Result<(Point, RestoreDrillReport, RetentionGcReport), CtrlError> {
        // 1. Enforce storage pool budget before creating any new Point layers.
        self.budget_guard
            .check_capture_budget(&spec.name, self.backend.as_ref(), &self.events)
            .await?;

        // 2. Post-boot settle delay before capture so guest memory and disks stabilize.
        if !self.settle_delay.is_zero() {
            tokio::time::sleep(self.settle_delay).await;
        }

        // 3. Capture Point and await Point.Ready before touching frozen disks.
        let labels = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), spec.name.clone()),
            (LABEL_REVISION.to_owned(), revision_id.to_owned()),
            (LABEL_ROLE.to_owned(), "golden-candidate".to_owned()),
        ]);
        let captured = self
            .backend
            .capture_point(
                source_machine_id,
                Some(format!("{}-{revision_id}-pt", spec.name)),
                labels,
            )
            .await?;
        let ready_point = self.backend.wait_point_ready(&captured.id).await?;
        if !ready_point.ready || ready_point.failed.is_some() {
            let reason = ready_point
                .failed
                .clone()
                .unwrap_or_else(|| "point failed to reach Ready state".to_owned());
            let _ = self.backend.remove_point(&ready_point.id).await;
            return Err(CtrlError::PointNotReady {
                point_id: ready_point.id,
                reason,
            });
        }
        let frozen_disk_id = ready_point
            .disks
            .first()
            .map(|d| d.disk.clone())
            .ok_or_else(|| CtrlError::PointNotReady {
                point_id: ready_point.id.clone(),
                reason: "point ready response contained no frozen disk".to_owned(),
            })?;

        // 4. Pin the Point so worker storage retains all layers locally.
        let pinned_point = self
            .backend
            .pin_point(&ready_point.id, Vec::new())
            .await?;

        // Record candidate in SQLite WAL (is_golden = false until drill passes).
        self.store.upsert_point(&StoredPoint {
            point_id: pinned_point.id.clone(),
            service_name: spec.name.clone(),
            revision_id: revision_id.to_owned(),
            frozen_disk_id: frozen_disk_id.clone(),
            pinned: true,
            drill_passed: false,
            is_golden: false,
            created_at_ms: now_unix_ms(),
        })?;

        // 5. Mandatory dry-boot restore drill BEFORE golden promotion.
        let drill = self.run_restore_drill(spec, &pinned_point, revision_id).await;
        if !drill.passed {
            // Abort promotion, unpin and remove the broken candidate Point, preserving any prior golden Point.
            let unpin_ok = match self.backend.unpin_point(&pinned_point.id).await {
                Ok(_) => true,
                Err(err) => {
                    tracing::warn!(point_id = %pinned_point.id, %err, "failed to unpin broken candidate point");
                    false
                }
            };
            if unpin_ok {
                match self.backend.remove_point(&pinned_point.id).await {
                    Ok(()) | Err(CtrlError::PointNotFound(_)) => {
                        let _ = self.store.delete_point(&pinned_point.id);
                    }
                    Err(err) => {
                        tracing::warn!(point_id = %pinned_point.id, %err, "failed to remove broken candidate point");
                    }
                }
            }
            let _ = self.backend.remove_disk(&frozen_disk_id).await;

            return Err(CtrlError::RestoreDrillFailed {
                point_id: pinned_point.id,
                reason: drill
                    .error
                    .unwrap_or_else(|| "dry-boot restore drill failed".to_owned()),
            });
        }

        // 6. Promote to golden atomically in SQLite WAL.
        self.store.set_golden_point(
            &spec.name,
            &pinned_point.id,
            &frozen_disk_id,
            now_unix_ms(),
        )?;

        // 7. Purge superseded DiskBank entries, replenish DiskBank for the new golden Point,
        // and enforce max_retained_points <= 3 + orphan disk GC.
        let _ = self
            .disk_bank
            .purge_stale_for_service(&spec.name, Some(&pinned_point.id), self.backend.as_ref())
            .await;
        let _ = self
            .disk_bank
            .replenish_for_point(
                &spec.name,
                &pinned_point,
                spec.scale.disk_bank_size,
                self.backend.as_ref(),
            )
            .await?;

        let protected_points = HashSet::from([pinned_point.id.clone()]);
        let protected_disks = self.disk_bank.all_tracked_disks();
        let gc = self
            .budget_guard
            .enforce_retention_and_gc(
                &spec.name,
                spec.max_retained_points,
                &protected_points,
                &protected_disks,
                self.backend.as_ref(),
                self.store.as_ref(),
            )
            .await?;

        Ok((pinned_point, drill, gc))
    }

    /// Runs a standalone dry-boot restore drill on an existing Point and emits the receipt event.
    pub async fn run_restore_drill(
        &self,
        spec: &ServiceSpec,
        point: &Point,
        revision_id: &str,
    ) -> RestoreDrillReport {
        let started = Instant::now();
        let start_ns = now_unix_nanos();
        let frozen_disk = match point.disks.first() {
            Some(d) if point.ready && point.failed.is_none() => d.disk.clone(),
            _ => {
                let reason = "point is not ready or missing frozen disk".to_owned();
                return self.finish_drill_failure(
                    spec,
                    &point.id,
                    revision_id,
                    None,
                    started,
                    start_ns,
                    reason,
                );
            }
        };

        let copy_labels = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), spec.name.clone()),
            (LABEL_REVISION.to_owned(), revision_id.to_owned()),
            (LABEL_ROLE.to_owned(), "drill".to_owned()),
            (LABEL_ORIGIN_POINT.to_owned(), point.id.clone()),
        ]);

        let scratch_disk = match self
            .backend
            .copy_disk(
                &frozen_disk,
                Some(format!("{}-drill-{}", spec.name, point.id)),
                copy_labels,
            )
            .await
        {
            Ok(copied) => match self.backend.wait_disk_ready(&copied.id).await {
                Ok(ready) => ready.id,
                Err(err) => {
                    let _ = self.backend.remove_disk(&copied.id).await;
                    return self.finish_drill_failure(
                        spec,
                        &point.id,
                        revision_id,
                        None,
                        started,
                        start_ns,
                        err.to_string(),
                    );
                }
            },
            Err(err) => {
                return self.finish_drill_failure(
                    spec,
                    &point.id,
                    revision_id,
                    None,
                    started,
                    start_ns,
                    err.to_string(),
                );
            }
        };

        let vm_labels = BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_SERVICE.to_owned(), spec.name.clone()),
            (LABEL_REVISION.to_owned(), revision_id.to_owned()),
            (LABEL_ROLE.to_owned(), "drill".to_owned()),
            (LABEL_ORIGIN_POINT.to_owned(), point.id.clone()),
        ]);
        let drill_vm = match self
            .backend
            .create_machine(CreateMachineSpec {
                name: format!("{}-drill-{}", spec.name, point.id),
                source: MachineSource::FromPoint {
                    point_id: point.id.clone(),
                    disk_id: scratch_disk.clone(),
                },
                network_id: spec.network_id.clone(),
                egress: spec.egress_mode.clone(),
                labels: vm_labels,
                tags: vec!["sluice".to_owned(), "drill".to_owned()],
                on_worker: None,
            })
            .await
        {
            Ok(vm) => vm,
            Err(err) => {
                let _ = self.backend.remove_disk(&scratch_disk).await;
                return self.finish_drill_failure(
                    spec,
                    &point.id,
                    revision_id,
                    None,
                    started,
                    start_ns,
                    err.to_string(),
                );
            }
        };

        // Virtax Machine.Create(FromPoint) auto-starts with wanted=Running; do not call Machine.Start.
        let drill_outcome: Result<(), String> = self
            .drill_probe
            .verify_booted(self.backend.as_ref(), &drill_vm, spec)
            .await;

        // Always tear down the throwaway drill VM (awaiting settled Stopped before Remove) and delete its scratch disk.
        if let Err(err) = stop_and_remove_machine_settled(
            self.backend.as_ref(),
            &drill_vm.id,
            true,
            None,
            Duration::from_secs(20),
        )
        .await
        {
            tracing::warn!(drill_vm = %drill_vm.id, %err, "failed to clean up restore drill VM");
        }
        let _ = self.backend.remove_disk(&scratch_disk).await;

        let elapsed = started.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        match drill_outcome {
            Ok(()) => {
                if let Some(ref metrics) = self.metrics {
                    metrics.record_restore_drill(&spec.name, true, elapsed);
                }
                self.emit_drill_otlp_span(
                    spec,
                    &point.id,
                    revision_id,
                    Some(&drill_vm.id),
                    start_ns,
                    elapsed_ms,
                    true,
                    None,
                );
                let _ = self.events.emit(
                    &spec.name,
                    ReceiptEventKind::RestoreDrillPassed,
                    Some(drill_vm.id.clone()),
                    Some(revision_id.to_owned()),
                    json!({
                        "point_id": point.id,
                        "elapsed_ms": elapsed_ms,
                    }),
                );
                RestoreDrillReport {
                    service: spec.name.clone(),
                    point_id: point.id.clone(),
                    passed: true,
                    drill_machine_id: Some(drill_vm.id),
                    elapsed_ms,
                    error: None,
                }
            }
            Err(reason) => self.finish_drill_failure(
                spec,
                &point.id,
                revision_id,
                Some(drill_vm.id),
                started,
                start_ns,
                reason,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_drill_otlp_span(
        &self,
        spec: &ServiceSpec,
        point_id: &str,
        revision_id: &str,
        drill_machine_id: Option<&str>,
        start_ns: u64,
        elapsed_ms: u64,
        passed: bool,
        error: Option<&str>,
    ) {
        let Some(ref otlp) = self.otlp else {
            return;
        };
        let probe_kind = match &spec.health_probe.probe {
            ProbeKind::Http { .. } => "http",
            ProbeKind::Grpc { .. } => "grpc",
            ProbeKind::Tcp => "tcp",
        };
        let mut attrs = vec![
            (
                "sluice.service".to_owned(),
                OtlpAttrValue::String(spec.name.clone()),
            ),
            (
                "sluice.point_id".to_owned(),
                OtlpAttrValue::String(point_id.to_owned()),
            ),
            (
                "sluice.revision".to_owned(),
                OtlpAttrValue::String(revision_id.to_owned()),
            ),
            (
                "sluice.probe_kind".to_owned(),
                OtlpAttrValue::String(probe_kind.to_owned()),
            ),
            ("sluice.passed".to_owned(), OtlpAttrValue::Bool(passed)),
            (
                "sluice.elapsed_ms".to_owned(),
                OtlpAttrValue::Int(elapsed_ms as i64),
            ),
        ];
        if let Some(mch) = drill_machine_id {
            attrs.push((
                "sluice.drill_machine_id".to_owned(),
                OtlpAttrValue::String(mch.to_owned()),
            ));
        }
        let status = match error {
            Some(msg) => OtlpSpanStatus::Error(msg.to_owned()),
            None => OtlpSpanStatus::Ok,
        };
        otlp.emit_span(OtlpSpan::finished(
            "restore_drill",
            start_ns,
            now_unix_nanos(),
            attrs,
            status,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_drill_failure(
        &self,
        spec: &ServiceSpec,
        point_id: &str,
        revision_id: &str,
        drill_machine_id: Option<String>,
        started: Instant,
        start_ns: u64,
        reason: String,
    ) -> RestoreDrillReport {
        let elapsed = started.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        if let Some(ref metrics) = self.metrics {
            metrics.record_restore_drill(&spec.name, false, elapsed);
        }
        self.emit_drill_otlp_span(
            spec,
            point_id,
            revision_id,
            drill_machine_id.as_deref(),
            start_ns,
            elapsed_ms,
            false,
            Some(&reason),
        );
        let _ = self.events.emit(
            &spec.name,
            ReceiptEventKind::RestoreDrillFailed,
            drill_machine_id.clone(),
            Some(revision_id.to_owned()),
            json!({
                "point_id": point_id,
                "elapsed_ms": elapsed_ms,
                "reason": reason,
            }),
        );
        RestoreDrillReport {
            service: spec.name.clone(),
            point_id: point_id.to_owned(),
            passed: false,
            drill_machine_id,
            elapsed_ms,
            error: Some(reason),
        }
    }

    /// Resizes a machine while strictly rejecting live memory shrink on `Running` or `Paused` VMs.
    pub async fn resize_machine_guarded(
        &self,
        machine_id: &str,
        requested_cpus: Option<u32>,
        requested_memory_bytes: Option<u64>,
    ) -> Result<Placed, CtrlError> {
        let current = self.backend.get_machine(machine_id).await?;
        let phase = Phase::try_from(current.phase).unwrap_or(Phase::Stopped);
        let current_mem = current.shape.as_ref().map_or(0, |s| s.memory);

        if let Some(req_mem) = requested_memory_bytes {
            if req_mem == 0 {
                return Err(CtrlError::InvalidArgument(
                    "requested memory_bytes must be > 0".to_owned(),
                ));
            }
            let is_live = matches!(phase, Phase::Running | Phase::Paused);
            if is_live && req_mem < current_mem {
                return Err(CtrlError::LiveMemoryShrinkForbidden {
                    machine_id: machine_id.to_owned(),
                    current_bytes: current_mem,
                    requested_bytes: req_mem,
                });
            }
        }

        self.backend
            .resize_machine(machine_id, requested_cpus, requested_memory_bytes)
            .await
    }

    /// Writes a file into a guest VM using `Fs.Write` strictly chunked at `256 KiB`.
    pub async fn write_guest_file(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> Result<FsWriteReport, CtrlError> {
        let report = self
            .backend
            .write_file_chunked(machine_id, path, data, mode)
            .await?;
        debug_assert!(report.max_chunk_bytes <= FS_WRITE_CHUNK_BYTES);
        Ok(report)
    }
}
