#![forbid(unsafe_code)]

//! Sluice multi-protocol demo workload (`sluice-demo-app`).
//!
//! Serves HTTP/1.1 (`/health`, `/work`, `/slow`, `/admin/fault`, `/admin/health`, `/admin/escape`),
//! `h2c` gRPC (`grpc.health.v1.Health/{Check,Watch}`, `sluice.probe.Probe/{Status,Quiesce}`, and
//! bidirectional streaming `sluice.echo.Echo/BidiEcho`), and RFC 6455 WebSocket echo (`/ws`) on a
//! single port, backed by a deterministic read-only CoW memory fixture (`--cow-mib`, default `64`).

pub mod ws;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sluice_proto::pb::sluice::probe::probe_server::{Probe, ProbeServer};
use sluice_proto::pb::sluice::probe::{
    QuiesceReply, QuiesceRequest, StatusReply, StatusRequest,
};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::body::Body as TonicBody;
use tonic::codegen::BoxStream;
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};
use tower::ServiceExt as _;

pub use ws::websocket_accept_key;

pub mod pb {
    #[allow(clippy::all, dead_code, unused_imports, unused_qualifications)]
    pub mod echo {
        tonic::include_proto!("sluice.echo");
    }

    #[allow(clippy::all, dead_code, unused_imports, unused_qualifications)]
    pub mod health {
        tonic::include_proto!("grpc.health.v1");
    }
}

use crate::pb::echo::EchoMessage;
use crate::pb::echo::echo_server::{Echo, EchoServer};
use crate::pb::health::health_check_response::ServingStatus;
use crate::pb::health::health_server::{Health, HealthServer};
use crate::pb::health::{HealthCheckRequest, HealthCheckResponse};

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_COW_MIB: usize = 64;
pub const PAGE_SIZE: usize = 4096;
pub const DEFAULT_RESTORED_PATH: &str = "/sys/kernel/virtax/restored";
pub const DEFAULT_ESCAPE_TARGET: &str = "1.1.1.1:443";

const MAX_ADMIN_BODY_BYTES: usize = 16 * 1024;
const MAX_SLOW_DELAY_MS: u64 = 30_000;
const MAX_ESCAPE_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_SLOW_DELAY_MS: u64 = 250;
const DEFAULT_ESCAPE_TIMEOUT_MS: u64 = 1_000;
const REVISION_HEADER: HeaderName = HeaderName::from_static("x-sluice-revision");

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DemoAppError {
    #[error("invalid CLI argument {flag}: {detail}")]
    InvalidCliArg { flag: String, detail: String },
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemoAppConfig {
    pub listen_addr: SocketAddr,
    pub cow_mib: usize,
    pub revision: String,
    pub machine_id: String,
    pub restored_path: PathBuf,
}

impl Default for DemoAppConfig {
    fn default() -> Self {
        let revision = std::env::var("SLUICE_REVISION")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "v1".to_owned());
        let machine_id = std::env::var("SLUICE_MACHINE_ID")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "demo-app".to_owned());
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR
                .parse()
                .expect("default listen addr is valid"),
            cow_mib: DEFAULT_COW_MIB,
            revision,
            machine_id,
            restored_path: PathBuf::from(DEFAULT_RESTORED_PATH),
        }
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Deterministic, strictly read-only memory fixture designed to populate every 4 KiB
/// physical page before snapshot capture so CoW forks share physical RAM.
#[derive(Debug)]
pub struct CowFixture {
    bytes: Vec<u8>,
    checksum_hex: String,
}

impl CowFixture {
    pub fn new(mib: usize) -> Self {
        let total_bytes = mib.saturating_mul(1024 * 1024);
        let mut bytes = vec![0u8; total_bytes];
        let mut hasher = Sha256::new();
        hasher.update((total_bytes as u64).to_le_bytes());

        let pages = total_bytes / PAGE_SIZE;
        for page_idx in 0..pages {
            let base = page_idx * PAGE_SIZE;
            for word_idx in 0..8usize {
                let seed = ((page_idx as u64) << 16) ^ (word_idx as u64) ^ 0x534C_5549_4345_434F;
                let word = splitmix64(seed) | 1;
                let offset = base + word_idx * 8;
                bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
            }
            let tail_word = splitmix64((page_idx as u64) ^ 0xCAFE_BABE_1234_5678) | 1;
            let tail_offset = base + PAGE_SIZE - 8;
            bytes[tail_offset..tail_offset + 8].copy_from_slice(&tail_word.to_le_bytes());

            hasher.update(&bytes[base..base + 64]);
            hasher.update(&bytes[tail_offset..tail_offset + 8]);
        }

        let digest = hasher.finalize();
        let mut checksum_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut checksum_hex, "{b:02x}");
        }

        Self {
            bytes,
            checksum_hex,
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn page_count(&self) -> usize {
        self.bytes.len() / PAGE_SIZE
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn checksum_hex(&self) -> &str {
        &self.checksum_hex
    }

    pub fn sample_u64(&self, index: usize) -> u64 {
        let pages = self.page_count();
        if pages == 0 {
            return 0;
        }
        let page = index % pages;
        let base = page * PAGE_SIZE;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.bytes[base..base + 8]);
        u64::from_le_bytes(buf)
    }
}

pub fn parse_cli_args<I, S>(args: I) -> Result<DemoAppConfig, DemoAppError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().skip(1).map(Into::into).collect();
    let mut cfg = DemoAppConfig::default();
    if let Ok(port_str) = std::env::var("PORT")
        && let Ok(port) = port_str.trim().parse::<u16>()
        && port > 0
    {
        cfg.listen_addr.set_port(port);
    }

    let mut idx = 0;
    while idx < raw.len() {
        let arg = &raw[idx];
        if let Some(val) = arg.strip_prefix("--listen=") {
            cfg.listen_addr = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--listen".to_owned(),
                detail: format!("{e}"),
            })?;
        } else if arg == "--listen" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--listen".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.listen_addr = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--listen".to_owned(),
                detail: format!("{e}"),
            })?;
        } else if let Some(val) = arg.strip_prefix("--port=") {
            let port: u16 = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--port".to_owned(),
                detail: format!("{e}"),
            })?;
            cfg.listen_addr.set_port(port);
        } else if arg == "--port" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--port".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            let port: u16 = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--port".to_owned(),
                detail: format!("{e}"),
            })?;
            cfg.listen_addr.set_port(port);
        } else if let Some(val) = arg.strip_prefix("--cow-mib=") {
            cfg.cow_mib = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--cow-mib".to_owned(),
                detail: format!("{e}"),
            })?;
        } else if arg == "--cow-mib" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--cow-mib".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.cow_mib = val.parse().map_err(|e| DemoAppError::InvalidCliArg {
                flag: "--cow-mib".to_owned(),
                detail: format!("{e}"),
            })?;
        } else if let Some(val) = arg.strip_prefix("--revision=") {
            cfg.revision = val.to_owned();
        } else if arg == "--revision" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--revision".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.revision = val.clone();
        } else if let Some(val) = arg.strip_prefix("--machine-id=") {
            cfg.machine_id = val.to_owned();
        } else if arg == "--machine-id" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--machine-id".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.machine_id = val.clone();
        } else if let Some(val) = arg.strip_prefix("--restored-path=") {
            cfg.restored_path = PathBuf::from(val);
        } else if arg == "--restored-path" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| DemoAppError::InvalidCliArg {
                flag: "--restored-path".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.restored_path = PathBuf::from(val);
        } else {
            return Err(DemoAppError::InvalidCliArg {
                flag: arg.clone(),
                detail: "unknown flag".to_owned(),
            });
        }
        idx += 1;
    }

    Ok(cfg)
}

struct FaultController {
    enabled: AtomicBool,
    rate_bps: AtomicU16,
    http_seq: AtomicU64,
    grpc_seq: AtomicU64,
    http_faulted: AtomicU64,
    grpc_faulted: AtomicU64,
}

impl Default for FaultController {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            rate_bps: AtomicU16::new(0),
            http_seq: AtomicU64::new(0),
            grpc_seq: AtomicU64::new(0),
            http_faulted: AtomicU64::new(0),
            grpc_faulted: AtomicU64::new(0),
        }
    }
}

impl FaultController {
    fn set(&self, enabled: bool, rate: f64) {
        let clamped = if rate.is_finite() {
            rate.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let bps = if enabled {
            (clamped * 10_000.0).round() as u16
        } else {
            0
        };
        self.rate_bps.store(bps, Ordering::Release);
        self.enabled.store(enabled && bps > 0, Ordering::Release);
        self.http_seq.store(0, Ordering::Release);
        self.grpc_seq.store(0, Ordering::Release);
    }

    fn toggle(&self) {
        let currently_on = self.enabled.load(Ordering::Acquire);
        self.set(!currently_on, if currently_on { 0.0 } else { 1.0 });
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn rate(&self) -> f64 {
        f64::from(self.rate_bps.load(Ordering::Acquire)) / 10_000.0
    }

    fn should_trip(counter: &AtomicU64, faulted: &AtomicU64, enabled: bool, bps: u16) -> bool {
        if !enabled || bps == 0 {
            return false;
        }
        if bps >= 10_000 {
            faulted.fetch_add(1, Ordering::AcqRel);
            return true;
        }
        let n = counter.fetch_add(1, Ordering::AcqRel);
        let prev = (n * u64::from(bps)) / 10_000;
        let curr = ((n + 1) * u64::from(bps)) / 10_000;
        if curr > prev {
            faulted.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    fn should_fault_http(&self) -> bool {
        Self::should_trip(
            &self.http_seq,
            &self.http_faulted,
            self.enabled.load(Ordering::Acquire),
            self.rate_bps.load(Ordering::Acquire),
        )
    }

    fn should_fault_grpc(&self) -> bool {
        Self::should_trip(
            &self.grpc_seq,
            &self.grpc_faulted,
            self.enabled.load(Ordering::Acquire),
            self.rate_bps.load(Ordering::Acquire),
        )
    }

    fn snapshot_json(&self) -> serde_json::Value {
        json!({
            "enabled": self.is_enabled(),
            "rate": self.rate(),
            "http_status": 500,
            "grpc_code": "INTERNAL",
            "http_faulted": self.http_faulted.load(Ordering::Acquire),
            "grpc_faulted": self.grpc_faulted.load(Ordering::Acquire),
        })
    }
}

fn read_restored_pair(path: &Path) -> (u64, String) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (0, "boot".to_owned());
    };
    let mut parts = raw.split_whitespace();
    let Some(seq_s) = parts.next() else {
        return (0, "boot".to_owned());
    };
    let Some(why_s) = parts.next() else {
        return (0, "boot".to_owned());
    };
    if parts.next().is_some() {
        return (0, "boot".to_owned());
    }
    match seq_s.parse::<u64>() {
        Ok(seq) => (seq, why_s.to_owned()),
        Err(_) => (0, "boot".to_owned()),
    }
}

struct AppState {
    revision: String,
    machine_id: String,
    restored_path: PathBuf,
    cow: Arc<CowFixture>,
    faults: FaultController,
    grpc_serving: AtomicBool,
    request_seq: AtomicU64,
}

fn is_known_grpc_health_service(service: &str) -> bool {
    matches!(
        service,
        "" | "sluice.echo.Echo"
            | "sluice.probe.Probe"
            | "grpc.health.v1.Health"
            | "sluice-demo-app"
    )
}

#[derive(Clone)]
struct DemoHealthService {
    state: Arc<AppState>,
}

#[tonic::async_trait]
impl Health for DemoHealthService {
    async fn check(
        &self,
        request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let requested = request.into_inner().service;
        let trimmed = requested.trim();
        if !is_known_grpc_health_service(trimmed) {
            return Err(Status::not_found(format!(
                "unknown gRPC health service: {trimmed}"
            )));
        }
        let status = if self.state.grpc_serving.load(Ordering::Acquire) {
            ServingStatus::Serving
        } else {
            ServingStatus::NotServing
        };
        Ok(Response::new(HealthCheckResponse {
            status: status as i32,
        }))
    }

    async fn watch(
        &self,
        request: Request<HealthCheckRequest>,
    ) -> Result<Response<BoxStream<HealthCheckResponse>>, Status> {
        let requested = request.into_inner().service;
        let trimmed = requested.trim();
        let status = if !is_known_grpc_health_service(trimmed) {
            ServingStatus::ServiceUnknown
        } else if self.state.grpc_serving.load(Ordering::Acquire) {
            ServingStatus::Serving
        } else {
            ServingStatus::NotServing
        };
        let initial = tokio_stream::iter(vec![Ok(HealthCheckResponse {
            status: status as i32,
        })]);
        Ok(Response::new(Box::pin(initial)))
    }
}

#[derive(Clone)]
struct DemoProbeService {
    state: Arc<AppState>,
}

#[tonic::async_trait]
impl Probe for DemoProbeService {
    async fn status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusReply>, Status> {
        let (restored_seq, restored_why) = read_restored_pair(&self.state.restored_path);
        Ok(Response::new(StatusReply {
            machine_id: self.state.machine_id.clone(),
            restored_seq,
            restored_why,
            app_listening: true,
            hook_count: 0,
        }))
    }

    async fn quiesce(
        &self,
        _request: Request<QuiesceRequest>,
    ) -> Result<Response<QuiesceReply>, Status> {
        Ok(Response::new(QuiesceReply {
            ready_for_capture: true,
        }))
    }
}

#[derive(Clone)]
struct DemoEchoService {
    state: Arc<AppState>,
}

#[tonic::async_trait]
impl Echo for DemoEchoService {
    async fn bidi_echo(
        &self,
        request: Request<Streaming<EchoMessage>>,
    ) -> Result<Response<BoxStream<EchoMessage>>, Status> {
        if self.state.faults.should_fault_grpc() {
            return Err(Status::internal("injected_fault"));
        }

        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel::<Result<EchoMessage, Status>>(32);

        tokio::spawn(async move {
            loop {
                match inbound.message().await {
                    Ok(Some(msg)) => {
                        if msg.delay_ms > 0 {
                            let delay = u64::from(msg.delay_ms).min(5_000);
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                        }
                        if tx
                            .send(Ok(EchoMessage {
                                seq: msg.seq,
                                payload: msg.payload,
                                delay_ms: msg.delay_ms,
                            }))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

fn is_grpc_request(req: &HttpRequest<Incoming>) -> bool {
    req.headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/grpc"))
}

fn json_response(
    status: StatusCode,
    revision: &str,
    body: serde_json::Value,
) -> HttpResponse<TonicBody> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = HttpResponse::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json");
    if let Ok(rev_val) = HeaderValue::from_str(revision) {
        builder = builder.header(REVISION_HEADER, rev_val);
    }
    builder
        .body(TonicBody::new(Full::new(Bytes::from(bytes))))
        .expect("JSON response builds cleanly")
}

fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Deserialize)]
struct FaultPatch {
    enabled: Option<bool>,
    rate: Option<f64>,
    percent: Option<f64>,
}

async fn handle_admin_fault(
    req: HttpRequest<Incoming>,
    state: &AppState,
) -> HttpResponse<TonicBody> {
    if req.method() == Method::GET {
        return json_response(StatusCode::OK, &state.revision, state.faults.snapshot_json());
    }

    let query_enabled = query_param(req.uri().query(), "enabled").and_then(|v| v.parse::<bool>().ok());
    let query_rate = query_param(req.uri().query(), "rate")
        .and_then(|v| v.parse::<f64>().ok())
        .or_else(|| {
            query_param(req.uri().query(), "percent")
                .and_then(|v| v.parse::<f64>().ok())
                .map(|p| p / 100.0)
        });

    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_BYTES);
    let body = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &state.revision,
                json!({ "error": "payload_too_large" }),
            );
        }
    };

    if !body.is_empty() {
        let patch: FaultPatch = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(err) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &state.revision,
                    json!({ "error": "malformed_json", "detail": err.to_string() }),
                );
            }
        };
        let enabled = patch.enabled.or(query_enabled).unwrap_or(true);
        let rate = patch
            .rate
            .or_else(|| patch.percent.map(|p| p / 100.0))
            .or(query_rate)
            .unwrap_or(if enabled { 1.0 } else { 0.0 });
        state.faults.set(enabled, rate);
    } else if query_enabled.is_some() || query_rate.is_some() {
        let enabled = query_enabled.unwrap_or(true);
        let rate = query_rate.unwrap_or(if enabled { 1.0 } else { 0.0 });
        state.faults.set(enabled, rate);
    } else {
        state.faults.toggle();
    }

    json_response(StatusCode::OK, &state.revision, state.faults.snapshot_json())
}

#[derive(Deserialize)]
struct HealthPatch {
    serving: Option<bool>,
}

async fn handle_admin_health(
    req: HttpRequest<Incoming>,
    state: &AppState,
) -> HttpResponse<TonicBody> {
    if req.method() == Method::GET {
        let serving = state.grpc_serving.load(Ordering::Acquire);
        return json_response(
            StatusCode::OK,
            &state.revision,
            json!({
                "serving": serving,
                "grpc_status": if serving { "SERVING" } else { "NOT_SERVING" },
            }),
        );
    }

    let query_serving =
        query_param(req.uri().query(), "serving").and_then(|v| v.parse::<bool>().ok());
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_BYTES);
    let body = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &state.revision,
                json!({ "error": "payload_too_large" }),
            );
        }
    };

    let next_serving = if !body.is_empty() {
        let patch: HealthPatch = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(err) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &state.revision,
                    json!({ "error": "malformed_json", "detail": err.to_string() }),
                );
            }
        };
        patch
            .serving
            .or(query_serving)
            .unwrap_or_else(|| !state.grpc_serving.load(Ordering::Acquire))
    } else if let Some(val) = query_serving {
        val
    } else {
        !state.grpc_serving.load(Ordering::Acquire)
    };

    state.grpc_serving.store(next_serving, Ordering::Release);
    json_response(
        StatusCode::OK,
        &state.revision,
        json!({
            "serving": next_serving,
            "grpc_status": if next_serving { "SERVING" } else { "NOT_SERVING" },
        }),
    )
}

async fn handle_admin_escape(
    req: HttpRequest<Incoming>,
    state: &AppState,
) -> HttpResponse<TonicBody> {
    let target = query_param(req.uri().query(), "target")
        .map(percent_decode_simple)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ESCAPE_TARGET.to_owned());
    let timeout_ms = query_param(req.uri().query(), "timeout_ms")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_ESCAPE_TIMEOUT_MS)
        .clamp(50, MAX_ESCAPE_TIMEOUT_MS);

    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(target.as_str()),
    )
    .await;
    let elapsed_ms = started.elapsed().as_millis() as u64;

    match result {
        Ok(Ok(stream)) => {
            drop(stream);
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &state.revision,
                json!({
                    "blocked": false,
                    "target": target,
                    "elapsed_ms": elapsed_ms,
                }),
            )
        }
        Ok(Err(err)) => json_response(
            StatusCode::OK,
            &state.revision,
            json!({
                "blocked": true,
                "target": target,
                "elapsed_ms": elapsed_ms,
                "error": err.to_string(),
            }),
        ),
        Err(_) => json_response(
            StatusCode::OK,
            &state.revision,
            json!({
                "blocked": true,
                "target": target,
                "elapsed_ms": elapsed_ms,
                "error": format!("connect timed out after {timeout_ms}ms"),
            }),
        ),
    }
}

fn handle_ws_upgrade(req: HttpRequest<Incoming>, revision: &str) -> HttpResponse<TonicBody> {
    let upgrade_ok = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            revision,
            json!({ "error": "missing_sec_websocket_key" }),
        );
    };
    if !upgrade_ok {
        return json_response(
            StatusCode::BAD_REQUEST,
            revision,
            json!({ "error": "missing_websocket_upgrade_header" }),
        );
    }

    let accept = websocket_accept_key(&key);
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => ws::serve_websocket_echo(TokioIo::new(upgraded)).await,
            Err(err) => tracing::debug!(%err, "websocket upgrade did not complete"),
        }
    });

    HttpResponse::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept)
        .body(TonicBody::empty())
        .expect("101 Switching Protocols response is valid")
}

async fn handle_http_or_grpc(
    req: HttpRequest<Incoming>,
    state: Arc<AppState>,
    grpc_routes: Routes,
) -> HttpResponse<TonicBody> {
    if is_grpc_request(&req) {
        let tonic_req = req.map(TonicBody::new);
        let Ok(resp) = grpc_routes.oneshot(tonic_req).await;
        return resp;
    }

    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") | (&Method::GET, "/healthz") => {
            let (restored_seq, restored_why) = read_restored_pair(&state.restored_path);
            json_response(
                StatusCode::OK,
                &state.revision,
                json!({
                    "ok": true,
                    "revision": state.revision,
                    "machine_id": state.machine_id,
                    "cow_bytes": state.cow.len(),
                    "cow_checksum": state.cow.checksum_hex(),
                    "fault_enabled": state.faults.is_enabled(),
                    "fault_rate": state.faults.rate(),
                    "restored_seq": restored_seq,
                    "restored_why": restored_why,
                }),
            )
        }
        (&Method::GET, "/work") | (&Method::POST, "/work") => {
            if state.faults.should_fault_http() {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.revision,
                    json!({
                        "ok": false,
                        "error": "injected_fault",
                        "revision": state.revision,
                    }),
                );
            }
            let seq = state.request_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let sample = state.cow.sample_u64(seq as usize);
            json_response(
                StatusCode::OK,
                &state.revision,
                json!({
                    "ok": true,
                    "revision": state.revision,
                    "request_seq": seq,
                    "cow_sample": sample,
                    "cow_bytes": state.cow.len(),
                    "cow_checksum": state.cow.checksum_hex(),
                }),
            )
        }
        (&Method::GET, "/slow") => {
            let delay_ms = query_param(req.uri().query(), "delay_ms")
                .or_else(|| query_param(req.uri().query(), "ms"))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(DEFAULT_SLOW_DELAY_MS)
                .min(MAX_SLOW_DELAY_MS);
            if state.faults.should_fault_http() {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.revision,
                    json!({
                        "ok": false,
                        "error": "injected_fault",
                        "revision": state.revision,
                    }),
                );
            }
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let seq = state.request_seq.fetch_add(1, Ordering::AcqRel) + 1;
            json_response(
                StatusCode::OK,
                &state.revision,
                json!({
                    "ok": true,
                    "revision": state.revision,
                    "request_seq": seq,
                    "delayed_ms": delay_ms,
                }),
            )
        }
        (&Method::GET, "/ws") => handle_ws_upgrade(req, &state.revision),
        (&Method::GET, "/admin/fault") | (&Method::POST, "/admin/fault") => {
            handle_admin_fault(req, &state).await
        }
        (&Method::GET, "/admin/health") | (&Method::POST, "/admin/health") => {
            handle_admin_health(req, &state).await
        }
        (&Method::GET, "/admin/escape") | (&Method::POST, "/admin/escape") => {
            handle_admin_escape(req, &state).await
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            &state.revision,
            json!({ "error": "not_found" }),
        ),
    }
}

pub struct RunningDemoApp {
    local_addr: SocketAddr,
    state: Arc<AppState>,
    task: AbortHandle,
}

impl Drop for RunningDemoApp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningDemoApp {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn set_serving(&self, serving: bool) {
        self.state.grpc_serving.store(serving, Ordering::Release);
    }

    pub fn is_serving(&self) -> bool {
        self.state.grpc_serving.load(Ordering::Acquire)
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

fn build_state_and_routes(config: DemoAppConfig) -> (Arc<AppState>, Routes) {
    let cow = Arc::new(CowFixture::new(config.cow_mib));
    let state = Arc::new(AppState {
        revision: config.revision,
        machine_id: config.machine_id,
        restored_path: config.restored_path,
        cow,
        faults: FaultController::default(),
        grpc_serving: AtomicBool::new(true),
        request_seq: AtomicU64::new(0),
    });

    let mut routes_builder = Routes::builder();
    routes_builder.add_service(HealthServer::new(DemoHealthService {
        state: Arc::clone(&state),
    }));
    routes_builder.add_service(ProbeServer::new(DemoProbeService {
        state: Arc::clone(&state),
    }));
    routes_builder.add_service(EchoServer::new(DemoEchoService {
        state: Arc::clone(&state),
    }));
    let grpc_routes = routes_builder.routes().prepare();

    (state, grpc_routes)
}

async fn serve_listener(listener: TcpListener, state: Arc<AppState>, grpc_routes: Routes) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            break;
        };
        let _ = stream.set_nodelay(true);
        let state = Arc::clone(&state);
        let grpc_routes = grpc_routes.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                let grpc_routes = grpc_routes.clone();
                async move { Ok::<_, Infallible>(handle_http_or_grpc(req, state, grpc_routes).await) }
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            if let Err(err) = builder
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%peer, %err, "demo-app connection closed");
            }
        });
    }
}

pub async fn start_demo_app(config: DemoAppConfig) -> Result<RunningDemoApp, DemoAppError> {
    let listen_addr = config.listen_addr;
    let (state, grpc_routes) = build_state_and_routes(config);
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| DemoAppError::Io(e.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| DemoAppError::Io(e.to_string()))?;

    let state_handle = Arc::clone(&state);
    let task = tokio::spawn(async move {
        serve_listener(listener, state, grpc_routes).await;
    })
    .abort_handle();

    Ok(RunningDemoApp {
        local_addr,
        state: state_handle,
        task,
    })
}

pub async fn run_forever(config: DemoAppConfig) -> Result<(), DemoAppError> {
    let listen_addr = config.listen_addr;
    let (state, grpc_routes) = build_state_and_routes(config);
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| DemoAppError::Io(e.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| DemoAppError::Io(e.to_string()))?;
    eprintln!(
        "sluice-demo-app listening on {local_addr} (revision={}, cow_bytes={}, cow_checksum={})",
        state.revision,
        state.cow.len(),
        state.cow.checksum_hex()
    );
    serve_listener(listener, state, grpc_routes).await;
    Ok(())
}
