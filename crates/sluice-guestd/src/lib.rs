#![forbid(unsafe_code)]

//! Sluice Virtax Guest Service (`sluice-guestd`).
//!
//! Listens on the Unix domain socket passed as the final CLI argument by `virtax-init`,
//! handles `virtax.init.Guest/{Configure,Hook}` within a strict `<200ms` budget, parses
//! `/sys/kernel/virtax/restored`, serves `sluice.probe.Probe/{Status,Quiesce}`, checks
//! local `127.0.0.1:<app_port>` readiness, and pushes readiness beacons to `sluice-hostd`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request as HttpRequest, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sluice_proto::ReadyBeaconRequest;
use sluice_proto::pb::sluice::probe::probe_server::Probe;
use sluice_proto::pb::sluice::probe::{
    QuiesceReply, QuiesceRequest, StatusReply, StatusRequest,
};
use sluice_proto::pb::virtax::init::guest_server::Guest;
use sluice_proto::pb::virtax::init::{
    ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest,
};
use thiserror::Error;
use tokio::net::TcpStream;
use tonic::{Request, Response, Status};

pub const DEFAULT_RESTORED_PATH: &str = "/sys/kernel/virtax/restored";
pub const DEFAULT_HOSTD_URL: &str = "http://10.64.255.205:7490/v1/ready";
pub const DEFAULT_APP_PORT: u16 = 8080;
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 50;
pub const DEFAULT_BEACON_TIMEOUT_MS: u64 = 110;
pub const MAX_HOOK_BUDGET_MS: u64 = 180;

const FOLLOWUP_PROBE_INTERVAL: Duration = Duration::from_millis(25);
const FOLLOWUP_PROBE_MAX_INTERVAL: Duration = Duration::from_millis(250);
const FOLLOWUP_PROBE_WINDOW: Duration = Duration::from_secs(30);
const MAX_HOSTD_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuestdError {
    #[error("missing guest service socket path as final CLI argument")]
    MissingSocketArg,
    #[error("invalid CLI argument {flag}: {detail}")]
    InvalidCliArg { flag: String, detail: String },
    #[error("invalid /sys/kernel/virtax/restored format: {0:?}")]
    InvalidRestoredFormat(String),
    #[error("invalid hostd URL {url:?}: {detail}")]
    InvalidHostdUrl { url: String, detail: String },
    #[error("I/O error on {path}: {detail}")]
    Io { path: String, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredInfo {
    pub seq: u64,
    pub why: String,
}

impl Default for RestoredInfo {
    fn default() -> Self {
        Self {
            seq: 0,
            why: "boot".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestdConfig {
    pub socket_path: PathBuf,
    pub restored_path: PathBuf,
    pub hostd_url: String,
    pub app_port: u16,
    pub probe_timeout: Duration,
    pub beacon_timeout: Duration,
}

impl Default for GuestdConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/virtax/services/sluice-guestd.sock"),
            restored_path: PathBuf::from(DEFAULT_RESTORED_PATH),
            hostd_url: DEFAULT_HOSTD_URL.to_owned(),
            app_port: DEFAULT_APP_PORT,
            probe_timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
            beacon_timeout: Duration::from_millis(DEFAULT_BEACON_TIMEOUT_MS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconPushResult {
    pub status_code: u16,
    pub accepted: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GuestConfigPatch {
    app_port: Option<u16>,
    hostd_url: Option<String>,
    restored_path: Option<PathBuf>,
    probe_timeout_ms: Option<u64>,
    beacon_timeout_ms: Option<u64>,
}

fn parse_u16_flag(flag: &str, raw: &str) -> Result<u16, GuestdError> {
    let val = raw
        .parse::<u16>()
        .map_err(|e| GuestdError::InvalidCliArg {
            flag: flag.to_owned(),
            detail: e.to_string(),
        })?;
    if val == 0 {
        return Err(GuestdError::InvalidCliArg {
            flag: flag.to_owned(),
            detail: "port must be non-zero".to_owned(),
        });
    }
    Ok(val)
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, GuestdError> {
    raw.parse::<u64>().map_err(|e| GuestdError::InvalidCliArg {
        flag: flag.to_owned(),
        detail: e.to_string(),
    })
}

fn validate_http_url(url: &str) -> Result<(String, u16, String, String), GuestdError> {
    let uri: Uri = url.parse().map_err(|e| GuestdError::InvalidHostdUrl {
        url: url.to_owned(),
        detail: format!("{e}"),
    })?;
    if uri.scheme_str() != Some("http") {
        return Err(GuestdError::InvalidHostdUrl {
            url: url.to_owned(),
            detail: "scheme must be http".to_owned(),
        });
    }
    let authority = uri.authority().ok_or_else(|| GuestdError::InvalidHostdUrl {
        url: url.to_owned(),
        detail: "missing host authority".to_owned(),
    })?;
    let host = authority.host().to_owned();
    let port = authority.port_u16().unwrap_or(80);
    let host_header = authority.as_str().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    Ok((host, port, host_header, path_and_query))
}

/// Parses CLI arguments where `virtax-init` supplies the Unix socket path as the last argument.
pub fn parse_cli_args<I, S>(args: I) -> Result<GuestdConfig, GuestdError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().skip(1).map(Into::into).collect();
    if raw.is_empty() {
        return Err(GuestdError::MissingSocketArg);
    }

    let mut cfg = GuestdConfig::default();
    let mut socket: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < raw.len() {
        let arg = &raw[idx];
        if let Some(val) = arg.strip_prefix("--app-port=") {
            cfg.app_port = parse_u16_flag("--app-port", val)?;
        } else if arg == "--app-port" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| GuestdError::InvalidCliArg {
                flag: "--app-port".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.app_port = parse_u16_flag("--app-port", val)?;
        } else if let Some(val) = arg.strip_prefix("--hostd-url=") {
            validate_http_url(val)?;
            cfg.hostd_url = val.to_owned();
        } else if arg == "--hostd-url" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| GuestdError::InvalidCliArg {
                flag: "--hostd-url".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            validate_http_url(val)?;
            cfg.hostd_url = val.to_owned();
        } else if let Some(val) = arg.strip_prefix("--restored-path=") {
            cfg.restored_path = PathBuf::from(val);
        } else if arg == "--restored-path" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| GuestdError::InvalidCliArg {
                flag: "--restored-path".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.restored_path = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--probe-timeout-ms=") {
            cfg.probe_timeout = Duration::from_millis(parse_u64_flag("--probe-timeout-ms", val)?);
        } else if arg == "--probe-timeout-ms" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| GuestdError::InvalidCliArg {
                flag: "--probe-timeout-ms".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.probe_timeout = Duration::from_millis(parse_u64_flag("--probe-timeout-ms", val)?);
        } else if let Some(val) = arg.strip_prefix("--beacon-timeout-ms=") {
            cfg.beacon_timeout =
                Duration::from_millis(parse_u64_flag("--beacon-timeout-ms", val)?);
        } else if arg == "--beacon-timeout-ms" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| GuestdError::InvalidCliArg {
                flag: "--beacon-timeout-ms".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            cfg.beacon_timeout =
                Duration::from_millis(parse_u64_flag("--beacon-timeout-ms", val)?);
        } else if arg.starts_with("--") {
            return Err(GuestdError::InvalidCliArg {
                flag: arg.clone(),
                detail: "unknown flag".to_owned(),
            });
        } else {
            socket = Some(PathBuf::from(arg));
        }
        idx += 1;
    }

    cfg.socket_path = socket.ok_or(GuestdError::MissingSocketArg)?;
    Ok(cfg)
}

/// Parses the contents of `/sys/kernel/virtax/restored` (`"<seq> <why>\n"`).
pub fn parse_restored_contents(raw: &str) -> Result<RestoredInfo, GuestdError> {
    let mut parts = raw.split_whitespace();
    let Some(seq_part) = parts.next() else {
        return Err(GuestdError::InvalidRestoredFormat(raw.to_owned()));
    };
    let Some(why_part) = parts.next() else {
        return Err(GuestdError::InvalidRestoredFormat(raw.to_owned()));
    };
    if parts.next().is_some() {
        return Err(GuestdError::InvalidRestoredFormat(raw.to_owned()));
    }
    let seq = seq_part
        .parse::<u64>()
        .map_err(|_| GuestdError::InvalidRestoredFormat(raw.to_owned()))?;
    Ok(RestoredInfo {
        seq,
        why: why_part.to_owned(),
    })
}

pub fn read_restored_file_strict(path: &Path) -> Result<RestoredInfo, GuestdError> {
    let text = std::fs::read_to_string(path).map_err(|e| GuestdError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    parse_restored_contents(&text)
}

pub fn read_restored_file(path: &Path) -> RestoredInfo {
    match read_restored_file_strict(path) {
        Ok(info) => info,
        Err(err) => {
            tracing::debug!(path = %path.display(), %err, "falling back to default restored info");
            RestoredInfo::default()
        }
    }
}

/// Checks whether a local application accepts TCP connections on `127.0.0.1:<port>`.
pub async fn check_local_app_ready(port: u16, timeout: Duration) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(addr)).await,
        Ok(Ok(_stream))
    )
}

async fn push_readiness_beacon_inner(
    hostd_url: &str,
    payload: &ReadyBeaconRequest,
    timeout: Duration,
) -> Result<(BeaconPushResult, Option<String>), GuestdError> {
    let (host, port, host_header, path_and_query) = validate_http_url(hostd_url)?;
    let body_bytes = serde_json::to_vec(payload).map_err(|e| GuestdError::Io {
        path: hostd_url.to_owned(),
        detail: format!("serialize beacon: {e}"),
    })?;

    let send_fut = async move {
        let stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| GuestdError::Io {
                path: hostd_url.to_owned(),
                detail: format!("connect failed: {e}"),
            })?;
        let _ = stream.set_nodelay(true);

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| GuestdError::Io {
                path: hostd_url.to_owned(),
                detail: format!("http1 handshake failed: {e}"),
            })?;

        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = HttpRequest::builder()
            .method(Method::POST)
            .uri(path_and_query)
            .header(http::header::HOST, host_header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONNECTION, "close")
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| GuestdError::Io {
                path: hostd_url.to_owned(),
                detail: format!("build request: {e}"),
            })?;

        let resp = sender.send_request(req).await.map_err(|e| GuestdError::Io {
            path: hostd_url.to_owned(),
            detail: format!("send request: {e}"),
        })?;
        let status = resp.status();
        let resp_bytes = Limited::new(resp.into_body(), MAX_HOSTD_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| GuestdError::Io {
                path: hostd_url.to_owned(),
                detail: format!(
                    "read response body (limit {MAX_HOSTD_RESPONSE_BYTES} bytes): {e}"
                ),
            })?
            .to_bytes();
        conn_task.abort();

        let authoritative_machine_id = if status.is_success() {
            serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                .ok()
                .and_then(|v| {
                    v.get("machine_id")
                        .and_then(|m| m.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                })
        } else {
            None
        };

        Ok((
            BeaconPushResult {
                status_code: status.as_u16(),
                accepted: status.is_success(),
            },
            authoritative_machine_id,
        ))
    };

    tokio::time::timeout(timeout, send_fut)
        .await
        .map_err(|_| GuestdError::Io {
            path: hostd_url.to_owned(),
            detail: format!("timed out after {}ms", timeout.as_millis()),
        })?
}

/// Pushes a JSON `ReadyBeaconRequest` to `sluice-hostd` over HTTP/1.1 within `timeout`.
pub async fn push_readiness_beacon(
    hostd_url: &str,
    payload: &ReadyBeaconRequest,
    timeout: Duration,
) -> Result<BeaconPushResult, GuestdError> {
    let (res, _) = push_readiness_beacon_inner(hostd_url, payload, timeout).await?;
    Ok(res)
}

#[derive(Debug, Clone)]
struct RuntimeState {
    machine_id: String,
    restored_path: PathBuf,
    hostd_url: String,
    app_port: u16,
    probe_timeout: Duration,
    beacon_timeout: Duration,
}

struct SharedState {
    runtime: RwLock<RuntimeState>,
    quiescing: AtomicBool,
    hook_count: AtomicU64,
    followup_gen: AtomicU64,
}

impl SharedState {
    fn read_runtime(&self) -> RuntimeState {
        self.runtime
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn write_runtime(&self, f: impl FnOnce(&mut RuntimeState)) {
        let mut guard = self
            .runtime
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut guard);
    }
}

#[derive(Clone)]
pub struct GuestService {
    state: Arc<SharedState>,
}

impl GuestService {
    pub fn new(config: GuestdConfig) -> Self {
        let runtime = RuntimeState {
            machine_id: String::new(),
            restored_path: config.restored_path,
            hostd_url: config.hostd_url,
            app_port: config.app_port,
            probe_timeout: config.probe_timeout,
            beacon_timeout: config.beacon_timeout,
        };
        Self {
            state: Arc::new(SharedState {
                runtime: RwLock::new(runtime),
                quiescing: AtomicBool::new(false),
                hook_count: AtomicU64::new(0),
                followup_gen: AtomicU64::new(0),
            }),
        }
    }

    pub fn is_quiescing(&self) -> bool {
        self.state.quiescing.load(Ordering::Acquire)
    }

    pub fn hook_count(&self) -> u64 {
        self.state.hook_count.load(Ordering::Acquire)
    }

    pub fn machine_id(&self) -> String {
        self.state.read_runtime().machine_id
    }

    pub fn app_port(&self) -> u16 {
        self.state.read_runtime().app_port
    }

    pub fn hostd_url(&self) -> String {
        self.state.read_runtime().hostd_url
    }

    fn spawn_followup_readiness_beacon(&self, from_point: bool) {
        let generation = self.state.followup_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let deadline = Instant::now() + FOLLOWUP_PROBE_WINDOW;
            let mut interval = FOLLOWUP_PROBE_INTERVAL;
            while Instant::now() < deadline {
                if state.quiescing.load(Ordering::Acquire)
                    || state.followup_gen.load(Ordering::Acquire) != generation
                {
                    return;
                }
                let rt = state.read_runtime();
                if !from_point && rt.machine_id.is_empty() {
                    return;
                }
                if check_local_app_ready(rt.app_port, rt.probe_timeout).await {
                    if state.quiescing.load(Ordering::Acquire)
                        || state.followup_gen.load(Ordering::Acquire) != generation
                    {
                        return;
                    }
                    let restored = read_restored_file(&rt.restored_path);
                    let (claimed_machine, restored_why) = if from_point {
                        (String::new(), "carried".to_owned())
                    } else {
                        (rt.machine_id, restored.why)
                    };
                    let beacon = ReadyBeaconRequest {
                        claimed_machine,
                        restored_seq: restored.seq,
                        restored_why,
                        app_port: rt.app_port,
                        app_ready: true,
                    };
                    match push_readiness_beacon_inner(&rt.hostd_url, &beacon, rt.beacon_timeout)
                        .await
                    {
                        Ok((res, auth_id)) if res.accepted => {
                            if let Some(auth_id) = auth_id {
                                state.write_runtime(|w| w.machine_id = auth_id);
                            }
                            return;
                        }
                        Ok((res, _)) if res.status_code < 500 => {
                            tracing::warn!(
                                status = res.status_code,
                                "follow-up readiness beacon rejected by hostd"
                            );
                            return;
                        }
                        Ok((res, _)) => {
                            tracing::debug!(
                                status = res.status_code,
                                "follow-up readiness beacon received server error; retrying"
                            );
                        }
                        Err(err) => {
                            tracing::debug!(
                                %err,
                                "follow-up readiness beacon push failed; retrying"
                            );
                        }
                    }
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return;
                }
                tokio::time::sleep(interval.min(remaining)).await;
                interval = (interval * 2).min(FOLLOWUP_PROBE_MAX_INTERVAL);
            }
        });
    }
}

#[tonic::async_trait]
impl Guest for GuestService {
    async fn configure(
        &self,
        request: Request<ConfigureRequest>,
    ) -> Result<Response<ConfigureAnswer>, Status> {
        let req = request.into_inner();
        let trimmed = req.config.trim();
        let patch = if trimmed.is_empty() || trimmed == "null" {
            GuestConfigPatch::default()
        } else {
            serde_json::from_str::<GuestConfigPatch>(trimmed)
                .map_err(|e| Status::invalid_argument(format!("invalid guest config JSON: {e}")))?
        };

        if let Some(port) = patch.app_port
            && port == 0
        {
            return Err(Status::invalid_argument("app_port must be non-zero"));
        }
        if let Some(ref url) = patch.hostd_url {
            validate_http_url(url).map_err(|e| Status::invalid_argument(e.to_string()))?;
        }

        self.state.write_runtime(|rt| {
            rt.machine_id = req.machine.clone();
            if let Some(port) = patch.app_port {
                rt.app_port = port;
            }
            if let Some(url) = patch.hostd_url {
                rt.hostd_url = url;
            }
            if let Some(path) = patch.restored_path {
                rt.restored_path = path;
            }
            if let Some(ms) = patch.probe_timeout_ms {
                rt.probe_timeout = Duration::from_millis(ms);
            }
            if let Some(ms) = patch.beacon_timeout_ms {
                rt.beacon_timeout = Duration::from_millis(ms);
            }
        });

        tracing::info!(machine = %req.machine, why = req.why, "configured sluice-guestd");
        if !req.machine.is_empty() && !self.state.quiescing.load(Ordering::Acquire) {
            self.spawn_followup_readiness_beacon(false);
        }
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(
        &self,
        request: Request<HookRequest>,
    ) -> Result<Response<HookAnswer>, Status> {
        let moment = request.into_inner().moment();
        let started = Instant::now();
        let hard_deadline = started + Duration::from_millis(MAX_HOOK_BUDGET_MS);
        let seq_count = self.state.hook_count.fetch_add(1, Ordering::AcqRel) + 1;

        match moment {
            Hook::BeforeCapture => {
                self.state.quiescing.store(true, Ordering::Release);
                self.state.followup_gen.fetch_add(1, Ordering::AcqRel);
                tracing::info!(hook_count = seq_count, "HOOK_BEFORE_CAPTURE quiesced");
            }
            Hook::AfterStartFromPoint | Hook::AfterWake => {
                self.state.quiescing.store(false, Ordering::Release);
                // Cancel any prior follow-up probe loop before issuing a fresh hook beacon.
                self.state.followup_gen.fetch_add(1, Ordering::AcqRel);
                let rt = self.state.read_runtime();
                let restored = read_restored_file(&rt.restored_path);
                let is_from_point = matches!(moment, Hook::AfterStartFromPoint);

                let remaining_for_probe = hard_deadline.saturating_duration_since(Instant::now());
                let probe_budget = rt
                    .probe_timeout
                    .min(Duration::from_millis(50))
                    .min(remaining_for_probe);
                let app_ready = check_local_app_ready(rt.app_port, probe_budget).await;

                // Work around Virtax v0.1.20 `guest/init/src/services.rs:180-192`, where
                // `Services::keep_from` preserves the parent golden VM's `machine_id` across
                // `FromPoint` forks instead of re-invoking `Guest.Configure`. On
                // `AfterStartFromPoint`, send an empty `claimed_machine` with
                // `restored_why == "carried"` so `sluice-hostd` resolves the authoritative
                // forked `placed.id` from `Hosted/WhoIs(peer_ip)`.
                if is_from_point || !rt.machine_id.is_empty() {
                    let (claimed_machine, restored_why) = if is_from_point {
                        (String::new(), "carried".to_owned())
                    } else {
                        (rt.machine_id.clone(), restored.why.clone())
                    };
                    let beacon = ReadyBeaconRequest {
                        claimed_machine,
                        restored_seq: restored.seq,
                        restored_why,
                        app_port: rt.app_port,
                        app_ready,
                    };
                    let remaining_for_beacon =
                        hard_deadline.saturating_duration_since(Instant::now());
                    if !remaining_for_beacon.is_zero() {
                        let push_budget = rt.beacon_timeout.min(remaining_for_beacon);
                        match push_readiness_beacon_inner(&rt.hostd_url, &beacon, push_budget).await
                        {
                            Ok((res, auth_machine_id)) => {
                                if let Some(auth_id) = auth_machine_id {
                                    self.state.write_runtime(|w| w.machine_id = auth_id);
                                }
                                tracing::info!(
                                    moment = moment.as_str_name(),
                                    status = res.status_code,
                                    app_ready,
                                    restored_seq = restored.seq,
                                    "pushed readiness beacon"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    moment = moment.as_str_name(),
                                    %err,
                                    "readiness beacon push did not complete within hook budget"
                                );
                            }
                        }
                    }

                    if !app_ready {
                        self.spawn_followup_readiness_beacon(is_from_point);
                    }
                }
            }
        }

        Ok(Response::new(HookAnswer { done: true }))
    }
}

#[tonic::async_trait]
impl Probe for GuestService {
    async fn status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusReply>, Status> {
        let rt = self.state.read_runtime();
        let restored = read_restored_file(&rt.restored_path);
        let app_listening = check_local_app_ready(rt.app_port, rt.probe_timeout).await;
        let hook_count = self.hook_count();

        Ok(Response::new(StatusReply {
            machine_id: rt.machine_id,
            restored_seq: restored.seq,
            restored_why: restored.why,
            app_listening,
            hook_count,
        }))
    }

    async fn quiesce(
        &self,
        request: Request<QuiesceRequest>,
    ) -> Result<Response<QuiesceReply>, Status> {
        let _timeout_ms = request.into_inner().timeout_ms;
        self.state.quiescing.store(true, Ordering::Release);
        self.state.followup_gen.fetch_add(1, Ordering::AcqRel);
        Ok(Response::new(QuiesceReply {
            ready_for_capture: true,
        }))
    }
}

/// Serves `virtax.init.Guest` and `sluice.probe.Probe` on the given Unix domain socket.
#[cfg(unix)]
pub async fn serve_unix(config: GuestdConfig) -> Result<(), Box<dyn std::error::Error>> {
    use sluice_proto::pb::sluice::probe::probe_server::ProbeServer;
    use sluice_proto::pb::virtax::init::guest_server::GuestServer;
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;

    if let Some(parent) = config.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if let Err(err) = std::fs::remove_file(&config.socket_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err.into());
    }

    let listener = UnixListener::bind(&config.socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            &config.socket_path,
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    tracing::info!(socket = %config.socket_path.display(), "sluice-guestd listening");
    let service = GuestService::new(config);

    tonic::transport::Server::builder()
        .add_service(GuestServer::new(service.clone()))
        .add_service(ProbeServer::new(service))
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await?;
    Ok(())
}
