#![forbid(unsafe_code)]

//! Sluice Virtax Host Service (`sluice-hostd`).
//!
//! Runs under `[[cluster.host_services]]` (`--listen`, `--config`, `--worker`),
//! serves HTTP `/v1/ready`, cryptographically binds caller TCP peer IP to `Placed.id`
//! via `virtax.cluster.Hosted/WhoIs`, rejects spoofed `claimed_machine != placed.id`
//! with `403 FORBIDDEN`, supports `Hosted/Call`, and forwards verified `BeaconEvent`
//! records to `sluiced` via `sluice-sys`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sluice_proto::pb::sluice::probe::{QuiesceReply, QuiesceRequest, StatusReply, StatusRequest};
use sluice_proto::pb::virtax::cluster::hosted_client::HostedClient;
use sluice_proto::pb::virtax::cluster::{
    HostedCallRequest, HostedCallStart, HostedChunk, Placed, WhoIsRequest, hosted_call_request,
};
use sluice_proto::{BeaconEvent, ReadyBeaconRequest};
use sluice_sys::beacon::{HmacBeaconAuth, send_loopback_beacon};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tonic::transport::{Channel, Endpoint};

pub const DEFAULT_HOSTD_PORT: u16 = 7490;
pub const DEFAULT_GUEST_SERVICE: &str = "sluice-guestd";
pub const DEFAULT_HMAC_SECRET_ENV: &str = "SLUICE_BEACON_SECRET";
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_MAX_CONCURRENT_CONNS: usize = 64;
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 4;
pub const PROBE_STATUS_METHOD: &str = "/sluice.probe.Probe/Status";
pub const PROBE_QUIESCE_METHOD: &str = "/sluice.probe.Probe/Quiesce";

const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_HOSTED_CALL_BYTES: usize = 4 * 1024 * 1024;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Debug, Error)]
pub enum HostdError {
    #[error("missing required CLI flag {0}")]
    MissingFlag(&'static str),
    #[error("invalid CLI flag {flag}: {detail}")]
    InvalidFlag { flag: String, detail: String },
    #[error("invalid config file {path}: {detail}")]
    InvalidConfig { path: String, detail: String },
    #[error("caller {address} is not known to worker Hosted/WhoIs")]
    CallerNotFound { address: String },
    #[error("worker Hosted RPC failed: {0}")]
    WorkerRpc(String),
    #[error("failed to decode guest reply: {0}")]
    Decode(String),
    #[error("failed to forward beacon to sluiced: {0}")]
    Forward(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostdCliFlags {
    pub listen_raw: String,
    pub config_path: PathBuf,
    pub worker_endpoint: String,
    pub port_override: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostdConfig {
    pub port: u16,
    pub uds_beacon_path: Option<PathBuf>,
    pub loopback_beacon_addr: Option<SocketAddr>,
    pub hmac_secret_env: String,
    pub hmac_secret: Option<String>,
    pub guest_service_name: String,
    pub whois_timeout_ms: u64,
    pub forward_timeout_ms: u64,
}

impl Default for HostdConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_HOSTD_PORT,
            uds_beacon_path: Some(PathBuf::from(sluice_sys::beacon::DEFAULT_UDS_PATH)),
            loopback_beacon_addr: None,
            hmac_secret_env: DEFAULT_HMAC_SECRET_ENV.to_owned(),
            hmac_secret: None,
            guest_service_name: DEFAULT_GUEST_SERVICE.to_owned(),
            whois_timeout_ms: 2_000,
            forward_timeout_ms: 2_000,
        }
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn current_epoch_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

fn parse_port(flag: &str, raw: &str) -> Result<u16, HostdError> {
    let val = raw.parse::<u16>().map_err(|e| HostdError::InvalidFlag {
        flag: flag.to_owned(),
        detail: e.to_string(),
    })?;
    if val == 0 {
        return Err(HostdError::InvalidFlag {
            flag: flag.to_owned(),
            detail: "port must be non-zero".to_owned(),
        });
    }
    Ok(val)
}

/// Parses `--listen`, `--config`, `--worker`, and optional `--port` in both `--k=v` and `--k v` forms.
pub fn parse_cli_args<I, S>(args: I) -> Result<HostdCliFlags, HostdError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().skip(1).map(Into::into).collect();
    let mut listen_raw: Option<String> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut worker_endpoint: Option<String> = None;
    let mut port_override: Option<u16> = None;

    let mut idx = 0;
    while idx < raw.len() {
        let arg = &raw[idx];
        if let Some(val) = arg.strip_prefix("--listen=") {
            listen_raw = Some(val.to_owned());
        } else if arg == "--listen" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| HostdError::InvalidFlag {
                flag: "--listen".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            listen_raw = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| HostdError::InvalidFlag {
                flag: "--config".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--worker=") {
            worker_endpoint = Some(val.to_owned());
        } else if arg == "--worker" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| HostdError::InvalidFlag {
                flag: "--worker".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            worker_endpoint = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--port=") {
            port_override = Some(parse_port("--port", val)?);
        } else if arg == "--port" {
            idx += 1;
            let val = raw.get(idx).ok_or_else(|| HostdError::InvalidFlag {
                flag: "--port".to_owned(),
                detail: "missing value".to_owned(),
            })?;
            port_override = Some(parse_port("--port", val)?);
        } else {
            return Err(HostdError::InvalidFlag {
                flag: arg.clone(),
                detail: "unknown argument".to_owned(),
            });
        }
        idx += 1;
    }

    Ok(HostdCliFlags {
        listen_raw: listen_raw.ok_or(HostdError::MissingFlag("--listen"))?,
        config_path: config_path.ok_or(HostdError::MissingFlag("--config"))?,
        worker_endpoint: worker_endpoint.ok_or(HostdError::MissingFlag("--worker"))?,
        port_override,
    })
}

/// Loads `HostdConfig` from JSON file; empty or `"null"` loads defaults.
pub fn load_config(path: &Path) -> Result<HostdConfig, HostdError> {
    let text = std::fs::read_to_string(path).map_err(|e| HostdError::InvalidConfig {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(HostdConfig::default());
    }
    let cfg: HostdConfig =
        serde_json::from_str(trimmed).map_err(|e| HostdError::InvalidConfig {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
    if cfg.port == 0 {
        return Err(HostdError::InvalidConfig {
            path: path.display().to_string(),
            detail: "port must be non-zero".to_owned(),
        });
    }
    Ok(cfg)
}

/// Resolves Virtax's bare `--listen=<ip>` (paired with `port`) or explicit `ip:port`.
pub fn resolve_listen_addr(
    listen_raw: &str,
    port_override: Option<u16>,
    config_port: u16,
) -> Result<SocketAddr, HostdError> {
    if let Ok(mut sock) = listen_raw.parse::<SocketAddr>() {
        if let Some(port) = port_override {
            sock.set_port(port);
        }
        return Ok(sock);
    }
    let ip: IpAddr = listen_raw.parse().map_err(|e| HostdError::InvalidFlag {
        flag: "--listen".to_owned(),
        detail: format!("invalid IP or socket address {listen_raw:?}: {e}"),
    })?;
    let port = port_override.unwrap_or(config_port);
    Ok(SocketAddr::new(ip, port))
}

#[derive(Clone)]
pub struct WorkerHostedClient {
    channel: Channel,
    timeout: Duration,
}

impl WorkerHostedClient {
    pub fn connect_uri(uri: &str, timeout: Duration) -> Result<Self, HostdError> {
        let endpoint = Endpoint::from_shared(uri.to_owned()).map_err(|e| HostdError::InvalidFlag {
            flag: "--worker".to_owned(),
            detail: format!("invalid URI {uri:?}: {e}"),
        })?;
        Ok(Self {
            channel: endpoint.connect_lazy(),
            timeout,
        })
    }

    #[cfg(unix)]
    pub fn connect_unix(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        let path = path.into();
        let channel = Endpoint::from_static("http://localhost").connect_with_connector_lazy(
            tower::service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(TokioIo::new)
                }
            }),
        );
        Self { channel, timeout }
    }

    pub fn connect_endpoint(endpoint: &str, timeout: Duration) -> Result<Self, HostdError> {
        if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
            return Self::connect_uri(endpoint, timeout);
        }
        #[cfg(unix)]
        {
            Ok(Self::connect_unix(endpoint, timeout))
        }
        #[cfg(not(unix))]
        {
            Err(HostdError::InvalidFlag {
                flag: "--worker".to_owned(),
                detail: format!(
                    "Unix socket endpoint {endpoint:?} requires a Unix host (use http:// URI for TCP)"
                ),
            })
        }
    }

    pub async fn who_is(&self, address: Ipv4Addr) -> Result<Placed, HostdError> {
        let mut client = HostedClient::new(self.channel.clone());
        let addr_str = address.to_string();
        let rpc = client.who_is(WhoIsRequest {
            address: addr_str.clone(),
        });
        let resp = tokio::time::timeout(self.timeout, rpc)
            .await
            .map_err(|_| HostdError::WorkerRpc("Hosted/WhoIs timed out".to_owned()))?;
        match resp {
            Ok(placed) => Ok(placed.into_inner()),
            Err(status) if status.code() == tonic::Code::NotFound => {
                Err(HostdError::CallerNotFound { address: addr_str })
            }
            Err(status) => Err(HostdError::WorkerRpc(status.to_string())),
        }
    }

    pub async fn call_guest_raw(
        &self,
        machine_id: &str,
        service: &str,
        method: &str,
        request_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, HostdError> {
        let mut client = HostedClient::new(self.channel.clone());
        let start = HostedCallRequest {
            request: Some(hosted_call_request::Request::Start(HostedCallStart {
                machine: machine_id.to_owned(),
                service: service.to_owned(),
                method: method.to_owned(),
            })),
        };
        let payload = HostedCallRequest {
            request: Some(hosted_call_request::Request::Chunk(HostedChunk {
                bytes: request_bytes,
            })),
        };

        let fut = async move {
            let mut stream = client
                .call(tokio_stream::iter([start, payload]))
                .await
                .map_err(|s| HostdError::WorkerRpc(s.to_string()))?
                .into_inner();
            let mut out = Vec::new();
            while let Some(chunk) = stream
                .message()
                .await
                .map_err(|s| HostdError::WorkerRpc(s.to_string()))?
            {
                if out.len().saturating_add(chunk.bytes.len()) > MAX_HOSTED_CALL_BYTES {
                    return Err(HostdError::WorkerRpc(
                        "Hosted/Call response exceeded 4 MiB limit".to_owned(),
                    ));
                }
                out.extend_from_slice(&chunk.bytes);
            }
            Ok(out)
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| HostdError::WorkerRpc("Hosted/Call timed out".to_owned()))?
    }

    pub async fn probe_guest_status(
        &self,
        machine_id: &str,
        service: &str,
    ) -> Result<StatusReply, HostdError> {
        let raw = self
            .call_guest_raw(
                machine_id,
                service,
                PROBE_STATUS_METHOD,
                StatusRequest {}.encode_to_vec(),
            )
            .await?;
        StatusReply::decode(raw.as_slice()).map_err(|e| HostdError::Decode(e.to_string()))
    }

    pub async fn quiesce_guest(
        &self,
        machine_id: &str,
        service: &str,
        timeout_ms: u32,
    ) -> Result<QuiesceReply, HostdError> {
        let raw = self
            .call_guest_raw(
                machine_id,
                service,
                PROBE_QUIESCE_METHOD,
                QuiesceRequest { timeout_ms }.encode_to_vec(),
            )
            .await?;
        QuiesceReply::decode(raw.as_slice()).map_err(|e| HostdError::Decode(e.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct BeaconForwarder {
    uds_path: Option<PathBuf>,
    loopback_addr: Option<SocketAddr>,
    hmac_auth: Option<HmacBeaconAuth>,
    timeout: Duration,
}

impl BeaconForwarder {
    pub fn new(
        uds_path: Option<PathBuf>,
        loopback_addr: Option<SocketAddr>,
        hmac_auth: Option<HmacBeaconAuth>,
        timeout: Duration,
    ) -> Self {
        Self {
            uds_path,
            loopback_addr,
            hmac_auth,
            timeout,
        }
    }

    pub fn from_config(config: &HostdConfig) -> Result<Self, HostdError> {
        let secret = config
            .hmac_secret
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var(&config.hmac_secret_env)
                    .ok()
                    .filter(|s| !s.is_empty())
            });
        let hmac_auth = match secret {
            Some(sec) => Some(
                HmacBeaconAuth::new(sec.into_bytes())
                    .map_err(|e| HostdError::Forward(e.to_string()))?,
            ),
            None => None,
        };
        Ok(Self::new(
            config.uds_beacon_path.clone(),
            config.loopback_beacon_addr,
            hmac_auth,
            Duration::from_millis(config.forward_timeout_ms),
        ))
    }

    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    pub async fn forward(&self, event: &BeaconEvent) -> Result<(), HostdError> {
        #[cfg(target_os = "linux")]
        let mut uds_err: Option<String> = None;

        #[cfg(target_os = "linux")]
        if let Some(ref path) = self.uds_path {
            match tokio::time::timeout(
                self.timeout,
                sluice_sys::beacon::uds::send_uds_beacon(path, event),
            )
            .await
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(err)) => {
                    tracing::debug!(path = %path.display(), %err, "UDS beacon forward failed; checking loopback fallback");
                    uds_err = Some(err.to_string());
                }
                Err(_) => {
                    uds_err = Some(format!(
                        "UDS beacon send timed out after {}ms",
                        self.timeout.as_millis()
                    ));
                }
            }
        }

        if let (Some(addr), Some(auth)) = (self.loopback_addr, self.hmac_auth.as_ref()) {
            let fut = send_loopback_beacon(addr, auth, event, current_epoch_ms());
            return match tokio::time::timeout(self.timeout, fut).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(HostdError::Forward(err.to_string())),
                Err(_) => Err(HostdError::Forward(format!(
                    "loopback HMAC beacon send timed out after {}ms",
                    self.timeout.as_millis()
                ))),
            };
        }

        #[cfg(target_os = "linux")]
        if let Some(err) = uds_err {
            return Err(HostdError::Forward(err));
        }

        Err(HostdError::Forward(
            "no active UDS or HMAC loopback beacon sink configured".to_owned(),
        ))
    }
}

struct ServerState {
    worker: WorkerHostedClient,
    forwarder: BeaconForwarder,
    guest_service_name: String,
    read_timeout: Duration,
}

fn json_response(status: StatusCode, body: serde_json::Value) -> HttpResponse<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    HttpResponse::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .expect("static JSON response is valid")
}

fn peer_ipv4(peer: SocketAddr) -> Option<Ipv4Addr> {
    match peer.ip().to_canonical() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

async fn read_limited_body(
    req: HttpRequest<Incoming>,
    timeout: Duration,
) -> Result<Bytes, StatusCode> {
    let limited = Limited::new(req.into_body(), MAX_HTTP_BODY_BYTES);
    match tokio::time::timeout(timeout, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

#[derive(Deserialize)]
struct QuiesceBody {
    #[serde(default = "default_quiesce_timeout_ms")]
    timeout_ms: u32,
}

const fn default_quiesce_timeout_ms() -> u32 {
    1_000
}

async fn handle_request(
    req: HttpRequest<Incoming>,
    peer: SocketAddr,
    state: Arc<ServerState>,
) -> HttpResponse<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/healthz") => json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "service": "sluice-hostd",
            }),
        ),
        (&Method::POST, "/v1/ready") => handle_ready(req, peer, &state).await,
        (&Method::GET, "/v1/probe") => handle_probe(peer, &state).await,
        (&Method::POST, "/v1/quiesce") => handle_quiesce(req, peer, &state).await,
        _ => json_response(StatusCode::NOT_FOUND, json!({ "error": "not_found" })),
    }
}

async fn handle_ready(
    req: HttpRequest<Incoming>,
    peer: SocketAddr,
    state: &ServerState,
) -> HttpResponse<Full<Bytes>> {
    let raw = match read_limited_body(req, state.read_timeout).await {
        Ok(bytes) => bytes,
        Err(code) => {
            let err = if code == StatusCode::REQUEST_TIMEOUT {
                "body_read_timeout"
            } else {
                "payload_too_large"
            };
            return json_response(code, json!({ "verified": false, "error": err }));
        }
    };

    let beacon_req: ReadyBeaconRequest = match serde_json::from_slice(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "verified": false, "error": "malformed_json", "detail": err.to_string() }),
            );
        }
    };

    let claimed = beacon_req.claimed_machine.trim();
    let allow_empty_carried = claimed.is_empty() && beacon_req.restored_why == "carried";
    if beacon_req.app_port == 0 || (claimed.is_empty() && !allow_empty_carried) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "verified": false,
                "error": "invalid_beacon_fields",
                "detail": "app_port must be > 0 and claimed_machine must be non-empty unless restored_why == \"carried\"",
            }),
        );
    }

    let Some(peer_v4) = peer_ipv4(peer) else {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "verified": false,
                "error": "caller_not_verified",
                "detail": "non-IPv4 overlay peer address",
            }),
        );
    };

    let placed = match state.worker.who_is(peer_v4).await {
        Ok(placed) => placed,
        Err(err) => {
            tracing::warn!(%peer_v4, claimed = %claimed, %err, "Hosted/WhoIs rejected caller");
            return json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "verified": false,
                    "error": "caller_not_verified",
                    "peer_ip": peer_v4.to_string(),
                    "detail": err.to_string(),
                }),
            );
        }
    };

    if !claimed.is_empty() && placed.id != claimed {
        tracing::warn!(
            %peer_v4,
            claimed = %claimed,
            actual = %placed.id,
            "rejected spoofed readiness beacon"
        );
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "verified": false,
                "error": "spoofed_machine_id",
                "claimed": claimed,
                "actual": placed.id,
            }),
        );
    }

    let event = BeaconEvent {
        machine_id: placed.id.clone(),
        overlay_ip: peer_v4,
        app_port: beacon_req.app_port,
        app_ready: beacon_req.app_ready,
        restored_seq: beacon_req.restored_seq,
        restored_why: beacon_req.restored_why,
        labels: placed.labels.into_iter().collect(),
        verified_at_ns: current_epoch_ns(),
    };

    match state.forwarder.forward(&event).await {
        Ok(()) => json_response(
            StatusCode::OK,
            json!({
                "verified": true,
                "forwarded": true,
                "machine_id": event.machine_id,
                "overlay_ip": event.overlay_ip.to_string(),
                "restored_seq": event.restored_seq,
            }),
        ),
        Err(err) => {
            tracing::error!(machine = %event.machine_id, %err, "failed to forward verified beacon");
            json_response(
                StatusCode::BAD_GATEWAY,
                json!({
                    "verified": true,
                    "forwarded": false,
                    "machine_id": event.machine_id,
                    "error": err.to_string(),
                }),
            )
        }
    }
}

async fn handle_probe(peer: SocketAddr, state: &ServerState) -> HttpResponse<Full<Bytes>> {
    let Some(peer_v4) = peer_ipv4(peer) else {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "error": "caller_not_verified" }),
        );
    };
    let placed = match state.worker.who_is(peer_v4).await {
        Ok(p) => p,
        Err(err) => {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "caller_not_verified", "detail": err.to_string() }),
            );
        }
    };
    match state
        .worker
        .probe_guest_status(&placed.id, &state.guest_service_name)
        .await
    {
        Ok(reply) => json_response(
            StatusCode::OK,
            json!({
                "machine_id": reply.machine_id,
                "restored_seq": reply.restored_seq,
                "restored_why": reply.restored_why,
                "app_listening": reply.app_listening,
                "hook_count": reply.hook_count,
            }),
        ),
        Err(err) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "error": "guest_call_failed", "detail": err.to_string() }),
        ),
    }
}

async fn handle_quiesce(
    req: HttpRequest<Incoming>,
    peer: SocketAddr,
    state: &ServerState,
) -> HttpResponse<Full<Bytes>> {
    let Some(peer_v4) = peer_ipv4(peer) else {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "error": "caller_not_verified" }),
        );
    };
    let raw = match read_limited_body(req, state.read_timeout).await {
        Ok(b) => b,
        Err(code) => {
            let err = if code == StatusCode::REQUEST_TIMEOUT {
                "body_read_timeout"
            } else {
                "payload_too_large"
            };
            return json_response(code, json!({ "error": err }));
        }
    };
    let timeout_ms = if raw.is_empty() {
        default_quiesce_timeout_ms()
    } else {
        match serde_json::from_slice::<QuiesceBody>(&raw) {
            Ok(body) => body.timeout_ms,
            Err(err) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "malformed_json", "detail": err.to_string() }),
                );
            }
        }
    };

    let placed = match state.worker.who_is(peer_v4).await {
        Ok(p) => p,
        Err(err) => {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "caller_not_verified", "detail": err.to_string() }),
            );
        }
    };
    match state
        .worker
        .quiesce_guest(&placed.id, &state.guest_service_name, timeout_ms)
        .await
    {
        Ok(reply) => json_response(
            StatusCode::OK,
            json!({
                "machine_id": placed.id,
                "ready_for_capture": reply.ready_for_capture,
            }),
        ),
        Err(err) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "error": "guest_call_failed", "detail": err.to_string() }),
        ),
    }
}

pub struct RunningHostd {
    local_addr: SocketAddr,
    task: AbortHandle,
}

impl Drop for RunningHostd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningHostd {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

pub async fn start_hostd_server(
    listen_addr: SocketAddr,
    worker: WorkerHostedClient,
    forwarder: BeaconForwarder,
    guest_service_name: String,
) -> Result<RunningHostd, HostdError> {
    start_hostd_server_with_limits(
        listen_addr,
        worker,
        forwarder,
        guest_service_name,
        DEFAULT_HEADER_READ_TIMEOUT,
        DEFAULT_MAX_CONCURRENT_CONNS,
    )
    .await
}

pub async fn start_hostd_server_with_limits(
    listen_addr: SocketAddr,
    worker: WorkerHostedClient,
    forwarder: BeaconForwarder,
    guest_service_name: String,
    header_read_timeout: Duration,
    max_concurrent_conns: usize,
) -> Result<RunningHostd, HostdError> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let state = Arc::new(ServerState {
        worker,
        forwarder,
        guest_service_name,
        read_timeout: header_read_timeout,
    });

    let task = tokio::spawn(async move {
        serve_listener_with_limits(listener, state, header_read_timeout, max_concurrent_conns)
            .await;
    })
    .abort_handle();

    Ok(RunningHostd { local_addr, task })
}

struct PerIpLimiter {
    max_per_ip: usize,
    active: Mutex<HashMap<IpAddr, usize>>,
}

struct PerIpGuard {
    limiter: Arc<PerIpLimiter>,
    ip: IpAddr,
}

impl PerIpLimiter {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            active: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpGuard> {
        let mut map = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PerIpGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

async fn serve_listener_with_limits(
    listener: TcpListener,
    state: Arc<ServerState>,
    header_read_timeout: Duration,
    max_concurrent_conns: usize,
) {
    let conn_sem = Arc::new(Semaphore::new(max_concurrent_conns.max(1)));
    let per_ip = Arc::new(PerIpLimiter::new(DEFAULT_MAX_CONNS_PER_IP));
    loop {
        let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
            break;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                tracing::warn!(%err, "hostd listener accept error; backing off");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let canonical_ip = peer.ip().to_canonical();
        let Some(ip_guard) = per_ip.try_acquire(canonical_ip) else {
            drop(permit);
            drop(stream);
            tracing::warn!(
                %peer,
                max_per_ip = DEFAULT_MAX_CONNS_PER_IP,
                "hostd per-IP connection cap exceeded; dropping connection"
            );
            continue;
        };
        let _ = stream.set_nodelay(true);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                async move { Ok::<_, Infallible>(handle_request(req, peer, state).await) }
            });
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%peer, %err, "hostd HTTP connection closed");
            }
        });
    }
}

pub async fn run_forever(
    listen_addr: SocketAddr,
    worker: WorkerHostedClient,
    forwarder: BeaconForwarder,
    guest_service_name: String,
) -> Result<(), HostdError> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(%local_addr, "sluice-hostd listening");
    let state = Arc::new(ServerState {
        worker,
        forwarder,
        guest_service_name,
        read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
    });
    serve_listener_with_limits(
        listener,
        state,
        DEFAULT_HEADER_READ_TIMEOUT,
        DEFAULT_MAX_CONCURRENT_CONNS,
    )
    .await;
    Ok(())
}
