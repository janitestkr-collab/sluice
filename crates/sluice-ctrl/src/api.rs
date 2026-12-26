use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sluice_proto::ServiceSpec;
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::AbortHandle;
use tower::ServiceExt as _;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::error::CtrlError;
use crate::orchestrator::{
    BurstRequest, CanaryRequest, CutoverBatchRequest, CutoverRequest, DeployRequest, Orchestrator,
    RollbackRequest, VerifyPointRequest,
};

pub const DEFAULT_API_LISTEN_ADDR: &str = "127.0.0.1:9480";
pub const MAX_API_BODY_BYTES: usize = 256 * 1024;
pub const MAX_CUTOVER_BATCH_BODY_BYTES: usize = MAX_API_BODY_BYTES;
pub const MAX_IN_FLIGHT_METRICS_REQUESTS: usize = 8;
pub const MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS: usize = 4;
pub const MAX_CONCURRENT_SSE_STREAMS: usize = 64;
pub const MAX_API_CONCURRENT_CONNECTIONS: usize = 256;
pub const API_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const API_MAX_HEADERS: usize = 100;

#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    pub extra_allowed_origins: Vec<String>,
    pub max_connections: usize,
    pub header_read_timeout: Duration,
    pub max_headers: usize,
}

impl Default for ApiServerConfig {
    fn default() -> Self {
        Self {
            extra_allowed_origins: Vec::new(),
            max_connections: MAX_API_CONCURRENT_CONNECTIONS,
            header_read_timeout: API_HEADER_READ_TIMEOUT,
            max_headers: API_MAX_HEADERS,
        }
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub orchestrator: Arc<Orchestrator>,
    pub bearer_token: Option<String>,
    pub metrics_in_flight: Arc<Semaphore>,
    pub cutover_batch_in_flight: Arc<Semaphore>,
    pub sse_streams_in_flight: Arc<Semaphore>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub sluiced_version: String,
    pub virtax_version: String,
    pub services: Vec<String>,
    pub uptime_ms: u64,
}

#[derive(Debug, Default, Deserialize)]
pub struct EventsQuery {
    pub after: Option<u64>,
    pub limit: Option<usize>,
    pub service: Option<String>,
    pub kind: Option<String>,
    pub tail: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct StreamQuery {
    pub after: Option<u64>,
}

/// Returns `true` if `origin` is a valid loopback HTTP(S) origin (`localhost`, `127.0.0.1`, `[::1]`).
pub fn is_loopback_origin(origin: &str) -> bool {
    let Ok(uri) = origin.parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    if uri.path_and_query().is_some_and(|pq| pq.as_str() != "/") {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Hash both inputs with SHA-256 to fixed 32-byte digests (eliminating length timing leaks)
    // and compare using subtle's constant-time equality primitive.
    let digest_a = Sha256::digest(a);
    let digest_b = Sha256::digest(b);
    bool::from(digest_a.as_slice().ct_eq(digest_b.as_slice()))
}

#[allow(clippy::result_large_err)]
fn verify_auth(expected: Option<&str>, headers: &HeaderMap) -> Result<(), Response> {
    let Some(secret) = expected else {
        return Ok(());
    };

    if let Some(auth_header) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(token) = auth_header.strip_prefix("Bearer ")
        && constant_time_eq(token.as_bytes(), secret.as_bytes())
    {
        return Ok(());
    }

    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "detail": "valid Bearer token required" })),
    )
        .into_response())
}

fn ctrl_error_response(err: CtrlError) -> Response {
    let status = match &err {
        CtrlError::InvalidSpec(_)
        | CtrlError::ServiceNameMismatch { .. }
        | CtrlError::InvalidArgument(_)
        | CtrlError::LiveMemoryShrinkForbidden { .. } => StatusCode::BAD_REQUEST,
        CtrlError::ServiceNotFound(_)
        | CtrlError::MachineNotFound(_)
        | CtrlError::PointNotFound(_)
        | CtrlError::DiskNotFound(_) => StatusCode::NOT_FOUND,
        CtrlError::PoolBudgetBlocked { .. }
        | CtrlError::NoGoldenPoint(_)
        | CtrlError::PointNotReady { .. }
        | CtrlError::MaxReplicasReached { .. } => StatusCode::CONFLICT,
        CtrlError::RestoreDrillFailed { .. } => StatusCode::UNPROCESSABLE_ENTITY,
        CtrlError::DrainTimedOut { .. } | CtrlError::ReadinessTimeout { .. } => {
            StatusCode::GATEWAY_TIMEOUT
        }
        CtrlError::TelemetryUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        CtrlError::BackendRpc { .. } | CtrlError::Proxy(_) => StatusCode::BAD_GATEWAY,
        CtrlError::Sqlite(_) | CtrlError::Serde(_) | CtrlError::Io(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };

    (
        status,
        Json(json!({
            "error": err.to_string(),
        })),
    )
        .into_response()
}

async fn require_auth_middleware(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(resp) = verify_auth(state.bearer_token.as_deref(), req.headers()) {
        return resp;
    }
    next.run(req).await
}

/// Constructs the `axum::Router` for `sluiced` restricting CORS strictly to loopback origins.
pub fn build_router(orchestrator: Arc<Orchestrator>, bearer_token: Option<String>) -> Router {
    build_router_with_origins(orchestrator, bearer_token, Vec::new())
}

/// Constructs the `axum::Router` for `sluiced` allowing loopback origins plus any explicitly configured origins.
pub fn build_router_with_origins(
    orchestrator: Arc<Orchestrator>,
    bearer_token: Option<String>,
    extra_allowed_origins: Vec<String>,
) -> Router {
    let state = ApiState {
        orchestrator,
        bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
        metrics_in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT_METRICS_REQUESTS)),
        cutover_batch_in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT_BATCH_CUTOVER_REQUESTS)),
        sse_streams_in_flight: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_STREAMS)),
    };

    let explicit_origins: Arc<Vec<String>> = Arc::new(
        extra_allowed_origins
            .into_iter()
            .map(|o| o.trim().trim_end_matches('/').to_owned())
            .filter(|o| !o.is_empty())
            .collect(),
    );
    let allow_origin = AllowOrigin::predicate(move |origin: &HeaderValue, _parts| {
        let Ok(raw) = origin.to_str() else {
            return false;
        };
        let normalized = raw.trim().trim_end_matches('/');
        is_loopback_origin(normalized)
            || explicit_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(normalized))
    });

    let cors = CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            ACCEPT,
            HeaderName::from_static("last-event-id"),
        ]);

    // Layer order (outer -> inner):
    // 1. CorsLayer: serves CORS preflight OPTIONS directly and decorates responses (including 401).
    // 2. require_auth_middleware: fails closed with 401 BEFORE body buffering or Axum extractors.
    // 3. DefaultBodyLimit::max(256 KiB): bounds request payloads on every route after auth passes.
    Router::new()
        .route("/metrics", get(get_metrics))
        .route("/v1/health", get(get_health))
        .route("/v1/cutover-batch", post(post_cutover_batch))
        .route("/v1/services", get(list_services))
        .route("/v1/services/{name}", get(get_service).put(put_service))
        .route("/v1/services/{name}/deploy", post(post_deploy))
        .route("/v1/services/{name}/cutover", post(post_cutover))
        .route("/v1/services/{name}/canary", post(post_canary))
        .route("/v1/services/{name}/rollback", post(post_rollback))
        .route("/v1/services/{name}/hibernate", post(post_hibernate))
        .route("/v1/services/{name}/burst", post(post_burst))
        .route("/v1/services/{name}/verify-point", post(post_verify_point))
        .route("/v1/telemetry/cow", get(get_telemetry_cow))
        .route("/v1/telemetry/drops", get(get_telemetry_drops))
        .route("/v1/events", get(get_events))
        .route("/v1/stream", get(get_event_stream))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

async fn get_metrics(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Ok(in_flight_permit) = Arc::clone(&state.metrics_in_flight).try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "1")],
            Json(json!({ "error": "too many concurrent /metrics scrapes" })),
        )
            .into_response();
    };
    let wants_openmetrics = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/openmetrics-text"));
    let orch = Arc::clone(&state.orchestrator);
    let body = match tokio::task::spawn_blocking(move || {
        let _permit = in_flight_permit;
        orch.render_prometheus_metrics(wants_openmetrics)
    })
    .await
    {
        Ok(rendered) => rendered,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("metrics rendering failed: {err}") })),
            )
                .into_response();
        }
    };
    let content_type = if wants_openmetrics {
        "application/openmetrics-text; version=1.0.0; charset=utf-8"
    } else {
        "text/plain; version=0.0.4; charset=utf-8"
    };
    (StatusCode::OK, [(CONTENT_TYPE, content_type)], body).into_response()
}

async fn post_cutover_batch(
    State(state): State<ApiState>,
    Json(req): Json<CutoverBatchRequest>,
) -> Response {
    let Ok(_in_flight_permit) = Arc::clone(&state.cutover_batch_in_flight).try_acquire_owned()
    else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "1")],
            Json(json!({ "error": "too many concurrent /v1/cutover-batch requests" })),
        )
            .into_response();
    };
    match state.orchestrator.cutover_batch(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn get_health(State(state): State<ApiState>) -> Response {
    let virtax_version = state.orchestrator.cluster_version_string().await;
    let payload = HealthResponse {
        ok: true,
        sluiced_version: env!("CARGO_PKG_VERSION").to_owned(),
        virtax_version,
        services: state.orchestrator.service_names(),
        uptime_ms: state.orchestrator.uptime_ms(),
    };
    (StatusCode::OK, Json(payload)).into_response()
}

async fn list_services(State(state): State<ApiState>) -> Response {
    let services = state.orchestrator.list_services();
    (StatusCode::OK, Json(json!({ "services": services }))).into_response()
}

async fn get_service(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match state.orchestrator.service_status(&name) {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn put_service(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(spec): Json<ServiceSpec>,
) -> Response {
    if spec.name != name {
        return ctrl_error_response(CtrlError::ServiceNameMismatch {
            path_name: name,
            body_name: spec.name,
        });
    }
    match state.orchestrator.upsert_service(spec) {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_deploy(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(req): Json<DeployRequest>,
) -> Response {
    match state.orchestrator.deploy_revision(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_cutover(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(req): Json<CutoverRequest>,
) -> Response {
    match state.orchestrator.cutover(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_canary(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(req): Json<CanaryRequest>,
) -> Response {
    match state.orchestrator.set_canary(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_rollback(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    body: Option<Json<RollbackRequest>>,
) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    match state.orchestrator.rollback(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_hibernate(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match state.orchestrator.hibernate_service(&name).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_burst(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    body: Option<Json<BurstRequest>>,
) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    match state.orchestrator.burst_scale_out(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn post_verify_point(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    body: Option<Json<VerifyPointRequest>>,
) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    match state.orchestrator.verify_point(&name, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn get_telemetry_cow(State(state): State<ApiState>) -> Response {
    match state.orchestrator.read_cow_telemetry() {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn get_telemetry_drops(State(state): State<ApiState>) -> Response {
    match state.orchestrator.read_drops_telemetry() {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn get_events(State(state): State<ApiState>, Query(q): Query<EventsQuery>) -> Response {
    let limit = q.limit.unwrap_or(200);
    let kind_filter = q.kind.as_deref().map(str::trim).filter(|k| !k.is_empty());
    let result = if q.tail.unwrap_or(false) && q.after.is_none() {
        state
            .orchestrator
            .list_recent_events_filtered(q.service.as_deref(), kind_filter, limit)
    } else {
        state
            .orchestrator
            .list_events_filtered(q.after, q.service.as_deref(), kind_filter, limit)
    };
    match result {
        Ok(events) => (StatusCode::OK, Json(json!({ "events": events }))).into_response(),
        Err(err) => ctrl_error_response(err),
    }
}

async fn get_event_stream(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Response {
    let Ok(stream_permit) = Arc::clone(&state.sse_streams_in_flight).try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "1")],
            Json(json!({ "error": "too many concurrent /v1/stream SSE connections" })),
        )
            .into_response();
    };

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let after_seq = q.after.or(last_event_id);

    // Subscribe BEFORE listing replay history so no event can be dropped across the handoff.
    let rx = state.orchestrator.subscribe_events();
    let replay = state
        .orchestrator
        .list_events(after_seq, None, 100)
        .unwrap_or_default();
    let last_replayed_seq = replay.last().map_or(after_seq.unwrap_or(0), |e| e.seq);

    let replay_stream = stream::iter(replay.into_iter().filter_map(|ev| {
        Event::default()
            .id(ev.seq.to_string())
            .json_data(&ev)
            .ok()
            .map(Ok::<Event, Infallible>)
    }));

    // Keep `stream_permit` owned inside the unfold state for the entire SSE stream lifetime.
    let live_stream = stream::unfold(
        (rx, last_replayed_seq, stream_permit),
        |(mut rx, mut high_water, permit)| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if ev.seq <= high_water {
                            continue;
                        }
                        high_water = ev.seq;
                        if let Ok(sse_ev) = Event::default().id(ev.seq.to_string()).json_data(&ev) {
                            return Some((
                                Ok::<Event, Infallible>(sse_ev),
                                (rx, high_water, permit),
                            ));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );

    let combined = futures_util::StreamExt::chain(replay_stream, live_stream);
    Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}

/// Handle to a running `sluiced` HTTP REST + SSE API server.
pub struct RunningApiServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: AbortHandle,
}

impl Drop for RunningApiServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

impl RunningApiServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

pub async fn start_api_server(
    listen_addr: SocketAddr,
    orchestrator: Arc<Orchestrator>,
    bearer_token: Option<String>,
) -> Result<RunningApiServer, CtrlError> {
    start_api_server_with_config(
        listen_addr,
        orchestrator,
        bearer_token,
        ApiServerConfig::default(),
    )
    .await
}

pub async fn start_api_server_with_origins(
    listen_addr: SocketAddr,
    orchestrator: Arc<Orchestrator>,
    bearer_token: Option<String>,
    extra_allowed_origins: Vec<String>,
) -> Result<RunningApiServer, CtrlError> {
    start_api_server_with_config(
        listen_addr,
        orchestrator,
        bearer_token,
        ApiServerConfig {
            extra_allowed_origins,
            ..ApiServerConfig::default()
        },
    )
    .await
}

pub async fn start_api_server_with_config(
    listen_addr: SocketAddr,
    orchestrator: Arc<Orchestrator>,
    bearer_token: Option<String>,
    config: ApiServerConfig,
) -> Result<RunningApiServer, CtrlError> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_router_with_origins(orchestrator, bearer_token, config.extra_allowed_origins);
    let max_connections = config.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_connections));
    let header_read_timeout = config.header_read_timeout;
    let max_headers = config.max_headers.max(1);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(%err, "API listener accept error; backing off");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    }
                }
            };

            let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                tracing::warn!(
                    %peer,
                    max_connections,
                    "API connection cap reached; rejecting connection"
                );
                drop(stream);
                continue;
            };

            let _ = stream.set_nodelay(true);
            let router = router.clone();
            let mut conn_shutdown_rx = shutdown_rx.clone();

            tokio::spawn(async move {
                let _conn_permit = conn_permit;
                if *conn_shutdown_rx.borrow() {
                    return;
                }
                let service = service_fn(move |req: http::Request<Incoming>| {
                    let router = router.clone();
                    async move {
                        let req = req.map(axum::body::Body::new);
                        router.oneshot(req).await
                    }
                });
                let mut builder = hyper::server::conn::http1::Builder::new();
                builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(header_read_timeout)
                    .max_headers(max_headers);
                let conn = builder.serve_connection(TokioIo::new(stream), service);
                tokio::pin!(conn);

                tokio::select! {
                    biased;
                    _ = conn_shutdown_rx.changed() => {
                        if *conn_shutdown_rx.borrow() {
                            conn.as_mut().graceful_shutdown();
                        }
                    }
                    res = &mut conn => {
                        if let Err(err) = res {
                            tracing::debug!(%peer, %err, "API HTTP/1.1 connection closed");
                        }
                    }
                }
            });
        }
    })
    .abort_handle();

    Ok(RunningApiServer {
        local_addr,
        shutdown_tx,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_compares_via_sha256_and_subtle_without_length_short_circuit() {
        assert!(constant_time_eq(b"operator-secret-token", b"operator-secret-token"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"operator-secret-token", b"operator-secret-tokeN"));
        assert!(!constant_time_eq(b"operator-secret-token", b"operator-secret"));
        assert!(!constant_time_eq(b"short", b"a-much-longer-secret-value"));
        assert!(!constant_time_eq(b"", b"non-empty"));
    }
}
