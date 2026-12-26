use std::borrow::Cow;
use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body as _;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use sluice_proto::{DrainPolicy, UpstreamProtocol};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, Semaphore, broadcast};

use crate::body::{TrackedBody, TrackedRequestBody, parse_grpc_status};
use crate::connector::{BackendConnector, DirectOverlayConfig};
use crate::crypto::{is_valid_websocket_key, websocket_accept_key};
use crate::drain::{CachePadded, DrainOutcome, ReplicaState, StreamGuard};
use crate::error::ProxyError;
use crate::routing::{
    RevisionPool, RouteDecision, RouteResolution, RoutingTable, validate_and_normalize_path,
    validate_request_host_and_authority,
};
use crate::slo::{SloSnapshot, SloTracker, SloTripEvent, SloTripReason, now_unix_ms};
use crate::upstream::{DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT, UpstreamBody, UpstreamPool};

pub type ProxyBody = BoxBody<Bytes, ProxyError>;

/// Default maximum concurrent active upgraded WebSocket tunnels per `SluiceProxy`.
pub const DEFAULT_MAX_ACTIVE_WS: usize = 1024;
/// Default bidirectional idle timeout before closing a silent WebSocket tunnel.
pub const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Hardening limits and timeouts applied to a `SluiceProxy` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    pub upstream_response_header_timeout: Duration,
    pub max_active_ws: usize,
    pub ws_idle_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            upstream_response_header_timeout: DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
            max_active_ws: DEFAULT_MAX_ACTIVE_WS,
            ws_idle_timeout: DEFAULT_WS_IDLE_TIMEOUT,
        }
    }
}

/// Summary of a hitless blue/green service cutover.
#[derive(Debug, Clone)]
pub struct CutoverReport {
    pub service: String,
    pub new_revision: String,
    pub swap_elapsed: Duration,
    pub drained_replicas: Vec<(String, DrainOutcome)>,
}

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

struct ProxyInner {
    routing: Arc<RoutingTable>,
    upstream_pool: Arc<UpstreamPool>,
    slo_events_tx: broadcast::Sender<SloTripEvent>,
    active_streams: CachePadded<AtomicUsize>,
    active_ws: CachePadded<AtomicUsize>,
    ws_drained_notify: Notify,
    ws_semaphore: Arc<Semaphore>,
    ws_idle_timeout_ms: AtomicU64,
}

#[allow(dead_code)]
enum StreamGuardSlot {
    Direct(StreamGuard, ProxyStreamCounterGuard),
    Shared(Arc<(StreamGuard, ProxyStreamCounterGuard)>),
}

struct ProxyStreamCounterGuard {
    inner: Arc<ProxyInner>,
}

impl ProxyStreamCounterGuard {
    fn acquire(inner: &Arc<ProxyInner>) -> Self {
        inner.active_streams.fetch_add(1, Ordering::SeqCst);
        Self {
            inner: Arc::clone(inner),
        }
    }
}

impl Drop for ProxyStreamCounterGuard {
    fn drop(&mut self) {
        self.inner.active_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ProxyWsCounterGuard {
    inner: Arc<ProxyInner>,
}

impl ProxyWsCounterGuard {
    fn acquire(inner: &Arc<ProxyInner>) -> Self {
        inner.active_ws.fetch_add(1, Ordering::SeqCst);
        Self {
            inner: Arc::clone(inner),
        }
    }
}

impl Drop for ProxyWsCounterGuard {
    fn drop(&mut self) {
        if self.inner.active_ws.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.inner.ws_drained_notify.notify_waiters();
        }
    }
}

/// Async I/O wrapper recording the monotonic microsecond timestamp of the last non-zero
/// read or write so silent WebSocket tunnels are reaped once `ws_idle_timeout` elapses.
struct ActivityIo<IO> {
    inner: IO,
    started: Instant,
    last_activity_us: Arc<AtomicU64>,
}

impl<IO> ActivityIo<IO> {
    fn new(inner: IO, started: Instant, last_activity_us: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            started,
            last_activity_us,
        }
    }

    fn mark_activity(&self) {
        let elapsed_us = self
            .started
            .elapsed()
            .as_micros()
            .min(u64::MAX as u128) as u64;
        self.last_activity_us.store(elapsed_us, Ordering::Release);
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ActivityIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.mark_activity();
        }
        res
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ActivityIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.mark_activity();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Shareable L7/gRPC/WebSocket reverse proxy engine.
#[derive(Clone)]
pub struct SluiceProxy {
    inner: Arc<ProxyInner>,
}

impl SluiceProxy {
    pub fn new(
        routing: Arc<RoutingTable>,
        connector: Arc<dyn BackendConnector>,
        overlay_config: DirectOverlayConfig,
    ) -> Self {
        Self::with_config(routing, connector, overlay_config, ProxyConfig::default())
    }

    pub fn with_config(
        routing: Arc<RoutingTable>,
        connector: Arc<dyn BackendConnector>,
        overlay_config: DirectOverlayConfig,
        config: ProxyConfig,
    ) -> Self {
        let upstream_pool = UpstreamPool::new(
            connector,
            overlay_config.h2_keepalive_interval,
            overlay_config.h2_keepalive_timeout,
            overlay_config.h2_keepalive_while_idle,
        );
        upstream_pool.set_response_header_timeout(config.upstream_response_header_timeout);
        let (slo_events_tx, _) = broadcast::channel(128);
        let ws_idle_ms = config
            .ws_idle_timeout
            .as_millis()
            .clamp(1, u64::MAX as u128) as u64;
        Self {
            inner: Arc::new(ProxyInner {
                routing,
                upstream_pool,
                slo_events_tx,
                active_streams: CachePadded::new(AtomicUsize::new(0)),
                active_ws: CachePadded::new(AtomicUsize::new(0)),
                ws_drained_notify: Notify::new(),
                ws_semaphore: Arc::new(Semaphore::new(config.max_active_ws.max(1))),
                ws_idle_timeout_ms: AtomicU64::new(ws_idle_ms),
            }),
        }
    }

    pub fn set_upstream_response_header_timeout(&self, timeout: Duration) {
        self.inner
            .upstream_pool
            .set_response_header_timeout(timeout);
    }

    pub fn with_upstream_response_header_timeout(self, timeout: Duration) -> Self {
        self.set_upstream_response_header_timeout(timeout);
        self
    }

    pub fn set_ws_idle_timeout(&self, timeout: Duration) {
        let ms = timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.inner.ws_idle_timeout_ms.store(ms, Ordering::Release);
    }

    pub fn with_ws_idle_timeout(self, timeout: Duration) -> Self {
        self.set_ws_idle_timeout(timeout);
        self
    }

    pub fn ws_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.inner.ws_idle_timeout_ms.load(Ordering::Acquire))
    }

    pub fn routing(&self) -> &Arc<RoutingTable> {
        &self.inner.routing
    }

    pub fn subscribe_slo_events(&self) -> broadcast::Receiver<SloTripEvent> {
        self.inner.slo_events_tx.subscribe()
    }

    pub fn retire_replica(&self, replica_id: &str) {
        self.inner.upstream_pool.retire_replica(replica_id);
    }

    /// Returns real aggregate `(in_flight_streams, active_websockets)` across this proxy
    /// and all routed replicas.
    pub fn active_counts(&self) -> (usize, usize) {
        let snap = self.inner.routing.load_full();
        let mut seen = HashSet::new();
        let mut replica_streams = 0usize;
        let mut replica_ws = 0usize;
        for svc in &snap.services {
            for pool in &svc.pools {
                for replica in &pool.replicas {
                    if seen.insert(replica.id.as_str()) {
                        replica_streams = replica_streams.saturating_add(replica.in_flight());
                        replica_ws = replica_ws.saturating_add(replica.active_ws());
                    }
                }
            }
        }
        let proxy_streams = self.inner.active_streams.load(Ordering::SeqCst);
        let proxy_ws = self.inner.active_ws.load(Ordering::SeqCst);
        (
            replica_streams.max(proxy_streams),
            replica_ws.max(proxy_ws),
        )
    }

    pub(crate) async fn wait_until_ws_drained(&self) {
        loop {
            let notified = self.inner.ws_drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.active_ws.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Marks `replica` `Draining`, retires its cached upstream sockets, and fences until
    /// `in_flight == 0 && active_ws == 0` (or `policy.drain_timeout_ms`).
    pub async fn drain_replica(
        &self,
        replica: &Arc<ReplicaState>,
        policy: DrainPolicy,
    ) -> DrainOutcome {
        replica.begin_drain();
        self.retire_replica(&replica.id);
        replica.drain(policy).await
    }

    /// Performs an atomic `<5ms` `ArcSwap` cutover to `new_replicas` and gracefully drains all
    /// replaced replicas until every in-flight stream and WebSocket finishes.
    pub async fn cutover_service(
        &self,
        service_name: &str,
        new_revision: String,
        new_replicas: Vec<Arc<ReplicaState>>,
        drain_policy: DrainPolicy,
    ) -> Result<CutoverReport, ProxyError> {
        let slo_policy = self
            .inner
            .routing
            .load_full()
            .services
            .iter()
            .find(|s| s.spec.name == service_name)
            .map(|s| s.spec.canary_slo)
            .ok_or(ProxyError::NoRoute)?;

        let new_pools = vec![RevisionPool {
            revision_id: new_revision.clone(),
            weight: 100,
            is_canary: false,
            replicas: new_replicas,
            slo: SloTracker::new(slo_policy),
        }];

        let swap_start = Instant::now();
        let old_replicas = self
            .inner
            .routing
            .cutover_pools(service_name, new_pools)
            .ok_or(ProxyError::NoRoute)?;
        let swap_elapsed = swap_start.elapsed();

        for replica in &old_replicas {
            self.retire_replica(&replica.id);
        }

        let mut drain_tasks = Vec::with_capacity(old_replicas.len());
        for replica in old_replicas {
            let id = replica.id.clone();
            drain_tasks.push(tokio::spawn(async move {
                let outcome = replica.drain(drain_policy).await;
                (id, outcome)
            }));
        }

        let mut drained_replicas = Vec::with_capacity(drain_tasks.len());
        for task in drain_tasks {
            if let Ok(result) = task.await {
                drained_replicas.push(result);
            }
        }

        Ok(CutoverReport {
            service: service_name.to_owned(),
            new_revision,
            swap_elapsed,
            drained_replicas,
        })
    }

    async fn resolve_validated_with_hold_gate(
        &self,
        listen_port: u16,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<RouteDecision, Response<ProxyBody>> {
        let req_path = uri.path();
        let req_host = uri.authority().map(|a| a.as_str()).or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
        });
        match self
            .inner
            .routing
            .resolve_validated(listen_port, req_path, req_host, headers)
        {
            RouteResolution::Selected(dec) => Ok(dec),
            RouteResolution::NotFound => Err(simple_response(
                StatusCode::NOT_FOUND,
                "no route matched request",
                None,
            )),
            RouteResolution::NeedsHold {
                service_name,
                hold_gate,
            } => {
                let routing = Arc::clone(&self.inner.routing);
                let svc_name = service_name.clone();
                if hold_gate
                    .wait_until_ready(|| routing.has_healthy_replica(&svc_name))
                    .await
                    .is_err()
                {
                    return Err(simple_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "service waking or overloaded; retry shortly",
                        Some("1"),
                    ));
                }
                match self
                    .inner
                    .routing
                    .resolve_validated(listen_port, req_path, req_host, headers)
                {
                    RouteResolution::Selected(dec) => Ok(dec),
                    RouteResolution::NeedsHold { .. } => Err(simple_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "no healthy replicas available",
                        Some("1"),
                    )),
                    RouteResolution::NotFound => Err(simple_response(
                        StatusCode::NOT_FOUND,
                        "no route matched request",
                        None,
                    )),
                }
            }
        }
    }

    /// Handles one incoming downstream HTTP/1.1, HTTP/2, gRPC, SSE, or WebSocket request.
    pub async fn handle_request(
        &self,
        req: Request<Incoming>,
        listen_port: u16,
    ) -> Result<Response<ProxyBody>, Infallible> {
        let (mut parts, incoming_body) = req.into_parts();
        if let Err(resp) = validate_and_canonicalize_request(&mut parts) {
            return Ok(resp);
        }
        let req = Request::from_parts(parts, incoming_body);

        if has_upgrade_intent(req.headers()) {
            let ws_key = match validate_websocket_upgrade_request(&req) {
                Ok(key) => key,
                Err(msg) => return Ok(simple_response(StatusCode::BAD_REQUEST, msg, None)),
            };
            let decision = match self
                .resolve_validated_with_hold_gate(listen_port, req.uri(), req.headers())
                .await
            {
                Ok(dec) => dec,
                Err(resp) => return Ok(resp),
            };
            let started_at = Instant::now();
            return Ok(self
                .handle_upgrade_request(req, ws_key, decision, started_at)
                .await);
        }

        let (parts, incoming_body) = req.into_parts();
        let boxed: UpstreamBody = BoxBody::new(incoming_body.map_err(ProxyError::UpstreamHttp));
        self.handle_validated_boxed_request(parts, boxed, listen_port)
            .await
    }

    /// Handles one incoming request whose body is already boxed as `UpstreamBody`
    /// (used by both HTTP/1.1 hyper connections and RFC 9113 §6.8 `h2` connections).
    pub async fn handle_boxed_request(
        &self,
        req: Request<UpstreamBody>,
        listen_port: u16,
    ) -> Result<Response<ProxyBody>, Infallible> {
        let (mut parts, incoming_body) = req.into_parts();
        if let Err(resp) = validate_and_canonicalize_request(&mut parts) {
            return Ok(resp);
        }
        self.handle_validated_boxed_request(parts, incoming_body, listen_port)
            .await
    }

    async fn handle_validated_boxed_request(
        &self,
        parts: http::request::Parts,
        incoming_body: UpstreamBody,
        listen_port: u16,
    ) -> Result<Response<ProxyBody>, Infallible> {
        if has_upgrade_intent(&parts.headers) {
            return Ok(simple_response(
                StatusCode::BAD_REQUEST,
                "protocol upgrade is not supported on this transport",
                None,
            ));
        }

        let client_version = parts.version;
        let decision = match self
            .resolve_validated_with_hold_gate(listen_port, &parts.uri, &parts.headers)
            .await
        {
            Ok(dec) => dec,
            Err(resp) => return Ok(resp),
        };
        let started_at = Instant::now();
        let stream_counter = ProxyStreamCounterGuard::acquire(&self.inner);

        let use_h2 = match decision.replica.endpoint.protocol {
            UpstreamProtocol::H2cGrpc => true,
            UpstreamProtocol::Http1 => false,
            UpstreamProtocol::AutoHttp => client_version == Version::HTTP_2,
        };

        // Zero-overhead fast path for bodyless requests (GET/HEAD/etc.): skip Arc + second BoxBody.
        let (tracked_req_body, response_guard) = if incoming_body.is_end_stream() {
            (
                incoming_body,
                StreamGuardSlot::Direct(decision.guard, stream_counter),
            )
        } else {
            let shared_guard = Arc::new((decision.guard, stream_counter));
            let wrapped: UpstreamBody =
                BoxBody::new(TrackedRequestBody::new(incoming_body, Arc::clone(&shared_guard)));
            (wrapped, StreamGuardSlot::Shared(shared_guard))
        };

        let upstream_req = match build_upstream_request(
            parts,
            tracked_req_body,
            decision.replica.endpoint.addr,
            use_h2,
            false,
        ) {
            Ok(built) => built,
            Err(err) => {
                tracing::debug!(error = %err, "failed to construct upstream request");
                return Ok(simple_response(
                    StatusCode::BAD_REQUEST,
                    "invalid upstream request",
                    None,
                ));
            }
        };

        let upstream_result = if use_h2 {
            self.inner
                .upstream_pool
                .send_h2(&decision.replica, upstream_req)
                .await
                .map(|resp| (resp, None))
        } else {
            self.inner
                .upstream_pool
                .send_h1(&decision.replica, upstream_req)
                .await
        };

        let (up_res, h1_return_handle) = match upstream_result {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(
                    service = %decision.service_name,
                    replica = %decision.replica.id,
                    error = %err,
                    "upstream request failed"
                );
                let is_timeout = matches!(
                    &err,
                    ProxyError::Connect(io_err) if io_err.kind() == io::ErrorKind::TimedOut
                );
                let (status, message) = if is_timeout {
                    (StatusCode::GATEWAY_TIMEOUT, "upstream response timed out")
                } else {
                    (StatusCode::BAD_GATEWAY, "upstream connection error")
                };
                let latency_us = started_at.elapsed().as_micros() as u64;
                self.record_slo_and_maybe_rollback(
                    &decision.service_name,
                    &decision.revision_id,
                    decision.is_canary,
                    &decision.slo,
                    status.as_u16(),
                    None,
                    latency_us,
                    true,
                );
                return Ok(simple_response(status, message, None));
            }
        };

        let (mut res_parts, up_body) = up_res.into_parts();
        let status_code = res_parts.status.as_u16();
        let initial_grpc_status = parse_grpc_status(&res_parts.headers);
        strip_hop_by_hop_headers(&mut res_parts.headers, client_version == Version::HTTP_2, false);
        res_parts.version = client_version;

        let proxy_for_cb = self.clone();
        let service_name = decision.service_name;
        let revision_id = decision.revision_id;
        let is_canary = decision.is_canary;
        let slo = decision.slo;

        let completion = Box::new(move |outcome: crate::body::StreamOutcome| {
            if let Some(handle) = h1_return_handle {
                handle.return_if_healthy(!outcome.cancelled && !outcome.stream_error);
            }
            // Never attribute client-initiated disconnects (`outcome.cancelled`) to canary 5xx
            // SLO errors; only real upstream outcomes (completed responses, upstream stream
            // errors, or upstream 5xx headers) count toward SLO rollback decisions.
            if !outcome.cancelled || outcome.stream_error || outcome.status_code >= 500 {
                proxy_for_cb.record_slo_and_maybe_rollback(
                    &service_name,
                    &revision_id,
                    is_canary,
                    &slo,
                    outcome.status_code,
                    outcome.grpc_status,
                    outcome.latency_us,
                    outcome.stream_error,
                );
            }
        });

        let tracked_body: ProxyBody = BoxBody::new(TrackedBody::new(
            up_body.map_err(ProxyError::UpstreamHttp),
            response_guard,
            status_code,
            initial_grpc_status,
            started_at,
            Some(completion),
        ));

        Ok(Response::from_parts(res_parts, tracked_body))
    }

    async fn handle_upgrade_request(
        &self,
        mut req: Request<Incoming>,
        ws_key: String,
        decision: RouteDecision,
        started_at: Instant,
    ) -> Response<ProxyBody> {
        let Ok(ws_permit) = self.inner.ws_semaphore.clone().try_acquire_owned() else {
            return simple_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "active websocket tunnel limit exceeded",
                Some("1"),
            );
        };
        let stream_counter = ProxyStreamCounterGuard::acquire(&self.inner);
        let client_upgrade = hyper::upgrade::on(&mut req);
        let (parts, incoming_body) = req.into_parts();
        let up_body: UpstreamBody = BoxBody::new(incoming_body.map_err(ProxyError::UpstreamHttp));

        let upstream_req = match build_upstream_request(
            parts,
            up_body,
            decision.replica.endpoint.addr,
            false,
            true,
        ) {
            Ok(built) => built,
            Err(_) => {
                return simple_response(
                    StatusCode::BAD_REQUEST,
                    "invalid upgrade request",
                    None,
                );
            }
        };

        let up_res_result = self
            .inner
            .upstream_pool
            .send_h1_upgrade(&decision.replica, upstream_req)
            .await;

        let mut up_res = match up_res_result {
            Ok(res) => res,
            Err(err) => {
                tracing::debug!(error = %err, "upstream upgrade connect failed");
                let is_timeout = matches!(
                    &err,
                    ProxyError::Connect(io_err) if io_err.kind() == io::ErrorKind::TimedOut
                );
                let (status, message) = if is_timeout {
                    (
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream upgrade response timed out",
                    )
                } else {
                    (StatusCode::BAD_GATEWAY, "upstream upgrade failed")
                };
                let latency_us = started_at.elapsed().as_micros() as u64;
                self.record_slo_and_maybe_rollback(
                    &decision.service_name,
                    &decision.revision_id,
                    decision.is_canary,
                    &decision.slo,
                    status.as_u16(),
                    None,
                    latency_us,
                    true,
                );
                return simple_response(status, message, None);
            }
        };

        if up_res.status() == StatusCode::SWITCHING_PROTOCOLS {
            let expected_accept = websocket_accept_key(&ws_key);
            if !validate_websocket_upgrade_response(up_res.headers(), &expected_accept) {
                tracing::debug!("upstream 101 response failed RFC 6455 WebSocket validation");
                let latency_us = started_at.elapsed().as_micros() as u64;
                self.record_slo_and_maybe_rollback(
                    &decision.service_name,
                    &decision.revision_id,
                    decision.is_canary,
                    &decision.slo,
                    StatusCode::BAD_GATEWAY.as_u16(),
                    None,
                    latency_us,
                    true,
                );
                return simple_response(
                    StatusCode::BAD_GATEWAY,
                    "invalid upstream websocket upgrade response",
                    None,
                );
            }

            let upstream_upgrade = hyper::upgrade::on(&mut up_res);
            // Atomic handoff: acquire WsGuard BEFORE StreamGuard drops so in_flight + active_ws
            // never transiently drops to zero.
            let ws_guard = decision.guard.promote_to_ws();
            let ws_counter = ProxyWsCounterGuard::acquire(&self.inner);
            let idle_timeout = self.ws_idle_timeout();

            tokio::spawn(async move {
                let _ws_permit = ws_permit;
                let _ws_guard = ws_guard;
                let _ws_counter = ws_counter;
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((client_io, upstream_io)) => {
                        let started = Instant::now();
                        let last_activity_us = Arc::new(AtomicU64::new(0));
                        let mut client_io = ActivityIo::new(
                            TokioIo::new(client_io),
                            started,
                            Arc::clone(&last_activity_us),
                        );
                        let mut upstream_io = ActivityIo::new(
                            TokioIo::new(upstream_io),
                            started,
                            Arc::clone(&last_activity_us),
                        );

                        let idle_watchdog = async {
                            loop {
                                let last_us = last_activity_us.load(Ordering::Acquire);
                                let deadline =
                                    started + Duration::from_micros(last_us) + idle_timeout;
                                if Instant::now() >= deadline {
                                    break;
                                }
                                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
                                    .await;
                            }
                        };

                        tokio::select! {
                            res = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {
                                if let Err(err) = res {
                                    tracing::debug!(error = %err, "websocket tunnel closed");
                                }
                            }
                            _ = idle_watchdog => {
                                tracing::debug!(
                                    idle_timeout_ms = idle_timeout.as_millis() as u64,
                                    "closing idle websocket tunnel"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "websocket upgrade tunnel terminated early");
                    }
                }
            });

            let latency_us = started_at.elapsed().as_micros() as u64;
            self.record_slo_and_maybe_rollback(
                &decision.service_name,
                &decision.revision_id,
                decision.is_canary,
                &decision.slo,
                StatusCode::SWITCHING_PROTOCOLS.as_u16(),
                None,
                latency_us,
                false,
            );

            let (mut res_parts, _body) = up_res.into_parts();
            strip_hop_by_hop_headers(&mut res_parts.headers, false, true);
            let empty_body: ProxyBody =
                BoxBody::new(Empty::<Bytes>::new().map_err(|never| match never {}));
            return Response::from_parts(res_parts, empty_body);
        }

        drop(ws_permit);

        // Upstream declined upgrade (non-101): stream normal response under StreamGuard
        // and record its outcome in SloTracker so 5xx/failed WS upgrades trip canary rollback.
        let (mut res_parts, body) = up_res.into_parts();
        let status_code = res_parts.status.as_u16();
        strip_hop_by_hop_headers(&mut res_parts.headers, false, false);

        let proxy_for_cb = self.clone();
        let service_name = decision.service_name;
        let revision_id = decision.revision_id;
        let is_canary = decision.is_canary;
        let slo = decision.slo;
        let completion = Box::new(move |outcome: crate::body::StreamOutcome| {
            if !outcome.cancelled || outcome.stream_error || outcome.status_code >= 500 {
                proxy_for_cb.record_slo_and_maybe_rollback(
                    &service_name,
                    &revision_id,
                    is_canary,
                    &slo,
                    outcome.status_code,
                    outcome.grpc_status,
                    outcome.latency_us,
                    outcome.stream_error,
                );
            }
        });

        let tracked: ProxyBody = BoxBody::new(TrackedBody::new(
            body.map_err(ProxyError::UpstreamHttp),
            (decision.guard, stream_counter),
            status_code,
            None,
            started_at,
            Some(completion),
        ));
        Response::from_parts(res_parts, tracked)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_slo_and_maybe_rollback(
        &self,
        service_name: &str,
        revision_id: &str,
        is_canary: bool,
        slo: &Arc<SloTracker>,
        status_code: u16,
        grpc_status: Option<i32>,
        latency_us: u64,
        stream_error: bool,
    ) {
        let Some(reason) = slo.record_outcome(status_code, grpc_status, latency_us, stream_error)
        else {
            return;
        };
        if !is_canary {
            return;
        }
        let snapshot = slo.snapshot();
        self.trigger_canary_rollback(service_name, revision_id, reason, snapshot);
    }

    fn trigger_canary_rollback(
        &self,
        service_name: &str,
        canary_revision: &str,
        reason: SloTripReason,
        snapshot: SloSnapshot,
    ) {
        let drain_policy = self
            .inner
            .routing
            .load_full()
            .services
            .iter()
            .find(|s| s.spec.name == service_name)
            .map(|s| s.spec.drain)
            .unwrap_or_default();

        let Some(rollback) = self
            .inner
            .routing
            .rollback_canary(service_name, canary_revision)
        else {
            return;
        };

        for replica in &rollback.drained_replicas {
            self.retire_replica(&replica.id);
        }

        let event = SloTripEvent {
            service: service_name.to_owned(),
            canary_revision: canary_revision.to_owned(),
            fallback_revision: rollback.fallback_revision,
            reason,
            snapshot,
            timestamp_ms: now_unix_ms(),
        };
        let _ = self.inner.slo_events_tx.send(event);

        // Drain canary replicas cleanly in the background without resetting healthy in-flight streams.
        for replica in rollback.drained_replicas {
            tokio::spawn(async move {
                let _ = replica.drain(drain_policy).await;
            });
        }
    }
}

fn validate_and_canonicalize_request(
    parts: &mut http::request::Parts,
) -> Result<(), Response<ProxyBody>> {
    if let Err(err) = validate_request_host_and_authority(parts.version, &parts.uri, &parts.headers)
    {
        tracing::debug!(error = %err, "rejected invalid Host/:authority request");
        return Err(simple_response(
            StatusCode::BAD_REQUEST,
            "invalid Host or :authority header",
            None,
        ));
    }

    let normalized_path = match validate_and_normalize_path(parts.uri.path()) {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(error = %err, "rejected invalid request path");
            return Err(simple_response(
                StatusCode::BAD_REQUEST,
                "invalid or non-normalized request path",
                None,
            ));
        }
    };

    if let Cow::Owned(normalized) = normalized_path {
        let mut uri_parts = parts.uri.clone().into_parts();
        let new_pq = match parts.uri.query() {
            Some(q) => format!("{normalized}?{q}"),
            None => normalized,
        };
        let parsed_pq = match new_pq.parse::<http::uri::PathAndQuery>() {
            Ok(pq) => pq,
            Err(_) => {
                return Err(simple_response(
                    StatusCode::BAD_REQUEST,
                    "invalid normalized request path",
                    None,
                ));
            }
        };
        uri_parts.path_and_query = Some(parsed_pq);
        parts.uri = match Uri::from_parts(uri_parts) {
            Ok(u) => u,
            Err(_) => {
                return Err(simple_response(
                    StatusCode::BAD_REQUEST,
                    "invalid normalized request URI",
                    None,
                ));
            }
        };
    }

    Ok(())
}

fn connection_has_token(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(expected))
}

fn has_upgrade_intent(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE) || connection_has_token(headers, "upgrade")
}

fn has_exact_single_upgrade_websocket(headers: &HeaderMap) -> bool {
    let mut found = false;
    for val in headers.get_all(header::UPGRADE) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for token in s.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.eq_ignore_ascii_case("websocket") || found {
                return false;
            }
            found = true;
        }
    }
    found
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim)
}

fn validate_websocket_upgrade_request<B>(req: &Request<B>) -> Result<String, &'static str> {
    if req.method() != Method::GET {
        return Err("WebSocket upgrade requires GET method");
    }
    if req.version() != Version::HTTP_11 {
        return Err("WebSocket upgrade requires HTTP/1.1");
    }
    if !connection_has_token(req.headers(), "upgrade") {
        return Err("WebSocket upgrade requires Connection: Upgrade");
    }
    if !has_exact_single_upgrade_websocket(req.headers()) {
        return Err("only Upgrade: websocket is permitted");
    }
    if single_header_str(req.headers(), "sec-websocket-version") != Some("13") {
        return Err("WebSocket upgrade requires Sec-WebSocket-Version: 13");
    }
    let Some(key) = single_header_str(req.headers(), "sec-websocket-key") else {
        return Err("WebSocket upgrade requires Sec-WebSocket-Key");
    };
    if !is_valid_websocket_key(key) {
        return Err("invalid Sec-WebSocket-Key");
    }
    Ok(key.to_owned())
}

fn validate_websocket_upgrade_response(headers: &HeaderMap, expected_accept: &str) -> bool {
    if !connection_has_token(headers, "upgrade") {
        return false;
    }
    if !has_exact_single_upgrade_websocket(headers) {
        return false;
    }
    single_header_str(headers, "sec-websocket-accept") == Some(expected_accept)
}

fn build_upstream_request(
    mut parts: http::request::Parts,
    body: UpstreamBody,
    backend_addr: std::net::SocketAddr,
    use_h2: bool,
    preserve_upgrade: bool,
) -> Result<Request<UpstreamBody>, ProxyError> {
    strip_hop_by_hop_headers(&mut parts.headers, use_h2, preserve_upgrade);

    if use_h2 {
        let removed_host = parts.headers.remove(header::HOST);
        parts.version = Version::HTTP_2;
        // Fast path: incoming h2c URI already has scheme=http, authority, and path_and_query.
        if !(parts.uri.scheme() == Some(&http::uri::Scheme::HTTP)
            && parts.uri.authority().is_some()
            && parts.uri.path_and_query().is_some())
        {
            let mut uri_parts = std::mem::take(&mut parts.uri).into_parts();
            uri_parts.scheme = Some(http::uri::Scheme::HTTP);
            if uri_parts.authority.is_none() {
                let auth = if let Some(host_val) = removed_host {
                    http::uri::Authority::try_from(host_val.as_bytes())
                        .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?
                } else {
                    backend_addr
                        .to_string()
                        .parse::<http::uri::Authority>()
                        .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?
                };
                uri_parts.authority = Some(auth);
            }
            if uri_parts.path_and_query.is_none() {
                uri_parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
            }
            parts.uri = Uri::from_parts(uri_parts)
                .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?;
        }
    } else {
        if !parts.headers.contains_key(header::HOST) {
            let host_val = if let Some(auth) = parts.uri.authority() {
                HeaderValue::from_str(auth.as_str())
                    .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?
            } else {
                HeaderValue::from_str(&backend_addr.to_string())
                    .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?
            };
            parts.headers.insert(header::HOST, host_val);
        }
        parts.version = Version::HTTP_11;
        // Fast path: origin-form HTTP/1.1 URI already has no scheme/authority and a path_and_query.
        if parts.uri.scheme().is_some()
            || parts.uri.authority().is_some()
            || parts.uri.path_and_query().is_none()
        {
            let mut uri_parts = std::mem::take(&mut parts.uri).into_parts();
            uri_parts.scheme = None;
            uri_parts.authority = None;
            if uri_parts.path_and_query.is_none() {
                uri_parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
            }
            parts.uri = Uri::from_parts(uri_parts)
                .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?;
        }
    }

    Ok(Request::from_parts(parts, body))
}

fn is_protected_end_to_end_header(name: &HeaderName, preserve_upgrade: bool) -> bool {
    let s = name.as_str();
    if matches!(
        *name,
        header::CONTENT_LENGTH
            | header::HOST
            | header::AUTHORIZATION
            | header::PROXY_AUTHORIZATION
            | header::COOKIE
            | header::SET_COOKIE
            | header::WWW_AUTHENTICATE
            | header::CONTENT_TYPE
            | header::ORIGIN
            | header::FORWARDED
            | header::TE
    ) || s.starts_with("x-forwarded-")
        || s.starts_with("x-auth-")
        || s.starts_with("x-sluice-")
        || s == "x-real-ip"
    {
        return true;
    }
    if preserve_upgrade
        && (matches!(*name, header::UPGRADE | header::CONNECTION)
            || s.starts_with("sec-websocket-"))
    {
        return true;
    }
    false
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap, target_h2: bool, preserve_upgrade: bool) {
    // Zero-allocation fast path when no `Connection` header is present (all H2 and most H1 traffic).
    let has_connection = headers.contains_key(header::CONNECTION);
    if has_connection {
        let mut dynamic_hop_headers: Option<Vec<HeaderName>> = None;
        for val in headers.get_all(header::CONNECTION) {
            if let Ok(s) = val.to_str() {
                // Fast check for the overwhelmingly common single-token Connection values.
                if !s.contains(',') {
                    let trimmed = s.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("keep-alive")
                        || trimmed.eq_ignore_ascii_case("upgrade")
                        || (trimmed.eq_ignore_ascii_case("close") && !headers.contains_key("close"))
                    {
                        continue;
                    }
                }
                for token in s.split(',') {
                    let trimmed = token.trim();
                    if !trimmed.is_empty()
                        && let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
                        && !is_protected_end_to_end_header(&name, preserve_upgrade)
                        && headers.contains_key(&name)
                    {
                        dynamic_hop_headers
                            .get_or_insert_with(Vec::new)
                            .push(name);
                    }
                }
            }
        }

        if let Some(names) = dynamic_hop_headers {
            for name in names {
                headers.remove(name);
            }
        }
    }

    if preserve_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    } else {
        if has_connection {
            headers.remove(header::CONNECTION);
        }
        headers.remove(header::UPGRADE);
    }
    headers.remove(&KEEP_ALIVE_HEADER);
    headers.remove(&PROXY_CONNECTION_HEADER);
    headers.remove(header::TRANSFER_ENCODING);

    if target_h2 {
        // RFC 9113 §8.2.2 forbids TE values other than "trailers" (required by gRPC).
        if let Some(val) = headers.get(header::TE) {
            let keep_trailers = val
                .to_str()
                .ok()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("trailers"));
            if !keep_trailers {
                headers.remove(header::TE);
            }
        }
    } else {
        headers.remove(header::TE);
    }
}

fn simple_response(
    status: StatusCode,
    message: &'static str,
    retry_after: Option<&'static str>,
) -> Response<ProxyBody> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(ra) = retry_after {
        builder = builder.header(header::RETRY_AFTER, ra);
    }
    let body: ProxyBody = BoxBody::new(
        Full::new(Bytes::from_static(message.as_bytes())).map_err(|never| match never {}),
    );
    builder
        .body(body)
        .expect("static response builder is valid")
}
