use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use sluice_proto::{DrainPolicy, UpstreamProtocol};
use tokio::sync::{Notify, broadcast};

use crate::body::{TrackedBody, TrackedRequestBody, parse_grpc_status};
use crate::connector::{BackendConnector, DirectOverlayConfig};
use crate::drain::{DrainOutcome, ReplicaState};
use crate::error::ProxyError;
use crate::routing::{RevisionPool, RouteDecision, RouteResolution, RoutingTable};
use crate::slo::{SloSnapshot, SloTracker, SloTripEvent, SloTripReason, now_unix_ms};
use crate::upstream::{UpstreamBody, UpstreamPool};

pub type ProxyBody = BoxBody<Bytes, ProxyError>;

/// Summary of a hitless blue/green service cutover.
#[derive(Debug, Clone)]
pub struct CutoverReport {
    pub service: String,
    pub new_revision: String,
    pub swap_elapsed: Duration,
    pub drained_replicas: Vec<(String, DrainOutcome)>,
}

struct ProxyInner {
    routing: Arc<RoutingTable>,
    upstream_pool: Arc<UpstreamPool>,
    slo_events_tx: broadcast::Sender<SloTripEvent>,
    active_streams: AtomicUsize,
    active_ws: AtomicUsize,
    ws_drained_notify: Notify,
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

/// Records a timeout/cancellation SLO error if a client aborts a canary request before
/// upstream response headers arrive (preventing blackhole canaries from escaping rollback).
struct PendingSloGuard {
    proxy: SluiceProxy,
    service_name: String,
    revision_id: String,
    is_canary: bool,
    slo: Arc<SloTracker>,
    started_at: Instant,
    armed: bool,
}

impl PendingSloGuard {
    fn new(proxy: SluiceProxy, decision: &RouteDecision, started_at: Instant) -> Self {
        Self {
            proxy,
            service_name: decision.service_name.clone(),
            revision_id: decision.revision_id.clone(),
            is_canary: decision.is_canary,
            slo: Arc::clone(&decision.slo),
            started_at,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSloGuard {
    fn drop(&mut self) {
        if self.armed && self.is_canary {
            let latency_us = self.started_at.elapsed().as_micros() as u64;
            self.proxy.record_slo_and_maybe_rollback(
                &self.service_name,
                &self.revision_id,
                true,
                &self.slo,
                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                None,
                latency_us,
                true,
            );
        }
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
        let upstream_pool = UpstreamPool::new(
            connector,
            overlay_config.h2_keepalive_interval,
            overlay_config.h2_keepalive_timeout,
            overlay_config.h2_keepalive_while_idle,
        );
        let (slo_events_tx, _) = broadcast::channel(128);
        Self {
            inner: Arc::new(ProxyInner {
                routing,
                upstream_pool,
                slo_events_tx,
                active_streams: AtomicUsize::new(0),
                active_ws: AtomicUsize::new(0),
                ws_drained_notify: Notify::new(),
            }),
        }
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

    async fn resolve_with_hold_gate(
        &self,
        listen_port: u16,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<RouteDecision, Response<ProxyBody>> {
        match self.inner.routing.resolve(listen_port, uri, headers) {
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
                match self.inner.routing.resolve(listen_port, uri, headers) {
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
        let is_upgrade = is_upgrade_request(req.headers());
        if is_upgrade {
            let decision = match self
                .resolve_with_hold_gate(listen_port, req.uri(), req.headers())
                .await
            {
                Ok(dec) => dec,
                Err(resp) => return Ok(resp),
            };
            let started_at = Instant::now();
            return Ok(self
                .handle_upgrade_request(req, decision, started_at)
                .await);
        }

        let (parts, incoming_body) = req.into_parts();
        let boxed: UpstreamBody = BoxBody::new(incoming_body.map_err(ProxyError::UpstreamHttp));
        self.handle_boxed_request(Request::from_parts(parts, boxed), listen_port)
            .await
    }

    /// Handles one incoming request whose body is already boxed as `UpstreamBody`
    /// (used by both HTTP/1.1 hyper connections and RFC 9113 §6.8 `h2` connections).
    pub async fn handle_boxed_request(
        &self,
        req: Request<UpstreamBody>,
        listen_port: u16,
    ) -> Result<Response<ProxyBody>, Infallible> {
        let client_version = req.version();
        let decision = match self
            .resolve_with_hold_gate(listen_port, req.uri(), req.headers())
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

        let shared_guard = Arc::new((decision.guard, stream_counter));
        let (parts, incoming_body) = req.into_parts();
        let tracked_req_body: UpstreamBody =
            BoxBody::new(TrackedRequestBody::new(incoming_body, Arc::clone(&shared_guard)));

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

        let mut pending_slo = PendingSloGuard {
            proxy: self.clone(),
            service_name: decision.service_name.clone(),
            revision_id: decision.revision_id.clone(),
            is_canary: decision.is_canary,
            slo: Arc::clone(&decision.slo),
            started_at,
            armed: true,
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
        pending_slo.disarm();

        let (up_res, h1_return_handle) = match upstream_result {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(
                    service = %decision.service_name,
                    replica = %decision.replica.id,
                    error = %err,
                    "upstream request failed"
                );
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
                return Ok(simple_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream connection error",
                    None,
                ));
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
            if !outcome.cancelled || is_canary {
                let effective_error = outcome.stream_error || (is_canary && outcome.cancelled);
                proxy_for_cb.record_slo_and_maybe_rollback(
                    &service_name,
                    &revision_id,
                    is_canary,
                    &slo,
                    outcome.status_code,
                    outcome.grpc_status,
                    outcome.latency_us,
                    effective_error,
                );
            }
        });

        let tracked_body: ProxyBody = BoxBody::new(TrackedBody::new(
            up_body.map_err(ProxyError::UpstreamHttp),
            shared_guard,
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
        decision: RouteDecision,
        started_at: Instant,
    ) -> Response<ProxyBody> {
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

        let mut pending_slo = PendingSloGuard::new(self.clone(), &decision, started_at);
        let up_res_result = self
            .inner
            .upstream_pool
            .send_h1_upgrade(&decision.replica, upstream_req)
            .await;
        pending_slo.disarm();

        let mut up_res = match up_res_result {
            Ok(res) => res,
            Err(err) => {
                tracing::debug!(error = %err, "upstream upgrade connect failed");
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
                    "upstream upgrade failed",
                    None,
                );
            }
        };

        if up_res.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut up_res);
            // Atomic handoff: acquire WsGuard BEFORE StreamGuard drops so in_flight + active_ws
            // never transiently drops to zero.
            let ws_guard = decision.guard.promote_to_ws();
            let ws_counter = ProxyWsCounterGuard::acquire(&self.inner);

            tokio::spawn(async move {
                let _ws_guard = ws_guard;
                let _ws_counter = ws_counter;
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((client_io, upstream_io)) => {
                        let mut client_io = TokioIo::new(client_io);
                        let mut upstream_io = TokioIo::new(upstream_io);
                        let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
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

            let (res_parts, _body) = up_res.into_parts();
            let empty_body: ProxyBody =
                BoxBody::new(Empty::<Bytes>::new().map_err(|never| match never {}));
            return Response::from_parts(res_parts, empty_body);
        }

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
            if !outcome.cancelled || is_canary {
                let effective_error = outcome.stream_error || (is_canary && outcome.cancelled);
                proxy_for_cb.record_slo_and_maybe_rollback(
                    &service_name,
                    &revision_id,
                    is_canary,
                    &slo,
                    outcome.status_code,
                    outcome.grpc_status,
                    outcome.latency_us,
                    effective_error,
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

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    if !headers.contains_key(header::UPGRADE) {
        return false;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

fn build_upstream_request(
    mut parts: http::request::Parts,
    body: UpstreamBody,
    backend_addr: std::net::SocketAddr,
    use_h2: bool,
    preserve_upgrade: bool,
) -> Result<Request<UpstreamBody>, ProxyError> {
    let authority = parts
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
        .or_else(|| parts.uri.authority().map(|a| a.as_str().to_owned()))
        .unwrap_or_else(|| backend_addr.to_string());

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    strip_hop_by_hop_headers(&mut parts.headers, use_h2, preserve_upgrade);

    if use_h2 {
        parts.headers.remove(header::HOST);
        parts.version = Version::HTTP_2;
        parts.uri = Uri::builder()
            .scheme("http")
            .authority(authority.as_str())
            .path_and_query(path_and_query)
            .build()
            .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?;
    } else {
        if !parts.headers.contains_key(header::HOST) {
            let host_val = HeaderValue::from_str(&authority)
                .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?;
            parts.headers.insert(header::HOST, host_val);
        }
        parts.version = Version::HTTP_11;
        parts.uri = path_and_query
            .parse::<Uri>()
            .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?;
    }

    Ok(Request::from_parts(parts, body))
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap, target_h2: bool, preserve_upgrade: bool) {
    let mut dynamic_hop_headers: Vec<HeaderName> = Vec::new();
    if !preserve_upgrade {
        for val in headers.get_all(header::CONNECTION) {
            if let Ok(s) = val.to_str() {
                for token in s.split(',') {
                    let trimmed = token.trim();
                    if !trimmed.is_empty()
                        && !trimmed.eq_ignore_ascii_case("te")
                        && let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
                    {
                        dynamic_hop_headers.push(name);
                    }
                }
            }
        }
    }

    for name in dynamic_hop_headers {
        headers.remove(name);
    }

    if !preserve_upgrade {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
    headers.remove(header::TRANSFER_ENCODING);

    if target_h2 {
        // RFC 9113 §8.2.2 forbids TE values other than "trailers" (required by gRPC).
        let keep_trailers = headers
            .get(header::TE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("trailers"));
        if !keep_trailers {
            headers.remove(header::TE);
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
