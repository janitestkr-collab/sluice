use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use sluice_proto::ReplicaPhase;

use crate::connector::BackendConnector;
use crate::drain::ReplicaState;
use crate::error::ProxyError;

pub type UpstreamBody = BoxBody<Bytes, ProxyError>;

const MAX_IDLE_H1_PER_REPLICA: usize = 32;

type H2PoolMap = Arc<Mutex<HashMap<String, http2::SendRequest<UpstreamBody>>>>;
type H1PoolMap = Arc<Mutex<HashMap<String, Vec<http1::SendRequest<UpstreamBody>>>>>;

/// HTTP/1.1 and multiplexed HTTP/2 (`h2c`) upstream connection pool with keepalive pings
/// and immediate pool retirement when a replica enters `ReplicaPhase::Draining`.
pub struct UpstreamPool {
    connector: Arc<dyn BackendConnector>,
    h2_keepalive_interval: Duration,
    h2_keepalive_timeout: Duration,
    h2_keepalive_while_idle: bool,
    h2_pool: H2PoolMap,
    h1_pool: H1PoolMap,
}

impl UpstreamPool {
    pub fn new(
        connector: Arc<dyn BackendConnector>,
        h2_keepalive_interval: Duration,
        h2_keepalive_timeout: Duration,
        h2_keepalive_while_idle: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            connector,
            h2_keepalive_interval,
            h2_keepalive_timeout,
            h2_keepalive_while_idle,
            h2_pool: Arc::new(Mutex::new(HashMap::new())),
            h1_pool: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Removes cached idle/multiplexed senders for a draining replica while allowing all
    /// already-active streams on existing connections to finish cleanly.
    pub fn retire_replica(&self, replica_id: &str) {
        self.h2_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(replica_id);
        self.h1_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(replica_id);
    }

    /// Sends an HTTP/2 (`h2c`) or gRPC request over a pooled multiplexed connection configured
    /// with periodic keepalive pings (`10s` default).
    pub async fn send_h2(
        &self,
        replica: &Arc<ReplicaState>,
        mut req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let cached = {
            let mut map = self.h2_pool.lock().unwrap_or_else(PoisonError::into_inner);
            match map.get(&replica.id) {
                Some(sender) if !sender.is_closed() => Some(sender.clone()),
                Some(_) => {
                    map.remove(&replica.id);
                    None
                }
                None => None,
            }
        };

        if let Some(mut sender) = cached {
            match sender.try_send_request(req).await {
                Ok(resp) => return Ok(resp),
                Err(mut err) => {
                    self.h2_pool
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&replica.id);
                    if let Some(unsent) = err.take_message() {
                        req = unsent;
                    } else {
                        return Err(ProxyError::UpstreamHttp(err.into_error()));
                    }
                }
            }
        }

        let io = self.connector.connect(&replica.endpoint).await?;
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(self.h2_keepalive_interval))
            .keep_alive_timeout(self.h2_keepalive_timeout)
            .keep_alive_while_idle(self.h2_keepalive_while_idle)
            .initial_stream_window_size(Some(2 * 1024 * 1024))
            .initial_connection_window_size(Some(4 * 1024 * 1024));

        let (mut sender, conn) = builder.handshake(TokioIo::new(io)).await?;

        let pool_ref = Arc::clone(&self.h2_pool);
        let replica_id = replica.id.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            let mut map = pool_ref.lock().unwrap_or_else(PoisonError::into_inner);
            if map.get(&replica_id).is_some_and(|s| s.is_closed()) {
                map.remove(&replica_id);
            }
        });

        if replica.phase() == ReplicaPhase::Healthy {
            self.h2_pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(replica.id.clone(), sender.clone());
        }

        sender.ready().await?;
        let resp = sender.send_request(req).await?;
        Ok(resp)
    }

    /// Sends an HTTP/1.1 request, reusing an idle keep-alive connection when available and
    /// returning a handle that recycles the connection once the response body finishes cleanly.
    pub async fn send_h1(
        &self,
        replica: &Arc<ReplicaState>,
        mut req: Request<UpstreamBody>,
    ) -> Result<(Response<Incoming>, Option<H1ReturnHandle>), ProxyError> {
        loop {
            let cached = {
                let mut map = self.h1_pool.lock().unwrap_or_else(PoisonError::into_inner);
                map.get_mut(&replica.id).and_then(Vec::pop)
            };
            let Some(mut sender) = cached else {
                break;
            };
            if sender.is_closed() || !sender.is_ready() {
                continue;
            }
            match sender.try_send_request(req).await {
                Ok(resp) => {
                    let handle = H1ReturnHandle {
                        pool: Arc::clone(&self.h1_pool),
                        replica: Arc::clone(replica),
                        sender: Mutex::new(Some(sender)),
                    };
                    return Ok((resp, Some(handle)));
                }
                Err(mut err) => {
                    if let Some(unsent) = err.take_message() {
                        req = unsent;
                        continue;
                    }
                    return Err(ProxyError::UpstreamHttp(err.into_error()));
                }
            }
        }

        let io = self.connector.connect(&replica.endpoint).await?;
        let (mut sender, conn) = http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(io))
            .await?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        sender.ready().await?;
        let resp = sender.send_request(req).await?;
        let handle = H1ReturnHandle {
            pool: Arc::clone(&self.h1_pool),
            replica: Arc::clone(replica),
            sender: Mutex::new(Some(sender)),
        };
        Ok((resp, Some(handle)))
    }

    /// Dials a dedicated upgrade-capable HTTP/1.1 connection (`with_upgrades()`) for WebSocket
    /// `101 Switching Protocols` handoffs.
    pub async fn send_h1_upgrade(
        &self,
        replica: &Arc<ReplicaState>,
        req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let io = self.connector.connect(&replica.endpoint).await?;
        let (mut sender, conn) = http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(io))
            .await?;

        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        sender.ready().await?;
        let resp = sender.send_request(req).await?;
        Ok(resp)
    }
}

/// Holds an HTTP/1.1 upstream `SendRequest` for the duration of a response body and returns it
/// to the idle pool only when the stream finishes cleanly on a still-healthy replica.
pub struct H1ReturnHandle {
    pool: H1PoolMap,
    replica: Arc<ReplicaState>,
    sender: Mutex<Option<http1::SendRequest<UpstreamBody>>>,
}

impl H1ReturnHandle {
    pub fn return_if_healthy(self, reusable: bool) {
        if !reusable || self.replica.phase() != ReplicaPhase::Healthy {
            return;
        }
        let Some(sender) = self
            .sender
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        if sender.is_closed() {
            return;
        }
        let mut map = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(self.replica.id.clone()).or_default();
        if entry.len() < MAX_IDLE_H1_PER_REPLICA {
            entry.push(sender);
        }
    }
}
