use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use sluice_proto::ReplicaPhase;

use crate::connector::{BackendConnector, ensure_tcp_nodelay};
use crate::drain::ReplicaState;
use crate::error::ProxyError;
use crate::h2_drain::{
    DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE, DEFAULT_H2_INITIAL_WINDOW_SIZE,
    DEFAULT_H2_MAX_FRAME_SIZE, DEFAULT_H2_MAX_HEADER_LIST_SIZE, DEFAULT_H2_MAX_SEND_BUFFER_SIZE,
};

pub type UpstreamBody = BoxBody<Bytes, ProxyError>;

/// Default upper bound for waiting on upstream response headers before returning `504`.
pub const DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-stream HTTP/2 initial flow-control window size on upstream connections (1 MiB).
pub const DEFAULT_UPSTREAM_H2_INITIAL_WINDOW_SIZE: u32 = DEFAULT_H2_INITIAL_WINDOW_SIZE;
/// Default connection-level HTTP/2 initial flow-control window size on upstream connections (4 MiB).
pub const DEFAULT_UPSTREAM_H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 =
    DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE;
/// Default per-stream HTTP/2 maximum send buffer size on upstream connections (512 KiB).
pub const DEFAULT_UPSTREAM_H2_MAX_SEND_BUFFER_SIZE: usize = DEFAULT_H2_MAX_SEND_BUFFER_SIZE;

const MAX_IDLE_H1_PER_REPLICA: usize = 64;

struct H2PoolEntry {
    conn_id: u64,
    sender: http2::SendRequest<UpstreamBody>,
}

type H2PoolMap = Arc<Mutex<HashMap<String, H2PoolEntry>>>;
type H2DialLocks = Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>;
type H1PoolMap = Arc<Mutex<HashMap<String, Vec<http1::SendRequest<UpstreamBody>>>>>;

/// HTTP/1.1 and multiplexed HTTP/2 (`h2c`) upstream connection pool with keepalive pings,
/// single-flight HTTP/2 dial coalescing, and mutex-guarded retirement when a replica enters
/// `ReplicaPhase::Draining`.
pub struct UpstreamPool {
    connector: Arc<dyn BackendConnector>,
    h2_keepalive_interval: Duration,
    h2_keepalive_timeout: Duration,
    h2_keepalive_while_idle: bool,
    response_header_timeout_ms: AtomicU64,
    next_h2_conn_id: AtomicU64,
    h2_pool: H2PoolMap,
    h2_dial_locks: H2DialLocks,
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
            response_header_timeout_ms: AtomicU64::new(
                DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT.as_millis() as u64,
            ),
            next_h2_conn_id: AtomicU64::new(1),
            h2_pool: Arc::new(Mutex::new(HashMap::new())),
            h2_dial_locks: Arc::new(Mutex::new(HashMap::new())),
            h1_pool: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn set_response_header_timeout(&self, timeout: Duration) {
        let ms = timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.response_header_timeout_ms.store(ms, Ordering::Release);
    }

    pub fn response_header_timeout(&self) -> Duration {
        Duration::from_millis(self.response_header_timeout_ms.load(Ordering::Acquire))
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
        self.h2_dial_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(replica_id);
    }

    pub fn pooled_h2_count(&self, replica_id: &str) -> usize {
        usize::from(
            self.h2_pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(replica_id),
        )
    }

    pub fn pooled_h1_count(&self, replica_id: &str) -> usize {
        self.h1_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(replica_id)
            .map_or(0, Vec::len)
    }

    fn take_live_h2_sender(&self, replica_id: &str) -> Option<(u64, http2::SendRequest<UpstreamBody>)> {
        let mut map = self.h2_pool.lock().unwrap_or_else(PoisonError::into_inner);
        match map.get(replica_id) {
            Some(entry) if !entry.sender.is_closed() => Some((entry.conn_id, entry.sender.clone())),
            Some(_) => {
                map.remove(replica_id);
                None
            }
            None => None,
        }
    }

    fn evict_h2_if_matching(&self, replica_id: &str, conn_id: u64) {
        let mut map = self.h2_pool.lock().unwrap_or_else(PoisonError::into_inner);
        if map
            .get(replica_id)
            .is_some_and(|entry| entry.conn_id == conn_id || entry.sender.is_closed())
        {
            map.remove(replica_id);
        }
    }

    fn dial_lock_for(&self, replica_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .h2_dial_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            locks
                .entry(replica_id.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Sends an HTTP/2 (`h2c`) or gRPC request over a pooled multiplexed connection configured
    /// with periodic keepalive pings (`10s` default), per-replica single-flight dial coalescing,
    /// and a bounded upstream response-header timeout.
    pub async fn send_h2(
        &self,
        replica: &Arc<ReplicaState>,
        req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let timeout = self.response_header_timeout();
        tokio::time::timeout(timeout, self.send_h2_inner(replica, req))
            .await
            .map_err(|_| {
                ProxyError::Connect(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream HTTP/2 response headers timed out",
                ))
            })?
    }

    async fn send_h2_inner(
        &self,
        replica: &Arc<ReplicaState>,
        mut req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        for attempt in 0..2 {
            // Fast path: reuse existing multiplexed connection without touching the dial lock.
            if let Some((conn_id, mut sender)) = self.take_live_h2_sender(&replica.id) {
                match sender.try_send_request(req).await {
                    Ok(resp) => return Ok(resp),
                    Err(mut err) => {
                        self.evict_h2_if_matching(&replica.id, conn_id);
                        if let Some(unsent) = err.take_message() {
                            req = unsent;
                        } else {
                            return Err(ProxyError::UpstreamHttp(err.into_error()));
                        }
                    }
                }
            }

            // Single-flight dial gate: coalesce concurrent cold/cutover callers onto one handshake.
            let dial_lock = self.dial_lock_for(&replica.id);
            let dial_guard = dial_lock.lock().await;

            if let Some((conn_id, mut sender)) = self.take_live_h2_sender(&replica.id) {
                drop(dial_guard);
                match sender.try_send_request(req).await {
                    Ok(resp) => return Ok(resp),
                    Err(mut err) => {
                        self.evict_h2_if_matching(&replica.id, conn_id);
                        if let Some(unsent) = err.take_message()
                            && attempt == 0
                        {
                            req = unsent;
                            continue;
                        }
                        return Err(ProxyError::UpstreamHttp(err.into_error()));
                    }
                }
            }

            let io = self.connector.connect(&replica.endpoint).await?;
            ensure_tcp_nodelay(&io);
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder
                .timer(TokioTimer::new())
                .keep_alive_interval(Some(self.h2_keepalive_interval))
                .keep_alive_timeout(self.h2_keepalive_timeout)
                .keep_alive_while_idle(self.h2_keepalive_while_idle)
                .initial_stream_window_size(Some(DEFAULT_UPSTREAM_H2_INITIAL_WINDOW_SIZE))
                .initial_connection_window_size(Some(
                    DEFAULT_UPSTREAM_H2_INITIAL_CONNECTION_WINDOW_SIZE,
                ))
                .max_send_buf_size(DEFAULT_UPSTREAM_H2_MAX_SEND_BUFFER_SIZE)
                .max_frame_size(Some(DEFAULT_H2_MAX_FRAME_SIZE))
                .max_header_list_size(DEFAULT_H2_MAX_HEADER_LIST_SIZE);

            let (mut sender, conn) = builder.handshake(TokioIo::new(io)).await?;
            let conn_id = self.next_h2_conn_id.fetch_add(1, Ordering::Relaxed);

            let pool_ref = Arc::clone(&self.h2_pool);
            let replica_id = replica.id.clone();
            tokio::spawn(async move {
                let _ = conn.await;
                let mut map = pool_ref.lock().unwrap_or_else(PoisonError::into_inner);
                if map
                    .get(&replica_id)
                    .is_some_and(|entry| entry.conn_id == conn_id)
                {
                    map.remove(&replica_id);
                }
            });

            // Check `replica.phase() == Healthy` INSIDE the pool mutex so `begin_drain()` +
            // `retire_replica()` can never race and leave a draining sender stranded in `h2_pool`.
            {
                let mut map = self.h2_pool.lock().unwrap_or_else(PoisonError::into_inner);
                if replica.phase() == ReplicaPhase::Healthy {
                    map.insert(
                        replica.id.clone(),
                        H2PoolEntry {
                            conn_id,
                            sender: sender.clone(),
                        },
                    );
                }
            }
            drop(dial_guard);

            sender.ready().await?;
            let resp = sender.send_request(req).await?;
            return Ok(resp);
        }

        Err(ProxyError::Internal(
            "exhausted H2 single-flight dial retries".to_owned(),
        ))
    }

    /// Sends an HTTP/1.1 request, reusing an idle keep-alive connection when available, enforcing
    /// the upstream response-header timeout, and returning a handle that recycles the connection
    /// once the response body finishes cleanly.
    pub async fn send_h1(
        &self,
        replica: &Arc<ReplicaState>,
        req: Request<UpstreamBody>,
    ) -> Result<(Response<Incoming>, Option<H1ReturnHandle>), ProxyError> {
        let timeout = self.response_header_timeout();
        tokio::time::timeout(timeout, self.send_h1_inner(replica, req))
            .await
            .map_err(|_| {
                ProxyError::Connect(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream HTTP/1.1 response headers timed out",
                ))
            })?
    }

    async fn send_h1_inner(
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
        ensure_tcp_nodelay(&io);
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
    /// `101 Switching Protocols` handoffs under the upstream response-header timeout.
    pub async fn send_h1_upgrade(
        &self,
        replica: &Arc<ReplicaState>,
        req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let timeout = self.response_header_timeout();
        tokio::time::timeout(timeout, self.send_h1_upgrade_inner(replica, req))
            .await
            .map_err(|_| {
                ProxyError::Connect(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream WebSocket upgrade response headers timed out",
                ))
            })?
    }

    async fn send_h1_upgrade_inner(
        &self,
        replica: &Arc<ReplicaState>,
        req: Request<UpstreamBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let io = self.connector.connect(&replica.endpoint).await?;
        ensure_tcp_nodelay(&io);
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
        if !reusable {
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
        // Check `replica.phase() == Healthy` INSIDE the pool mutex against `retire_replica()`.
        let mut map = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        if self.replica.phase() != ReplicaPhase::Healthy {
            return;
        }
        let entry = map.entry(self.replica.id.clone()).or_default();
        if entry.len() < MAX_IDLE_H1_PER_REPLICA {
            entry.push(sender);
        }
    }
}
