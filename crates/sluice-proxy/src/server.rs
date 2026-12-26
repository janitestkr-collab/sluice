use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::poll_fn;
use h2::RecvStream;
use h2::server::SendResponse;
use http::{Request, Response, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, combinators::BoxBody};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use sluice_proto::DrainPolicy;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, oneshot, watch};
use tokio_rustls::TlsAcceptor;

use crate::drain::CachePadded;
use crate::error::ProxyError;
use crate::h2_drain::{H2ServerLimits, serve_h2_with_policy_watch};
use crate::proxy::SluiceProxy;
use crate::upstream::UpstreamBody;

/// RFC 9113 §3.4 HTTP/2 client connection preface (24 bytes).
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Default maximum concurrent downstream TCP/TLS connections per listener.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Default timeout for sniffing the 24-byte `h2c` client preface.
pub const DEFAULT_H2C_PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for completing a downstream TLS handshake.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for reading HTTP/1.1 client request headers.
pub const DEFAULT_HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum number of headers accepted on an HTTP/1.1 request.
pub const DEFAULT_HTTP1_MAX_HEADERS: usize = 100;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Listener hardening configuration controlling connection concurrency, handshake/header
/// timeouts, and HTTP/2 frame/stream limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyServerConfig {
    pub max_connections: usize,
    pub h2c_preface_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub http1_header_read_timeout: Duration,
    pub http1_max_headers: usize,
    pub h2_limits: H2ServerLimits,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            h2c_preface_timeout: DEFAULT_H2C_PREFACE_TIMEOUT,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            http1_header_read_timeout: DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
            http1_max_headers: DEFAULT_HTTP1_MAX_HEADERS,
            h2_limits: H2ServerLimits::default(),
        }
    }
}

/// Returns the retry backoff for a transient `TcpListener::accept()` error.
///
/// Immediate peer-abort errors continue without sleeping; resource-exhaustion errors
/// (`EMFILE`/`ENFILE`/etc.) sleep briefly so the accept loop never busy-spins and never exits.
pub(crate) fn accept_error_backoff(err: &io::Error) -> Option<Duration> {
    match err.kind() {
        io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::Interrupted => None,
        _ => Some(ACCEPT_ERROR_BACKOFF),
    }
}

/// Configures low-latency socket options (`TCP_NODELAY`) on an accepted client TCP stream.
#[inline]
fn configure_accepted_tcp(stream: &TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        tracing::trace!(error = %err, "failed to set TCP_NODELAY on accepted socket");
    }
}

struct ServerDrainState {
    active_h2_conns: CachePadded<AtomicUsize>,
    active_h2_streams: Arc<AtomicUsize>,
    h2_drained_notify: Notify,
    h2_timed_out: AtomicBool,
    timed_out_h2_streams: AtomicUsize,
}

impl ServerDrainState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active_h2_conns: CachePadded::new(AtomicUsize::new(0)),
            active_h2_streams: Arc::new(AtomicUsize::new(0)),
            h2_drained_notify: Notify::new(),
            h2_timed_out: AtomicBool::new(false),
            timed_out_h2_streams: AtomicUsize::new(0),
        })
    }

    fn record_h2_timeout(&self, streams: usize) {
        self.timed_out_h2_streams
            .fetch_add(streams, Ordering::SeqCst);
        self.h2_timed_out.store(true, Ordering::SeqCst);
    }

    async fn wait_h2_conns_drained(&self) {
        loop {
            let notified = self.h2_drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_h2_conns.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct H2ConnGuard {
    drain: Arc<ServerDrainState>,
}

impl H2ConnGuard {
    fn acquire(drain: &Arc<ServerDrainState>) -> Self {
        drain.active_h2_conns.fetch_add(1, Ordering::SeqCst);
        Self {
            drain: Arc::clone(drain),
        }
    }
}

impl Drop for H2ConnGuard {
    fn drop(&mut self) {
        if self.drain.active_h2_conns.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.drain.h2_drained_notify.notify_waiters();
        }
    }
}

/// Running listener handle supporting graceful RFC 9113 §6.8 two-step `GOAWAY` and HTTP/1.1 drain.
pub struct ProxyServerHandle {
    local_addr: SocketAddr,
    stop_tx: oneshot::Sender<()>,
    h2_shutdown_tx: watch::Sender<Option<DrainPolicy>>,
    accept_task: tokio::task::JoinHandle<GracefulShutdown>,
    proxy: SluiceProxy,
    drain_state: Arc<ServerDrainState>,
}

impl ProxyServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn live_active_counts(proxy: &SluiceProxy, drain_state: &ServerDrainState) -> (usize, usize) {
        let (proxy_streams, proxy_ws) = proxy.active_counts();
        let h2_streams = drain_state.active_h2_streams.load(Ordering::SeqCst);
        let timed_out_h2 = drain_state.timed_out_h2_streams.load(Ordering::SeqCst);
        (proxy_streams.max(h2_streams).max(timed_out_h2), proxy_ws)
    }

    /// Stops accepting new TCP connections, triggers graceful RFC 9113 §6.8 two-step `GOAWAY`
    /// on all HTTP/2 connections and `Connection: close` on HTTP/1.1 connections, and waits
    /// up to `policy.drain_timeout_ms` for active streams and WebSockets to complete.
    pub async fn shutdown(self, policy: DrainPolicy) -> Result<(), ProxyError> {
        let Self {
            stop_tx,
            h2_shutdown_tx,
            accept_task,
            proxy,
            drain_state,
            ..
        } = self;

        let _ = stop_tx.send(());
        let graceful = accept_task
            .await
            .map_err(|err| ProxyError::Internal(format!("accept loop join failed: {err}")))?;

        let _ = h2_shutdown_tx.send(Some(policy));

        let timeout = Duration::from_millis(policy.drain_timeout_ms);
        let drain_all = async {
            tokio::join!(
                graceful.shutdown(),
                drain_state.wait_h2_conns_drained(),
                proxy.wait_until_ws_drained(),
            );
        };

        if tokio::time::timeout(timeout, drain_all).await.is_err()
            || drain_state.h2_timed_out.load(Ordering::SeqCst)
        {
            let (remaining_in_flight, remaining_ws) = Self::live_active_counts(&proxy, &drain_state);
            return Err(ProxyError::DrainTimedOut {
                remaining_in_flight,
                remaining_ws,
            });
        }

        Ok(())
    }
}

/// Prepends already-sniffed connection preface bytes ahead of an underlying async stream.
struct PrefixedIo<IO> {
    prefix: [u8; 24],
    pos: usize,
    len: usize,
    inner: IO,
}

impl<IO> PrefixedIo<IO> {
    fn new(inner: IO, prefix: [u8; 24], len: usize) -> Self {
        Self {
            prefix,
            pos: 0,
            len,
            inner,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.len {
            let remaining = self.len - self.pos;
            let to_copy = remaining.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Adapts an `h2::RecvStream` into an `http_body::Body` while releasing HTTP/2 flow-control
/// windows and forwarding client trailers.
struct H2RecvBody {
    stream: RecvStream,
    data_done: bool,
}

impl H2RecvBody {
    fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            data_done: false,
        }
    }
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            match self.stream.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.stream.flow_control().release_capacity(chunk.len());
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(ProxyError::H2(err))));
                }
                Poll::Ready(None) => {
                    self.data_done = true;
                }
            }
        }

        match self.stream.poll_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(ProxyError::H2(err)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.stream.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

async fn handle_h2_stream(
    proxy: SluiceProxy,
    listen_port: u16,
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let (mut parts, recv_stream) = req.into_parts();
    parts.version = Version::HTTP_2;
    let body: UpstreamBody = BoxBody::new(H2RecvBody::new(recv_stream));
    let boxed_req = Request::from_parts(parts, body);

    let resp = tokio::select! {
        biased;
        _ = poll_fn(|cx| respond.poll_reset(cx)) => {
            // Client reset the stream before upstream headers arrived; drop `handle_boxed_request`
            // immediately so `StreamGuard` releases cleanly without penalizing canary SLOs.
            return;
        }
        Ok(resp) = proxy.handle_boxed_request(boxed_req, listen_port) => resp,
    };

    let (mut res_parts, mut res_body) = resp.into_parts();
    res_parts.version = Version::HTTP_2;
    let end_of_stream = res_body.is_end_stream();
    let head = Response::from_parts(res_parts, ());

    let Ok(mut send) = respond.send_response(head, end_of_stream) else {
        return;
    };
    if end_of_stream {
        return;
    }

    let mut sent_eos = false;
    loop {
        let next_frame = tokio::select! {
            biased;
            _ = poll_fn(|cx| send.poll_reset(cx)) => {
                // Client reset/cancelled the stream mid-body; dropping `res_body` triggers
                // TrackedBody::drop with `cancelled = true` and releases StreamGuard.
                return;
            }
            frame = res_body.frame() => frame,
        };

        let Some(frame_res) = next_frame else {
            break;
        };

        match frame_res {
            Ok(frame) if frame.is_data() => {
                let mut data = frame.into_data().expect("checked is_data");
                let body_ended_after_frame = res_body.is_end_stream();
                while !data.is_empty() {
                    send.reserve_capacity(data.len());
                    let cap = poll_fn(|cx| {
                        if send.poll_reset(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        send.poll_capacity(cx)
                    })
                    .await;
                    match cap {
                        Some(Ok(0)) => continue,
                        Some(Ok(avail)) => {
                            let chunk = data.split_to(avail.min(data.len()));
                            let eos = data.is_empty() && body_ended_after_frame;
                            if send.send_data(chunk, eos).is_err() {
                                return;
                            }
                            if eos {
                                sent_eos = true;
                                break;
                            }
                        }
                        _ => return,
                    }
                }
                if sent_eos {
                    break;
                }
            }
            Ok(frame) if frame.is_trailers() => {
                let trailers = frame.into_trailers().expect("checked is_trailers");
                let _ = send.send_trailers(trailers);
                sent_eos = true;
            }
            Ok(_) => {}
            Err(_) => {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
                return;
            }
        }
    }

    if !sent_eos {
        let _ = send.send_data(Bytes::new(), true);
    }
}

async fn serve_h2_connection<IO>(
    io: IO,
    proxy: SluiceProxy,
    listen_port: u16,
    shutdown_rx: watch::Receiver<Option<DrainPolicy>>,
    drain_state: Arc<ServerDrainState>,
    h2_limits: H2ServerLimits,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _conn_guard = H2ConnGuard::acquire(&drain_state);
    let active_counter = Arc::clone(&drain_state.active_h2_streams);
    let proxy_for_streams = proxy.clone();
    match serve_h2_with_policy_watch(
        io,
        shutdown_rx,
        Some(active_counter),
        h2_limits,
        move |req, respond| {
            let proxy = proxy_for_streams.clone();
            async move { handle_h2_stream(proxy, listen_port, req, respond).await }
        },
    )
    .await
    {
        Ok((report, timed_out_streams)) => {
            if report.timed_out {
                drain_state.record_h2_timeout(timed_out_streams);
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "downstream HTTP/2 connection ended");
        }
    }
}

enum SniffOutcome {
    Empty,
    H2(PrefixedIo<TcpStream>),
    Http1(PrefixedIo<TcpStream>),
}

async fn sniff_h2c_preface(
    mut stream: TcpStream,
    mut shutdown_rx: watch::Receiver<Option<DrainPolicy>>,
) -> io::Result<SniffOutcome> {
    let mut buf = [0u8; 24];
    let mut len = 0usize;

    while len < H2_PREFACE.len() {
        if shutdown_rx.borrow().is_some() {
            return Ok(SniffOutcome::Empty);
        }
        let read_res = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || shutdown_rx.borrow().is_some() {
                    return Ok(SniffOutcome::Empty);
                }
                continue;
            }
            res = stream.read(&mut buf[len..]) => res,
        };
        let n = read_res?;
        if n == 0 {
            if len == 0 {
                return Ok(SniffOutcome::Empty);
            }
            return Ok(SniffOutcome::Http1(PrefixedIo::new(stream, buf, len)));
        }
        len += n;
        if buf[..len] != H2_PREFACE[..len] {
            return Ok(SniffOutcome::Http1(PrefixedIo::new(stream, buf, len)));
        }
    }

    Ok(SniffOutcome::H2(PrefixedIo::new(stream, buf, len)))
}

/// Spawns a plaintext HTTP/1.1 + HTTP/2 (`h2c` via RFC 9113 §6.8 two-step GOAWAY) + WebSocket
/// proxy listener using hardened default limits (`ProxyServerConfig::default()`).
pub async fn serve_tcp(
    listener: TcpListener,
    proxy: SluiceProxy,
) -> Result<ProxyServerHandle, ProxyError> {
    serve_tcp_with_config(listener, proxy, ProxyServerConfig::default()).await
}

/// Spawns a plaintext HTTP/1.1 + HTTP/2 (`h2c`) + WebSocket proxy listener with explicit
/// `ProxyServerConfig` concurrency limits and timeouts.
pub async fn serve_tcp_with_config(
    listener: TcpListener,
    proxy: SluiceProxy,
    config: ProxyServerConfig,
) -> Result<ProxyServerHandle, ProxyError> {
    let local_addr = listener.local_addr().map_err(ProxyError::Connect)?;
    let listen_port = local_addr.port();
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let (h2_shutdown_tx, h2_shutdown_rx) = watch::channel(None::<DrainPolicy>);
    let drain_state = ServerDrainState::new();
    let conn_semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let proxy_for_accept = proxy.clone();
    let drain_for_accept = Arc::clone(&drain_state);

    let accept_task = tokio::spawn(async move {
        let graceful = GracefulShutdown::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            if let Some(backoff) = accept_error_backoff(&err) {
                                tracing::warn!(
                                    error = %err,
                                    backoff_ms = backoff.as_millis() as u64,
                                    "TCP accept error; backing off before retrying"
                                );
                                tokio::select! {
                                    biased;
                                    _ = &mut stop_rx => break,
                                    _ = tokio::time::sleep(backoff) => {}
                                }
                            } else {
                                tracing::debug!(error = %err, "transient TCP accept error; continuing");
                            }
                            continue;
                        }
                    };
                    let Ok(conn_permit) = conn_semaphore.clone().try_acquire_owned() else {
                        tracing::debug!(
                            max_connections = config.max_connections,
                            "downstream TCP connection limit reached; rejecting connection"
                        );
                        drop(stream);
                        continue;
                    };
                    configure_accepted_tcp(&stream);
                    let proxy = proxy_for_accept.clone();
                    let watcher = graceful.watcher();
                    let h2_rx = h2_shutdown_rx.clone();
                    let drain = Arc::clone(&drain_for_accept);
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        let outcome = match tokio::time::timeout(
                            config.h2c_preface_timeout,
                            sniff_h2c_preface(stream, h2_rx.clone()),
                        )
                        .await
                        {
                            Ok(Ok(o)) => o,
                            Ok(Err(err)) => {
                                tracing::debug!(error = %err, "TCP preface sniff failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!("TCP preface sniff timed out");
                                return;
                            }
                        };
                        match outcome {
                            SniffOutcome::Empty => {}
                            SniffOutcome::H2(io) => {
                                serve_h2_connection(
                                    io,
                                    proxy,
                                    listen_port,
                                    h2_rx,
                                    drain,
                                    config.h2_limits,
                                )
                                .await;
                            }
                            SniffOutcome::Http1(io) => {
                                let service = service_fn(move |req| {
                                    let proxy = proxy.clone();
                                    async move { proxy.handle_request(req, listen_port).await }
                                });
                                let mut builder = auto::Builder::new(TokioExecutor::new());
                                builder
                                    .http1()
                                    .timer(TokioTimer::new())
                                    .header_read_timeout(config.http1_header_read_timeout)
                                    .max_headers(config.http1_max_headers)
                                    .preserve_header_case(true);
                                let builder = builder.http1_only();
                                let conn =
                                    builder.serve_connection_with_upgrades(TokioIo::new(io), service);
                                if let Err(err) = watcher.watch(conn).await {
                                    tracing::debug!(error = %err, "downstream HTTP/1.1 connection ended");
                                }
                            }
                        }
                    });
                }
            }
        }
        graceful
    });

    Ok(ProxyServerHandle {
        local_addr,
        stop_tx,
        h2_shutdown_tx,
        accept_task,
        proxy,
        drain_state,
    })
}

/// Spawns a TLS ALPN (`h2` via RFC 9113 §6.8 two-step GOAWAY + `http/1.1`) + WebSocket listener
/// using hardened default limits (`ProxyServerConfig::default()`).
pub async fn serve_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    proxy: SluiceProxy,
) -> Result<ProxyServerHandle, ProxyError> {
    serve_tls_with_config(listener, acceptor, proxy, ProxyServerConfig::default()).await
}

/// Spawns a TLS ALPN (`h2` + `http/1.1`) + WebSocket listener with explicit `ProxyServerConfig`
/// concurrency limits and timeouts.
pub async fn serve_tls_with_config(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    proxy: SluiceProxy,
    config: ProxyServerConfig,
) -> Result<ProxyServerHandle, ProxyError> {
    let local_addr = listener.local_addr().map_err(ProxyError::Connect)?;
    let listen_port = local_addr.port();
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let (h2_shutdown_tx, h2_shutdown_rx) = watch::channel(None::<DrainPolicy>);
    let drain_state = ServerDrainState::new();
    let conn_semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let proxy_for_accept = proxy.clone();
    let drain_for_accept = Arc::clone(&drain_state);

    let accept_task = tokio::spawn(async move {
        let graceful = GracefulShutdown::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            if let Some(backoff) = accept_error_backoff(&err) {
                                tracing::warn!(
                                    error = %err,
                                    backoff_ms = backoff.as_millis() as u64,
                                    "TLS accept error; backing off before retrying"
                                );
                                tokio::select! {
                                    biased;
                                    _ = &mut stop_rx => break,
                                    _ = tokio::time::sleep(backoff) => {}
                                }
                            } else {
                                tracing::debug!(error = %err, "transient TLS accept error; continuing");
                            }
                            continue;
                        }
                    };
                    let Ok(conn_permit) = conn_semaphore.clone().try_acquire_owned() else {
                        tracing::debug!(
                            max_connections = config.max_connections,
                            "downstream TLS connection limit reached; rejecting connection"
                        );
                        drop(stream);
                        continue;
                    };
                    configure_accepted_tcp(&stream);
                    let acceptor = acceptor.clone();
                    let proxy = proxy_for_accept.clone();
                    let watcher = graceful.watcher();
                    let h2_rx = h2_shutdown_rx.clone();
                    let drain = Arc::clone(&drain_for_accept);
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        let tls_stream = match tokio::time::timeout(
                            config.tls_handshake_timeout,
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(err)) => {
                                tracing::debug!(error = %err, "TLS handshake failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!("TLS handshake timed out");
                                return;
                            }
                        };
                        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]);
                        if is_h2 {
                            serve_h2_connection(
                                tls_stream,
                                proxy,
                                listen_port,
                                h2_rx,
                                drain,
                                config.h2_limits,
                            )
                            .await;
                        } else {
                            let io = TokioIo::new(tls_stream);
                            let service = service_fn(move |req| {
                                let proxy = proxy.clone();
                                async move { proxy.handle_request(req, listen_port).await }
                            });
                            let mut builder = auto::Builder::new(TokioExecutor::new());
                            builder
                                .http1()
                                .timer(TokioTimer::new())
                                .header_read_timeout(config.http1_header_read_timeout)
                                .max_headers(config.http1_max_headers)
                                .preserve_header_case(true);
                            let builder = builder.http1_only();
                            let conn = builder.serve_connection_with_upgrades(io, service);
                            if let Err(err) = watcher.watch(conn).await {
                                tracing::debug!(error = %err, "downstream TLS HTTP/1.1 connection ended");
                            }
                        }
                    });
                }
            }
        }
        graceful
    });

    Ok(ProxyServerHandle {
        local_addr,
        stop_tx,
        h2_shutdown_tx,
        accept_task,
        proxy,
        drain_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_error_backoff_classifies_transient_and_exhaustion_errors() {
        assert_eq!(
            accept_error_backoff(&io::Error::new(io::ErrorKind::ConnectionAborted, "aborted")),
            None
        );
        assert_eq!(
            accept_error_backoff(&io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
            None
        );
        assert_eq!(
            accept_error_backoff(&io::Error::new(io::ErrorKind::Interrupted, "eintr")),
            None
        );
        assert_eq!(
            accept_error_backoff(&io::Error::other("EMFILE too many open files")),
            Some(ACCEPT_ERROR_BACKOFF)
        );
    }
}
