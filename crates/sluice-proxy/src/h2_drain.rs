use std::any::Any;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::poll_fn;
use h2::RecvStream;
use h2::server::SendResponse;
use http::Request;
use sluice_proto::DrainPolicy;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, Semaphore, watch};

use crate::error::ProxyError;

/// Default maximum concurrent HTTP/2 streams per downstream connection.
pub const DEFAULT_H2_MAX_CONCURRENT_STREAMS: u32 = 256;
/// Default maximum uncompressed HTTP/2 header list size (64 KiB).
pub const DEFAULT_H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Default maximum HTTP/2 frame payload size (16 KiB).
pub const DEFAULT_H2_MAX_FRAME_SIZE: u32 = 16_384;
/// Default maximum concurrent locally reset HTTP/2 streams tracked per connection.
pub const DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS: usize = 64;
/// Default duration to retain locally reset stream state.
pub const DEFAULT_H2_RESET_STREAM_DURATION: Duration = Duration::from_secs(10);
/// Default maximum remotely reset streams queued pending accept (CVE-2023-44487 defense).
pub const DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
/// Default timeout for completing the HTTP/2 connection handshake.
pub const DEFAULT_H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-stream HTTP/2 initial flow-control window size (1 MiB).
pub const DEFAULT_H2_INITIAL_WINDOW_SIZE: u32 = 1024 * 1024;
/// Default connection-level HTTP/2 initial flow-control window size (4 MiB).
pub const DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
/// Default per-stream HTTP/2 maximum send buffer size (512 KiB).
pub const DEFAULT_H2_MAX_SEND_BUFFER_SIZE: usize = 512 * 1024;

/// Hardened per-connection HTTP/2 server limits applied to `h2::server::Builder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2ServerLimits {
    pub max_concurrent_streams: u32,
    pub max_header_list_size: u32,
    pub max_frame_size: u32,
    pub max_concurrent_reset_streams: usize,
    pub reset_stream_duration: Duration,
    pub max_pending_accept_reset_streams: usize,
    pub handshake_timeout: Duration,
    pub initial_window_size: u32,
    pub initial_connection_window_size: u32,
    pub max_send_buffer_size: usize,
}

impl Default for H2ServerLimits {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_H2_MAX_CONCURRENT_STREAMS,
            max_header_list_size: DEFAULT_H2_MAX_HEADER_LIST_SIZE,
            max_frame_size: DEFAULT_H2_MAX_FRAME_SIZE,
            max_concurrent_reset_streams: DEFAULT_H2_MAX_CONCURRENT_RESET_STREAMS,
            reset_stream_duration: DEFAULT_H2_RESET_STREAM_DURATION,
            max_pending_accept_reset_streams: DEFAULT_H2_MAX_PENDING_ACCEPT_RESET_STREAMS,
            handshake_timeout: DEFAULT_H2_HANDSHAKE_TIMEOUT,
            initial_window_size: DEFAULT_H2_INITIAL_WINDOW_SIZE,
            initial_connection_window_size: DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE,
            max_send_buffer_size: DEFAULT_H2_MAX_SEND_BUFFER_SIZE,
        }
    }
}

/// Summary returned after an HTTP/2 connection finishes RFC 9113 §6.8 two-step GOAWAY draining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2DrainReport {
    pub accepted_streams: usize,
    pub graceful_triggered: bool,
    pub timed_out: bool,
}

struct ActiveStreamGuard {
    active: Arc<AtomicUsize>,
    global_active: Option<Arc<AtomicUsize>>,
    done_notify: Arc<Notify>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        if let Some(ref global) = self.global_active {
            global.fetch_sub(1, Ordering::SeqCst);
        }
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.done_notify.notify_waiters();
        }
    }
}

/// Serves an HTTP/2 connection with explicit RFC 9113 §6.8 two-step `GOAWAY` draining.
///
/// When `shutdown_rx` becomes `true`, Phase 1 emits `GOAWAY(2^31 - 1, NO_ERROR)` + `PING`
/// (`h2::server::Connection::graceful_shutdown`), continues accepting any in-flight streams
/// during the 1-RTT / `h2_goaway_grace_ms` grace window until Phase 2 `GOAWAY(last_stream_id)`
/// settles, and drains active streams up to `drain_timeout_ms`.
pub async fn serve_h2_with_two_step_goaway<IO, F, Fut>(
    io: IO,
    policy: DrainPolicy,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> Result<H2DrainReport, ProxyError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let initial = if *shutdown_rx.borrow() {
        Some(policy)
    } else {
        None
    };
    let (policy_tx, policy_rx) = watch::channel(initial);
    let forwarder = tokio::spawn(async move {
        if initial.is_some() {
            return;
        }
        while shutdown_rx.changed().await.is_ok() {
            if *shutdown_rx.borrow() {
                let _ = policy_tx.send(Some(policy));
                break;
            }
        }
    });

    let (res, _timed_out_streams) =
        serve_h2_with_policy_watch(io, policy_rx, None, H2ServerLimits::default(), handler).await?;
    forwarder.abort();
    Ok(res)
}

/// Internal entry point wired into `server.rs` allowing `ProxyServerHandle::shutdown(policy)`
/// to supply the `DrainPolicy` dynamically at shutdown time while tracking live H2 stream counts.
pub(crate) async fn serve_h2_with_policy_watch<IO, F, Fut>(
    io: IO,
    mut shutdown_rx: watch::Receiver<Option<DrainPolicy>>,
    global_active: Option<Arc<AtomicUsize>>,
    limits: H2ServerLimits,
    handler: F,
) -> Result<(H2DrainReport, usize), ProxyError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if let Some(tcp) = (&io as &dyn Any).downcast_ref::<tokio::net::TcpStream>() {
        let _ = tcp.set_nodelay(true);
    }

    let max_streams = limits.max_concurrent_streams.max(1);
    let max_frame_size = limits.max_frame_size.clamp(16_384, 16_777_215);
    let initial_window_size = limits.initial_window_size.clamp(65_535, 16 * 1024 * 1024);
    let initial_connection_window_size = limits
        .initial_connection_window_size
        .clamp(initial_window_size, 32 * 1024 * 1024);
    let max_send_buffer_size = limits.max_send_buffer_size.clamp(16_384, 4 * 1024 * 1024);
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(initial_window_size)
        .initial_connection_window_size(initial_connection_window_size)
        .max_send_buffer_size(max_send_buffer_size)
        .max_concurrent_streams(max_streams)
        .max_header_list_size(limits.max_header_list_size)
        .max_frame_size(max_frame_size)
        .max_concurrent_reset_streams(limits.max_concurrent_reset_streams)
        .reset_stream_duration(limits.reset_stream_duration)
        .max_pending_accept_reset_streams(limits.max_pending_accept_reset_streams)
        .max_local_error_reset_streams(Some(limits.max_concurrent_reset_streams.max(64)));

    let mut conn = tokio::time::timeout(
        limits.handshake_timeout,
        builder.handshake::<IO, Bytes>(io),
    )
    .await
    .map_err(|_| {
        ProxyError::Connect(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP/2 handshake timed out",
        ))
    })??;

    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    let done_notify = Arc::new(Notify::new());
    let stream_semaphore = Arc::new(Semaphore::new(max_streams as usize));
    let mut accepted_streams = 0usize;
    let mut graceful_triggered = false;
    let mut timed_out = false;
    let mut timed_out_streams = 0usize;
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut active_policy = DrainPolicy::default();

    if let Some(policy) = *shutdown_rx.borrow() {
        graceful_triggered = true;
        active_policy = policy;
        conn.graceful_shutdown();
        let total = Duration::from_millis(policy.drain_timeout_ms)
            .max(Duration::from_millis(policy.h2_goaway_grace_ms));
        drain_deadline = Some(tokio::time::Instant::now() + total);
    }

    loop {
        tokio::select! {
            biased;
            next = conn.accept() => {
                match next {
                    Some(Ok((req, mut respond))) => {
                        let Ok(stream_permit) = stream_semaphore.clone().try_acquire_owned() else {
                            respond.send_reset(h2::Reason::REFUSED_STREAM);
                            continue;
                        };
                        accepted_streams += 1;
                        active.fetch_add(1, Ordering::SeqCst);
                        if let Some(ref global) = global_active {
                            global.fetch_add(1, Ordering::SeqCst);
                        }
                        let h = Arc::clone(&handler);
                        let guard = ActiveStreamGuard {
                            active: Arc::clone(&active),
                            global_active: global_active.clone(),
                            done_notify: Arc::clone(&done_notify),
                        };
                        tokio::spawn(async move {
                            let _stream_permit = stream_permit;
                            let _guard = guard;
                            h(req, respond).await;
                        });
                    }
                    Some(Err(err)) => return Err(ProxyError::H2(err)),
                    None => break,
                }
            }
            changed = shutdown_rx.changed(), if !graceful_triggered => {
                let maybe_policy = if changed.is_err() {
                    Some(DrainPolicy::default())
                } else {
                    *shutdown_rx.borrow()
                };
                if let Some(policy) = maybe_policy {
                    graceful_triggered = true;
                    active_policy = policy;
                    conn.graceful_shutdown();
                    let total = Duration::from_millis(policy.drain_timeout_ms)
                        .max(Duration::from_millis(policy.h2_goaway_grace_ms));
                    drain_deadline = Some(tokio::time::Instant::now() + total);
                }
            }
            _ = async {
                if let Some(deadline) = drain_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if graceful_triggered => {
                timed_out = true;
                timed_out_streams = active.load(Ordering::SeqCst);
                conn.abrupt_shutdown(h2::Reason::NO_ERROR);
                let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
                break;
            }
        }
    }

    // Ensure spawned handlers finish releasing their local guards before returning.
    if !timed_out {
        let wait_limit = Duration::from_millis(active_policy.drain_timeout_ms.max(100));
        let _ = tokio::time::timeout(wait_limit, async {
            loop {
                let notified = done_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if active.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await;
    }

    Ok((
        H2DrainReport {
            accepted_streams,
            graceful_triggered,
            timed_out,
        },
        timed_out_streams,
    ))
}
