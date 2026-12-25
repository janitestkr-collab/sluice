use std::future::Future;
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
use tokio::sync::{Notify, watch};

use crate::error::ProxyError;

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

    let (res, _timed_out_streams) = serve_h2_with_policy_watch(io, policy_rx, None, handler).await?;
    forwarder.abort();
    Ok(res)
}

/// Internal entry point wired into `server.rs` allowing `ProxyServerHandle::shutdown(policy)`
/// to supply the `DrainPolicy` dynamically at shutdown time while tracking live H2 stream counts.
pub(crate) async fn serve_h2_with_policy_watch<IO, F, Fut>(
    io: IO,
    mut shutdown_rx: watch::Receiver<Option<DrainPolicy>>,
    global_active: Option<Arc<AtomicUsize>>,
    handler: F,
) -> Result<(H2DrainReport, usize), ProxyError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut conn = h2::server::Builder::new()
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(4 * 1024 * 1024)
        .handshake::<IO, Bytes>(io)
        .await?;

    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    let done_notify = Arc::new(Notify::new());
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
                    Some(Ok((req, respond))) => {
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
