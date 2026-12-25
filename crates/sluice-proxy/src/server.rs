use std::net::SocketAddr;
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use sluice_proto::DrainPolicy;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::error::ProxyError;
use crate::proxy::SluiceProxy;

/// Running listener handle supporting graceful RFC 9113 §6.8 GOAWAY and HTTP/1.1 drain.
pub struct ProxyServerHandle {
    local_addr: SocketAddr,
    stop_tx: oneshot::Sender<()>,
    accept_task: tokio::task::JoinHandle<GracefulShutdown>,
}

impl ProxyServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting new TCP connections, triggers graceful RFC 9113 §6.8 two-step `GOAWAY`
    /// on all HTTP/2 connections and `Connection: close` on HTTP/1.1 connections, and waits
    /// up to `policy.drain_timeout_ms` for active streams to complete.
    pub async fn shutdown(self, policy: DrainPolicy) -> Result<(), ProxyError> {
        let _ = self.stop_tx.send(());
        let graceful = self
            .accept_task
            .await
            .map_err(|err| ProxyError::Internal(format!("accept loop join failed: {err}")))?;

        let timeout = Duration::from_millis(policy.drain_timeout_ms);
        tokio::time::timeout(timeout, graceful.shutdown())
            .await
            .map_err(|_| ProxyError::DrainTimedOut {
                remaining_in_flight: 1,
                remaining_ws: 0,
            })?;
        Ok(())
    }
}

fn auto_builder() -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().preserve_header_case(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .keep_alive_timeout(Duration::from_secs(20))
        .initial_stream_window_size(Some(2 * 1024 * 1024))
        .initial_connection_window_size(Some(4 * 1024 * 1024));
    builder
}

/// Spawns a plaintext HTTP/1.1 + HTTP/2 (`h2c`) + WebSocket proxy listener.
pub async fn serve_tcp(
    listener: TcpListener,
    proxy: SluiceProxy,
) -> Result<ProxyServerHandle, ProxyError> {
    let local_addr = listener.local_addr().map_err(ProxyError::Connect)?;
    let listen_port = local_addr.port();
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let accept_task = tokio::spawn(async move {
        let graceful = GracefulShutdown::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let proxy = proxy.clone();
                    let watcher = graceful.watcher();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req| {
                            let proxy = proxy.clone();
                            async move { proxy.handle_request(req, listen_port).await }
                        });
                        let builder = auto_builder();
                        let conn = builder.serve_connection_with_upgrades(io, service);
                        if let Err(err) = watcher.watch(conn).await {
                            tracing::debug!(error = %err, "downstream TCP connection ended");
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
        accept_task,
    })
}

/// Spawns a TLS ALPN (`h2` + `http/1.1`) + WebSocket proxy listener.
pub async fn serve_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    proxy: SluiceProxy,
) -> Result<ProxyServerHandle, ProxyError> {
    let local_addr = listener.local_addr().map_err(ProxyError::Connect)?;
    let listen_port = local_addr.port();
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let accept_task = tokio::spawn(async move {
        let graceful = GracefulShutdown::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let proxy = proxy.clone();
                    let watcher = graceful.watcher();
                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::debug!(error = %err, "TLS handshake failed");
                                return;
                            }
                        };
                        let io = TokioIo::new(tls_stream);
                        let service = service_fn(move |req| {
                            let proxy = proxy.clone();
                            async move { proxy.handle_request(req, listen_port).await }
                        });
                        let builder = auto_builder();
                        let conn = builder.serve_connection_with_upgrades(io, service);
                        if let Err(err) = watcher.watch(conn).await {
                            tracing::debug!(error = %err, "downstream TLS connection ended");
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
        accept_task,
    })
}
