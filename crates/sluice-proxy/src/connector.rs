use std::any::Any;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use sluice_proto::VirtaxClient;
use sluice_proto::pb::virtax::control::inside::{
    Chunk, Port, TunnelRequest, TunnelStart, tunnel_request, tunnel_start,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpSocket;
use tokio::sync::oneshot;
use tokio_stream::wrappers::ReceiverStream;

use crate::drain::BackendEndpoint;
use crate::error::ProxyError;

pub const DEFAULT_INSIDE_TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Marker trait for bidirectional async byte streams returned by a `BackendConnector`.
pub trait BackendIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn as_any(&self) -> &dyn Any;
}

impl<T> BackendIo for T
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Enables `TCP_NODELAY` whenever a boxed upstream I/O stream is backed by a `tokio::net::TcpStream`.
pub fn ensure_tcp_nodelay(io: &BoxedIo) {
    let inner: &dyn BackendIo = &**io;
    if let Some(tcp) = inner.as_any().downcast_ref::<tokio::net::TcpStream>() {
        let _ = tcp.set_nodelay(true);
    }
}

pub type BoxedIo = Pin<Box<dyn BackendIo>>;
pub type ConnectFuture<'a> = Pin<Box<dyn Future<Output = Result<BoxedIo, ProxyError>> + Send + 'a>>;

/// Pluggable upstream transport connector.
pub trait BackendConnector: Send + Sync + 'static {
    fn connect<'a>(&'a self, endpoint: &'a BackendEndpoint) -> ConnectFuture<'a>;
}

/// Pluggable hook for tunneling into an isolated VM (for example over Virtax `Inside.Tunnel`).
pub trait InsideTunnelDialer: Send + Sync + 'static {
    fn open_tunnel<'a>(&'a self, machine_id: &'a str, port: u16) -> ConnectFuture<'a>;
}

/// Configuration for direct overlay TCP connections and HTTP/2 keepalive pings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectOverlayConfig {
    pub source_ip: Option<IpAddr>,
    pub connect_timeout: Duration,
    pub tcp_nodelay: bool,
    pub h2_keepalive_interval: Duration,
    pub h2_keepalive_timeout: Duration,
    pub h2_keepalive_while_idle: bool,
}

impl Default for DirectOverlayConfig {
    fn default() -> Self {
        Self {
            source_ip: None,
            connect_timeout: Duration::from_secs(5),
            tcp_nodelay: true,
            h2_keepalive_interval: Duration::from_secs(10),
            h2_keepalive_timeout: Duration::from_secs(20),
            h2_keepalive_while_idle: true,
        }
    }
}

/// Direct TCP overlay connector with optional explicit `TcpSocket::bind(source_ip)`.
#[derive(Debug, Clone)]
pub struct DirectOverlayConnector {
    config: DirectOverlayConfig,
}

impl DirectOverlayConnector {
    pub fn new(config: DirectOverlayConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &DirectOverlayConfig {
        &self.config
    }
}

impl Default for DirectOverlayConnector {
    fn default() -> Self {
        Self::new(DirectOverlayConfig::default())
    }
}

impl BackendConnector for DirectOverlayConnector {
    fn connect<'a>(&'a self, endpoint: &'a BackendEndpoint) -> ConnectFuture<'a> {
        let addr = endpoint.addr;
        let cfg = self.config.clone();
        Box::pin(async move {
            let socket = match addr {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            }
            .map_err(ProxyError::Connect)?;

            if let Some(src_ip) = cfg.source_ip {
                let family_matches = matches!(
                    (addr, src_ip),
                    (SocketAddr::V4(_), IpAddr::V4(_)) | (SocketAddr::V6(_), IpAddr::V6(_))
                );
                if family_matches {
                    socket
                        .bind(SocketAddr::new(src_ip, 0))
                        .map_err(ProxyError::Connect)?;
                }
            }

            let stream = tokio::time::timeout(cfg.connect_timeout, socket.connect(addr))
                .await
                .map_err(|_| {
                    ProxyError::Connect(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream TCP connect timed out",
                    ))
                })?
                .map_err(ProxyError::Connect)?;

            if cfg.tcp_nodelay {
                let _ = stream.set_nodelay(true);
            }

            Ok(Box::pin(stream) as BoxedIo)
        })
    }
}

/// Duplex stream wrapper that notifies the tunnel bridge immediately when dropped so
/// half-open background tasks are reciprocally aborted with zero task leaks.
struct TunnelStream {
    inner: DuplexStream,
    _on_drop: oneshot::Sender<()>,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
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

/// Virtax `Inside.Tunnel` implementation of `InsideTunnelDialer` with connect timeout
/// and reciprocal task cancellation on half-open or closed tunnels.
#[derive(Clone)]
pub struct VirtaxInsideTunnelDialer {
    client: VirtaxClient,
    connect_timeout: Duration,
}

impl VirtaxInsideTunnelDialer {
    pub fn new(client: VirtaxClient) -> Self {
        Self {
            client,
            connect_timeout: DEFAULT_INSIDE_TUNNEL_CONNECT_TIMEOUT,
        }
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }
}

impl InsideTunnelDialer for VirtaxInsideTunnelDialer {
    fn open_tunnel<'a>(&'a self, machine_id: &'a str, port: u16) -> ConnectFuture<'a> {
        let client = self.client.clone();
        let machine = machine_id.to_owned();
        let connect_timeout = self.connect_timeout;
        Box::pin(async move {
            let (client_io, bridge_io) = tokio::io::duplex(128 * 1024);
            let (tx, rx) = tokio::sync::mpsc::channel::<TunnelRequest>(64);

            let start_req = TunnelRequest {
                request: Some(tunnel_request::Request::Start(TunnelStart {
                    machine,
                    to: Some(tunnel_start::To::Port(Port {
                        port: u32::from(port),
                        address: None,
                    })),
                })),
            };
            tx.send(start_req)
                .await
                .map_err(|_| ProxyError::Tunnel("failed to enqueue TunnelStart".to_owned()))?;

            let mut inside = client.inside();
            let mut inbound = tokio::time::timeout(
                connect_timeout,
                inside.tunnel(ReceiverStream::new(rx)),
            )
            .await
            .map_err(|_| {
                ProxyError::Tunnel(format!(
                    "Inside.Tunnel connect timed out after {}ms",
                    connect_timeout.as_millis()
                ))
            })?
            .map_err(|status| ProxyError::Tunnel(status.to_string()))?
            .into_inner();

            let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_io);
            let (drop_tx, mut drop_rx) = oneshot::channel::<()>();

            let mut up_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match bridge_read.read(&mut buf).await {
                        Ok(0) => return Ok(()),
                        Err(err) => return Err(err),
                        Ok(n) => {
                            let req = TunnelRequest {
                                request: Some(tunnel_request::Request::Chunk(Chunk {
                                    bytes: buf[..n].to_vec(),
                                })),
                            };
                            if tx.send(req).await.is_err() {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "tunnel upstream closed",
                                ));
                            }
                        }
                    }
                }
            });

            let mut down_task = tokio::spawn(async move {
                while let Ok(Some(chunk)) = inbound.message().await {
                    if !chunk.bytes.is_empty() && bridge_write.write_all(&chunk.bytes).await.is_err()
                    {
                        break;
                    }
                }
                let _ = bridge_write.shutdown().await;
            });

            // Reciprocal abort supervisor:
            // - Local caller dropping `TunnelStream` immediately aborts both bridge halves.
            // - Remote stream closing/erroring (`down_task`) immediately aborts `up_task`.
            // - Local read/send error immediately aborts `down_task`.
            // - Clean local half-close (`Ok(0)`) closes `tx` while allowing remote response
            //   to finish until either `down_task` exits or local drops `TunnelStream`.
            tokio::spawn(async move {
                let mut up_finished = false;
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut drop_rx => {
                            up_task.abort();
                            down_task.abort();
                            break;
                        }
                        _ = &mut down_task => {
                            up_task.abort();
                            break;
                        }
                        up_res = &mut up_task, if !up_finished => {
                            up_finished = true;
                            let clean_half_close = matches!(up_res, Ok(Ok(())));
                            if !clean_half_close {
                                down_task.abort();
                                break;
                            }
                        }
                    }
                }
            });

            Ok(Box::pin(TunnelStream {
                inner: client_io,
                _on_drop: drop_tx,
            }) as BoxedIo)
        })
    }
}

/// Dispatches upstream dials across `DirectOverlay` and `InsideTunnel` with optional failover.
pub struct CompositeConnector {
    direct: DirectOverlayConnector,
    tunnel: Option<Arc<dyn InsideTunnelDialer>>,
    fallback_to_tunnel: bool,
}

impl CompositeConnector {
    pub fn new(
        direct: DirectOverlayConnector,
        tunnel: Option<Arc<dyn InsideTunnelDialer>>,
        fallback_to_tunnel: bool,
    ) -> Self {
        Self {
            direct,
            tunnel,
            fallback_to_tunnel,
        }
    }

    pub fn direct_config(&self) -> &DirectOverlayConfig {
        &self.direct.config
    }
}

impl BackendConnector for CompositeConnector {
    fn connect<'a>(&'a self, endpoint: &'a BackendEndpoint) -> ConnectFuture<'a> {
        let ep = endpoint.clone();
        let direct = self.direct.clone();
        let tunnel = self.tunnel.clone();
        let fallback = self.fallback_to_tunnel;

        Box::pin(async move {
            match ep.transport {
                sluice_proto::TransportMode::DirectOverlay => match direct.connect(&ep).await {
                    Ok(io) => Ok(io),
                    Err(err) if fallback => {
                        if let Some(dialer) = tunnel {
                            tracing::debug!(
                                machine_id = %ep.machine_id,
                                error = %err,
                                "direct overlay failed; falling back to inside tunnel"
                            );
                            let io = dialer.open_tunnel(&ep.machine_id, ep.addr.port()).await?;
                            ensure_tcp_nodelay(&io);
                            Ok(io)
                        } else {
                            Err(err)
                        }
                    }
                    Err(err) => Err(err),
                },
                sluice_proto::TransportMode::InsideTunnel => {
                    let Some(dialer) = tunnel else {
                        return Err(ProxyError::Tunnel(
                            "no InsideTunnelDialer configured".to_owned(),
                        ));
                    };
                    let io = dialer.open_tunnel(&ep.machine_id, ep.addr.port()).await?;
                    ensure_tcp_nodelay(&io);
                    Ok(io)
                }
            }
        })
    }
}
