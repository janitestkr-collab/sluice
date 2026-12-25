use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use sluice_proto::VirtaxClient;
use sluice_proto::pb::virtax::control::inside::{
    Chunk, Port, TunnelRequest, TunnelStart, tunnel_request, tunnel_start,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio_stream::wrappers::ReceiverStream;

use crate::drain::BackendEndpoint;
use crate::error::ProxyError;

/// Marker trait for bidirectional async byte streams returned by a `BackendConnector`.
pub trait BackendIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> BackendIo for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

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

/// Virtax `Inside.Tunnel` implementation of `InsideTunnelDialer`.
#[derive(Clone)]
pub struct VirtaxInsideTunnelDialer {
    client: VirtaxClient,
}

impl VirtaxInsideTunnelDialer {
    pub fn new(client: VirtaxClient) -> Self {
        Self { client }
    }
}

impl InsideTunnelDialer for VirtaxInsideTunnelDialer {
    fn open_tunnel<'a>(&'a self, machine_id: &'a str, port: u16) -> ConnectFuture<'a> {
        let client = self.client.clone();
        let machine = machine_id.to_owned();
        Box::pin(async move {
            let (client_io, bridge_io) = tokio::io::duplex(64 * 1024);
            let (tx, rx) = tokio::sync::mpsc::channel::<TunnelRequest>(32);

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
            let mut inbound = inside
                .tunnel(ReceiverStream::new(rx))
                .await
                .map_err(|status| ProxyError::Tunnel(status.to_string()))?
                .into_inner();

            let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_io);

            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match bridge_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let req = TunnelRequest {
                                request: Some(tunnel_request::Request::Chunk(Chunk {
                                    bytes: buf[..n].to_vec(),
                                })),
                            };
                            if tx.send(req).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Ok(Some(chunk)) = inbound.message().await {
                    if !chunk.bytes.is_empty() && bridge_write.write_all(&chunk.bytes).await.is_err()
                    {
                        break;
                    }
                }
                let _ = bridge_write.shutdown().await;
            });

            Ok(Box::pin(client_io) as BoxedIo)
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
                            dialer.open_tunnel(&ep.machine_id, ep.addr.port()).await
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
                    dialer.open_tunnel(&ep.machine_id, ep.addr.port()).await
                }
            }
        })
    }
}
