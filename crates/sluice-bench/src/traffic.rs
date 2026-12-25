#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sluice_demo_app::pb::echo::EchoMessage;
use sluice_demo_app::pb::echo::echo_client::EchoClient;
use sluice_demo_app::websocket_accept_key;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, mpsc, watch};
use tokio::task::AbortHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::BenchError;

#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub latency_ms: f64,
}

pub async fn http1_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<HttpResponseData, BenchError> {
    let started = Instant::now();
    let fut = async move {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| BenchError::Traffic {
                context: format!("http1 connect {addr}"),
                detail: e.to_string(),
            })?;
        let _ = stream.set_nodelay(true);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| BenchError::Traffic {
                context: format!("http1 handshake {addr}"),
                detail: e.to_string(),
            })?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, addr.to_string())
            .header(http::header::CONNECTION, "close");
        if body.is_some() {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| BenchError::Traffic {
                context: "build http1 request".to_owned(),
                detail: e.to_string(),
            })?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| BenchError::Traffic {
                context: format!("http1 send {path}"),
                detail: e.to_string(),
            })?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| BenchError::Traffic {
                context: format!("http1 body {path}"),
                detail: e.to_string(),
            })?
            .to_bytes();
        conn_task.abort();

        Ok(HttpResponseData {
            status,
            headers,
            body: bytes,
            latency_ms: started.elapsed().as_secs_f64() * 1_000.0,
        })
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| BenchError::Timeout(format!("http1 {path} on {addr}")))?
}

pub async fn wait_http_health(addr: SocketAddr, timeout: Duration) -> Result<f64, BenchError> {
    let started = Instant::now();
    let deadline = started + timeout;
    loop {
        if let Ok(resp) = http1_request(
            addr,
            Method::GET,
            "/health",
            None,
            Duration::from_millis(750),
        )
        .await
            && resp.status == StatusCode::OK
        {
            return Ok(started.elapsed().as_secs_f64() * 1_000.0);
        }
        if Instant::now() >= deadline {
            return Err(BenchError::Timeout(format!(
                "GET http://{addr}/health 200 OK"
            )));
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

pub async fn set_demo_fault_rate(
    addr: SocketAddr,
    enabled: bool,
    rate: f64,
) -> Result<serde_json::Value, BenchError> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "enabled": enabled,
        "rate": rate,
    }))
    .map_err(|e| BenchError::Json {
        context: "serialize fault toggle".to_owned(),
        source: e,
    })?;
    let resp = http1_request(
        addr,
        Method::POST,
        "/admin/fault",
        Some(payload),
        Duration::from_secs(3),
    )
    .await?;
    if resp.status != StatusCode::OK {
        return Err(BenchError::Traffic {
            context: "set demo fault rate".to_owned(),
            detail: format!("unexpected HTTP {}", resp.status),
        });
    }
    serde_json::from_slice(&resp.body).map_err(|e| BenchError::Json {
        context: "parse fault toggle response".to_owned(),
        source: e,
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrpcBidiMetrics {
    pub frames_sent: u64,
    pub frames_echoed: u64,
    pub resets: u64,
    pub completed_cleanly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Opens a persistent `h2c` gRPC `sluice.echo.Echo/BidiEcho` bidirectional stream and exchanges
/// sequenced frames until `stop` becomes `true`, verifying zero stream resets and clean close.
pub async fn run_grpc_bidi_stream(
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    frame_interval: Duration,
    max_frames: u64,
) -> GrpcBidiMetrics {
    let endpoint_uri = format!("http://{addr}");
    let endpoint = match tonic::transport::Endpoint::from_shared(endpoint_uri) {
        Ok(ep) => ep
            .connect_timeout(Duration::from_secs(5))
            .http2_keep_alive_interval(Duration::from_secs(5))
            .keep_alive_timeout(Duration::from_secs(10)),
        Err(err) => {
            return GrpcBidiMetrics {
                resets: 1,
                last_error: Some(format!("invalid endpoint: {err}")),
                ..Default::default()
            };
        }
    };

    let channel = match endpoint.connect().await {
        Ok(ch) => ch,
        Err(err) => {
            return GrpcBidiMetrics {
                resets: 1,
                last_error: Some(format!("h2c connect failed: {err}")),
                ..Default::default()
            };
        }
    };

    let mut client = EchoClient::new(channel);
    let (tx, rx) = mpsc::channel::<EchoMessage>(32);

    let sent_counter = Arc::new(AtomicU64::new(0));
    let sent_writer = Arc::clone(&sent_counter);
    let stop_writer = Arc::clone(&stop);

    let writer = tokio::spawn(async move {
        let mut seq = 1u64;
        while !stop_writer.load(Ordering::Acquire) && seq <= max_frames {
            let msg = EchoMessage {
                seq,
                payload: format!("grpc-bidi-{seq}"),
                delay_ms: 0,
            };
            if tx.send(msg).await.is_err() {
                break;
            }
            sent_writer.store(seq, Ordering::Release);
            seq += 1;
            tokio::time::sleep(frame_interval).await;
        }
    });

    let mut inbound = match client.bidi_echo(ReceiverStream::new(rx)).await {
        Ok(resp) => resp.into_inner(),
        Err(status) => {
            writer.abort();
            return GrpcBidiMetrics {
                frames_sent: sent_counter.load(Ordering::Acquire),
                resets: 1,
                last_error: Some(format!("BidiEcho start failed: {status}")),
                ..Default::default()
            };
        }
    };

    let mut echoed = 0u64;
    let mut expected_seq = 1u64;
    let mut last_error: Option<String> = None;
    let mut resets = 0u64;

    loop {
        match tokio::time::timeout(Duration::from_secs(8), inbound.message()).await {
            Ok(Ok(Some(msg))) => {
                if msg.seq != expected_seq {
                    resets += 1;
                    last_error = Some(format!(
                        "gRPC sequence mismatch: expected {expected_seq}, got {}",
                        msg.seq
                    ));
                    break;
                }
                echoed += 1;
                expected_seq += 1;
            }
            Ok(Ok(None)) => break,
            Ok(Err(status)) => {
                resets += 1;
                last_error = Some(format!("gRPC stream error: {status}"));
                break;
            }
            Err(_) => {
                resets += 1;
                last_error = Some("gRPC stream frame read timed out".to_owned());
                break;
            }
        }
    }

    let _ = writer.await;
    let frames_sent = sent_counter.load(Ordering::Acquire);
    let stopped_before_first_frame =
        resets == 0 && frames_sent == 0 && echoed == 0 && stop.load(Ordering::Acquire);
    let completed_cleanly =
        (resets == 0 && echoed == frames_sent && frames_sent > 0) || stopped_before_first_frame;
    if !completed_cleanly && resets == 0 {
        resets = 1;
        last_error = Some(format!(
            "incomplete gRPC echo: sent={frames_sent}, echoed={echoed}"
        ));
    }

    GrpcBidiMetrics {
        frames_sent,
        frames_echoed: echoed,
        resets,
        completed_cleanly,
        last_error,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WsStreamMetrics {
    pub frames_sent: u64,
    pub frames_echoed: u64,
    pub drops: u64,
    pub completed_cleanly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

fn encode_masked_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    frame
}

async fn read_unmasked_ws_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 2];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("read ws header: {e}"))?;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    if masked {
        return Err("server WS frame must not be masked".to_owned());
    }
    let len_code = hdr[1] & 0x7f;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| format!("read ws len16: {e}"))?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| format!("read ws len64: {e}"))?;
            usize::try_from(u64::from_be_bytes(ext))
                .map_err(|_| "ws frame exceeds usize".to_owned())?
        }
        _ => return Err("invalid ws payload length code".to_owned()),
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("read ws payload: {e}"))?;
    }
    Ok((opcode, payload))
}

/// Opens a real RFC 6455 WebSocket upgrade on `/ws` and exchanges masked text frames until `stop`.
pub async fn run_websocket_stream(
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    frame_interval: Duration,
    max_frames: u64,
) -> WsStreamMetrics {
    let stream = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return WsStreamMetrics {
                drops: 1,
                last_error: Some(format!("ws tcp connect failed: {e}")),
                ..Default::default()
            };
        }
        Err(_) => {
            return WsStreamMetrics {
                drops: 1,
                last_error: Some("ws tcp connect timed out".to_owned()),
                ..Default::default()
            };
        }
    };
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let expected_accept = websocket_accept_key(key);
    let upgrade_req = format!(
        "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    if let Err(e) = write_half.write_all(upgrade_req.as_bytes()).await {
        return WsStreamMetrics {
            drops: 1,
            last_error: Some(format!("ws upgrade write failed: {e}")),
            ..Default::default()
        };
    }

    let mut status_line = String::new();
    match tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut status_line)).await {
        Ok(Ok(n)) if n > 0 && status_line.contains("101") => {}
        other => {
            return WsStreamMetrics {
                drops: 1,
                last_error: Some(format!(
                    "ws upgrade rejected ({status_line:?}, {other:?})"
                )),
                ..Default::default()
            };
        }
    }

    let mut saw_accept = false;
    loop {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                return WsStreamMetrics {
                    drops: 1,
                    last_error: Some("ws upgrade EOF in headers".to_owned()),
                    ..Default::default()
                };
            }
            Ok(Ok(_)) => {
                if line == "\r\n" {
                    break;
                }
                if line
                    .to_ascii_lowercase()
                    .starts_with("sec-websocket-accept:")
                    && line.contains(&expected_accept)
                {
                    saw_accept = true;
                }
            }
            Ok(Err(e)) => {
                return WsStreamMetrics {
                    drops: 1,
                    last_error: Some(format!("ws header read error: {e}")),
                    ..Default::default()
                };
            }
            Err(_) => {
                return WsStreamMetrics {
                    drops: 1,
                    last_error: Some("ws header read timed out".to_owned()),
                    ..Default::default()
                };
            }
        }
    }

    if !saw_accept {
        return WsStreamMetrics {
            drops: 1,
            last_error: Some("missing valid Sec-WebSocket-Accept header".to_owned()),
            ..Default::default()
        };
    }

    let mut frames_sent = 0u64;
    let mut frames_echoed = 0u64;

    while !stop.load(Ordering::Acquire) && frames_sent < max_frames {
        frames_sent += 1;
        let payload = format!("ws-tick-{frames_sent}");
        let frame = encode_masked_ws_frame(0x1, payload.as_bytes());
        if let Err(e) = write_half.write_all(&frame).await {
            return WsStreamMetrics {
                frames_sent,
                frames_echoed,
                drops: 1,
                completed_cleanly: false,
                last_error: Some(format!("ws frame write failed: {e}")),
            };
        }

        match tokio::time::timeout(Duration::from_secs(5), read_unmasked_ws_frame(&mut reader))
            .await
        {
            Ok(Ok((0x1, echoed))) if echoed == payload.as_bytes() => {
                frames_echoed += 1;
            }
            Ok(Ok((op, _))) => {
                return WsStreamMetrics {
                    frames_sent,
                    frames_echoed,
                    drops: 1,
                    completed_cleanly: false,
                    last_error: Some(format!("ws unexpected opcode/payload (opcode={op})")),
                };
            }
            Ok(Err(err)) => {
                return WsStreamMetrics {
                    frames_sent,
                    frames_echoed,
                    drops: 1,
                    completed_cleanly: false,
                    last_error: Some(err),
                };
            }
            Err(_) => {
                return WsStreamMetrics {
                    frames_sent,
                    frames_echoed,
                    drops: 1,
                    completed_cleanly: false,
                    last_error: Some("ws echo read timed out".to_owned()),
                };
            }
        }

        tokio::time::sleep(frame_interval).await;
    }

    // Send RFC 6455 close frame (0x8) and expect clean close reply.
    let _ = write_half.write_all(&encode_masked_ws_frame(0x8, &[])).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), read_unmasked_ws_frame(&mut reader)).await;

    let stopped_before_first_frame = frames_sent == 0 && frames_echoed == 0 && stop.load(Ordering::Acquire);
    WsStreamMetrics {
        frames_sent,
        frames_echoed,
        drops: 0,
        completed_cleanly: (frames_sent > 0 && frames_sent == frames_echoed)
            || stopped_before_first_frame,
        last_error: None,
    }
}

/// Local hard-cutover TCP proxy used exclusively as an explicit local-selftest baseline
/// (analogous to stateless L4 re-pointing without graceful draining: switching the target
/// immediately aborts active TCP streams to the previous backend).
pub struct HardCutoverBaselineProxy {
    local_addr: SocketAddr,
    target: Arc<RwLock<SocketAddr>>,
    cutover_tx: watch::Sender<u64>,
    aborted_connections: Arc<AtomicUsize>,
    accept_task: AbortHandle,
}

impl Drop for HardCutoverBaselineProxy {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl HardCutoverBaselineProxy {
    pub async fn start(initial_target: SocketAddr) -> Result<Self, BenchError> {
        let listener =
            TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|source| BenchError::Io {
                    context: "bind hard-cutover baseline proxy".to_owned(),
                    source,
                })?;
        let local_addr = listener.local_addr().map_err(|source| BenchError::Io {
            context: "hard-cutover local_addr".to_owned(),
            source,
        })?;
        let target = Arc::new(RwLock::new(initial_target));
        let (cutover_tx, _) = watch::channel(0u64);
        let aborted_connections = Arc::new(AtomicUsize::new(0));

        let target_loop = Arc::clone(&target);
        let tx_loop = cutover_tx.clone();
        let aborted_loop = Arc::clone(&aborted_connections);

        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let _ = client.set_nodelay(true);
                let backend_addr = *target_loop.read().await;
                let mut cut_rx = tx_loop.subscribe();
                let aborted = Arc::clone(&aborted_loop);

                tokio::spawn(async move {
                    let Ok(mut upstream) = TcpStream::connect(backend_addr).await else {
                        return;
                    };
                    let _ = upstream.set_nodelay(true);
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                        _ = cut_rx.changed() => {
                            // Abrupt hard cutover: terminate active socket immediately without draining.
                            aborted.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                });
            }
        })
        .abort_handle();

        Ok(Self {
            local_addr,
            target,
            cutover_tx,
            aborted_connections,
            accept_task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn hard_switch(&self, next_target: SocketAddr) {
        *self.target.write().await = next_target;
        self.cutover_tx.send_modify(|gen_id| {
            *gen_id = gen_id.wrapping_add(1);
        });
    }

    pub fn aborted_connections(&self) -> usize {
        self.aborted_connections.load(Ordering::Acquire)
    }

    pub fn shutdown(self) {
        self.accept_task.abort();
    }
}
