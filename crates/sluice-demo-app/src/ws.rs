#![forbid(unsafe_code)]

//! Minimal pure-Rust RFC 6455 WebSocket handshake and echo framing.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Pure-Rust RFC 3174 SHA-1 implementation used solely for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (idx, word) in chunk.chunks_exact(4).enumerate() {
            w[idx] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes RFC 6455 §1.3 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key`.
pub fn websocket_accept_key(sec_websocket_key: &str) -> String {
    let mut combined = String::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    combined.push_str(sec_websocket_key.trim());
    combined.push_str(WS_GUID);
    let digest = sha1_digest(combined.as_bytes());
    STANDARD.encode(digest)
}

async fn write_unmasked_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        header.push(payload.len() as u8);
    } else if payload.len() <= usize::from(u16::MAX) {
        header.push(126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

/// Runs an RFC 6455 WebSocket echo loop over an upgraded stream.
pub async fn serve_websocket_echo<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut fragmented_opcode: Option<u8> = None;
    let mut fragmented_buf: Vec<u8> = Vec::new();

    loop {
        let mut hdr = [0u8; 2];
        if stream.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7f;

        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                if stream.read_exact(&mut ext).await.is_err() {
                    return;
                }
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                if stream.read_exact(&mut ext).await.is_err() {
                    return;
                }
                let raw = u64::from_be_bytes(ext);
                match usize::try_from(raw) {
                    Ok(n) => n,
                    Err(_) => return,
                }
            }
            _ => return,
        };

        if payload_len > MAX_WS_PAYLOAD_BYTES {
            let _ = write_unmasked_frame(&mut stream, 0x8, &1009u16.to_be_bytes()).await;
            return;
        }

        let mut mask = [0u8; 4];
        if masked && stream.read_exact(&mut mask).await.is_err() {
            return;
        }

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 && stream.read_exact(&mut payload).await.is_err() {
            return;
        }
        if masked {
            for (idx, b) in payload.iter_mut().enumerate() {
                *b ^= mask[idx % 4];
            }
        }

        match opcode {
            // Control frames may be interleaved with fragmented data frames.
            0x8 => {
                let close_payload = if payload.len() >= 2 {
                    &payload[..2]
                } else {
                    &[]
                };
                let _ = write_unmasked_frame(&mut stream, 0x8, close_payload).await;
                return;
            }
            0x9 => {
                if write_unmasked_frame(&mut stream, 0xA, &payload)
                    .await
                    .is_err()
                {
                    return;
                }
            }
            0xA => {}
            0x1 | 0x2 => {
                if fin {
                    if write_unmasked_frame(&mut stream, opcode, &payload)
                        .await
                        .is_err()
                    {
                        return;
                    }
                } else {
                    fragmented_opcode = Some(opcode);
                    fragmented_buf.clear();
                    fragmented_buf.extend_from_slice(&payload);
                }
            }
            0x0 => {
                let Some(orig_op) = fragmented_opcode else {
                    return;
                };
                if fragmented_buf.len().saturating_add(payload.len()) > MAX_WS_PAYLOAD_BYTES {
                    let _ = write_unmasked_frame(&mut stream, 0x8, &1009u16.to_be_bytes()).await;
                    return;
                }
                fragmented_buf.extend_from_slice(&payload);
                if fin {
                    let out = std::mem::take(&mut fragmented_buf);
                    fragmented_opcode = None;
                    if write_unmasked_frame(&mut stream, orig_op, &out)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            _ => {
                let _ = write_unmasked_frame(&mut stream, 0x8, &1002u16.to_be_bytes()).await;
                return;
            }
        }
    }
}
