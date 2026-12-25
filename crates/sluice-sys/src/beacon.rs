use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sluice_proto::BeaconEvent;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::error::SysError;

pub const DEFAULT_UDS_PATH: &str = "/run/sluice/beacons.sock";
pub const DEFAULT_LOOPBACK_ADDR: &str = "127.0.0.1:9481";
pub const DEFAULT_MAX_CLOCK_SKEW_MS: i64 = 60_000;
pub const MAX_BEACON_LINE_BYTES: usize = 64 * 1024;

type HmacSha256 = Hmac<Sha256>;

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerUidPolicy {
    allowed_uids: BTreeSet<u32>,
}

impl PeerUidPolicy {
    pub fn from_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    pub fn is_allowed(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }

    pub fn verify(&self, uid: u32) -> Result<(), SysError> {
        if self.is_allowed(uid) {
            Ok(())
        } else {
            Err(SysError::UnauthorizedPeerUid { uid })
        }
    }
}

#[cfg(target_os = "linux")]
pub fn resolve_user_uid(username: &str) -> Option<u32> {
    use std::ffi::CString;

    let c_name = CString::new(username).ok()?;
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: `c_name` is a valid NUL-terminated string, `pwd` and `buf` are valid
    // writable storage for `getpwnam_r`, and `result` receives either null or `&mut pwd`.
    let rc = unsafe {
        libc::getpwnam_r(
            c_name.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        // SAFETY: `getpwnam_r` returned 0 with a non-null `result` pointing to initialized `pwd`.
        let passwd = unsafe { pwd.assume_init() };
        Some(passwd.pw_uid)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeaconFrame {
    pub timestamp_ms: u64,
    pub payload_json: String,
    pub signature_hex: String,
}

#[derive(Clone)]
pub struct HmacBeaconAuth {
    secret: Vec<u8>,
}

impl std::fmt::Debug for HmacBeaconAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacBeaconAuth").finish_non_exhaustive()
    }
}

impl HmacBeaconAuth {
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, SysError> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(SysError::MalformedBeacon(
                "HMAC secret must not be empty".to_owned(),
            ));
        }
        Ok(Self { secret })
    }

    fn compute_mac(&self, timestamp_ms: u64, payload_json: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .expect("HMAC-SHA256 accepts keys of any non-empty length");
        mac.update(timestamp_ms.to_string().as_bytes());
        mac.update(b"\n");
        mac.update(payload_json.as_bytes());
        mac
    }

    pub fn sign(
        &self,
        event: &BeaconEvent,
        timestamp_ms: u64,
    ) -> Result<SignedBeaconFrame, SysError> {
        let payload_json = serde_json::to_string(event)
            .map_err(|e| SysError::MalformedBeacon(format!("encode beacon: {e}")))?;
        let mac = self.compute_mac(timestamp_ms, &payload_json);
        let signature_hex = hex::encode(mac.finalize().into_bytes());
        Ok(SignedBeaconFrame {
            timestamp_ms,
            payload_json,
            signature_hex,
        })
    }

    pub fn verify(
        &self,
        frame: &SignedBeaconFrame,
        now_ms: u64,
        max_skew_ms: i64,
    ) -> Result<BeaconEvent, SysError> {
        let delta = (now_ms as i128) - (frame.timestamp_ms as i128);
        if delta.abs() > max_skew_ms.max(0) as i128 {
            return Err(SysError::TimestampOutOfWindow {
                delta_ms: delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            });
        }
        let sig_bytes = hex::decode(&frame.signature_hex).map_err(|_| SysError::InvalidSignature)?;
        let mac = self.compute_mac(frame.timestamp_ms, &frame.payload_json);
        mac.verify_slice(&sig_bytes)
            .map_err(|_| SysError::InvalidSignature)?;

        serde_json::from_str(&frame.payload_json)
            .map_err(|e| SysError::MalformedBeacon(format!("decode beacon payload: {e}")))
    }
}

pub struct LoopbackBeaconServer {
    addr: SocketAddr,
    task: AbortHandle,
}

impl Drop for LoopbackBeaconServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LoopbackBeaconServer {
    pub async fn bind(
        addr: SocketAddr,
        auth: HmacBeaconAuth,
        max_skew_ms: i64,
    ) -> Result<(Self, mpsc::Receiver<BeaconEvent>), SysError> {
        let listener = TcpListener::bind(addr).await.map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;
        let local_addr = listener.local_addr().map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;
        let (tx, rx) = mpsc::channel(256);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let auth = auth.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _ = handle_loopback_conn(stream, &auth, max_skew_ms, &tx).await;
                });
            }
        })
        .abort_handle();

        Ok((
            Self {
                addr: local_addr,
                task,
            },
            rx,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

async fn handle_loopback_conn(
    stream: TcpStream,
    auth: &HmacBeaconAuth,
    max_skew_ms: i64,
    tx: &mpsc::Sender<BeaconEvent>,
) -> Result<(), SysError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take((MAX_BEACON_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|source| SysError::Io {
            path: "loopback-beacon".to_owned(),
            source,
        })?;
    if n == 0 || line.len() > MAX_BEACON_LINE_BYTES {
        let _ = write_half.write_all(b"ERR frame_size\n").await;
        return Ok(());
    }

    let frame: SignedBeaconFrame = match serde_json::from_str(line.trim_end()) {
        Ok(f) => f,
        Err(_) => {
            let _ = write_half.write_all(b"ERR malformed\n").await;
            return Ok(());
        }
    };

    match auth.verify(&frame, current_epoch_ms(), max_skew_ms) {
        Ok(event) => {
            if tx.send(event).await.is_ok() {
                let _ = write_half.write_all(b"OK\n").await;
            } else {
                let _ = write_half.write_all(b"ERR closed\n").await;
            }
        }
        Err(SysError::InvalidSignature) => {
            let _ = write_half.write_all(b"ERR signature\n").await;
        }
        Err(SysError::TimestampOutOfWindow { .. }) => {
            let _ = write_half.write_all(b"ERR skew\n").await;
        }
        Err(_) => {
            let _ = write_half.write_all(b"ERR malformed\n").await;
        }
    }
    Ok(())
}

pub async fn send_loopback_beacon(
    addr: SocketAddr,
    auth: &HmacBeaconAuth,
    event: &BeaconEvent,
    timestamp_ms: u64,
) -> Result<(), SysError> {
    let frame = auth.sign(event, timestamp_ms)?;
    let mut payload = serde_json::to_string(&frame)
        .map_err(|e| SysError::MalformedBeacon(format!("encode frame: {e}")))?;
    payload.push('\n');

    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;
    stream
        .write_all(payload.as_bytes())
        .await
        .map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;

    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    reader
        .read_line(&mut ack)
        .await
        .map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;

    match ack.trim() {
        "OK" => Ok(()),
        "ERR signature" => Err(SysError::InvalidSignature),
        "ERR skew" => Err(SysError::TimestampOutOfWindow { delta_ms: 0 }),
        other => Err(SysError::MalformedBeacon(format!(
            "server rejected beacon: {other}"
        ))),
    }
}

#[cfg(target_os = "linux")]
pub mod uds {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use sluice_proto::BeaconEvent;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;
    use tokio::task::AbortHandle;

    use super::{MAX_BEACON_LINE_BYTES, PeerUidPolicy};
    use crate::error::SysError;

    pub struct UdsBeaconServer {
        path: PathBuf,
        task: AbortHandle,
    }

    impl Drop for UdsBeaconServer {
        fn drop(&mut self) {
            self.task.abort();
            let _ = fs::remove_file(&self.path);
        }
    }

    impl UdsBeaconServer {
        pub async fn bind(
            path: impl AsRef<Path>,
            policy: PeerUidPolicy,
        ) -> Result<(Self, mpsc::Receiver<BeaconEvent>), SysError> {
            let path = path.as_ref().to_path_buf();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let existed = parent.exists();
                if !existed {
                    fs::create_dir_all(parent).map_err(|source| SysError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
                if !existed || parent == Path::new("/run/sluice") {
                    let _ = fs::set_permissions(parent, Permissions::from_mode(0o755));
                }
            }
            if path.exists() {
                fs::remove_file(&path).map_err(|source| SysError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
            }

            let listener = UnixListener::bind(&path).map_err(|source| SysError::Io {
                path: path.display().to_string(),
                source,
            })?;
            fs::set_permissions(&path, Permissions::from_mode(0o666)).map_err(|source| {
                SysError::Io {
                    path: path.display().to_string(),
                    source,
                }
            })?;

            let (tx, rx) = mpsc::channel(256);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _addr)) = listener.accept().await else {
                        break;
                    };
                    let policy = policy.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = handle_uds_conn(stream, &policy, &tx).await;
                    });
                }
            })
            .abort_handle();

            Ok((Self { path, task }, rx))
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn shutdown(self) {
            self.task.abort();
        }
    }

    async fn handle_uds_conn(
        stream: UnixStream,
        policy: &PeerUidPolicy,
        tx: &mpsc::Sender<BeaconEvent>,
    ) -> Result<(), SysError> {
        let cred = stream.peer_cred().map_err(|source| SysError::Io {
            path: "SO_PEERCRED".to_owned(),
            source,
        })?;
        let (read_half, mut write_half) = stream.into_split();
        if policy.verify(cred.uid()).is_err() {
            let _ = write_half.write_all(b"ERR unauthorized\n").await;
            return Ok(());
        }

        let mut reader = BufReader::new(read_half.take((MAX_BEACON_LINE_BYTES + 1) as u64));
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|source| SysError::Io {
                path: "uds-beacon".to_owned(),
                source,
            })?;
        if n == 0 || line.len() > MAX_BEACON_LINE_BYTES {
            let _ = write_half.write_all(b"ERR frame_size\n").await;
            return Ok(());
        }
        let event: BeaconEvent = match serde_json::from_str(line.trim_end()) {
            Ok(ev) => ev,
            Err(_) => {
                let _ = write_half.write_all(b"ERR malformed\n").await;
                return Ok(());
            }
        };
        if tx.send(event).await.is_ok() {
            let _ = write_half.write_all(b"OK\n").await;
        } else {
            let _ = write_half.write_all(b"ERR closed\n").await;
        }
        Ok(())
    }

    pub async fn send_uds_beacon(
        path: impl AsRef<Path>,
        event: &BeaconEvent,
    ) -> Result<(), SysError> {
        let path_ref = path.as_ref();
        let mut payload = serde_json::to_string(event)
            .map_err(|e| SysError::MalformedBeacon(format!("encode beacon: {e}")))?;
        payload.push('\n');

        let mut stream = UnixStream::connect(path_ref)
            .await
            .map_err(|source| SysError::Io {
                path: path_ref.display().to_string(),
                source,
            })?;
        stream
            .write_all(payload.as_bytes())
            .await
            .map_err(|source| SysError::Io {
                path: path_ref.display().to_string(),
                source,
            })?;

        let mut reader = BufReader::new(stream);
        let mut ack = String::new();
        reader
            .read_line(&mut ack)
            .await
            .map_err(|source| SysError::Io {
                path: path_ref.display().to_string(),
                source,
            })?;

        match ack.trim() {
            "OK" => Ok(()),
            "ERR unauthorized" => {
                // SAFETY: `geteuid` is an async-signal-safe POSIX call with no preconditions.
                let uid = unsafe { libc::geteuid() };
                Err(SysError::UnauthorizedPeerUid { uid })
            }
            other => Err(SysError::MalformedBeacon(format!(
                "UDS server rejected beacon: {other}"
            ))),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::collections::BTreeMap;
        use std::net::Ipv4Addr;
        use std::time::Duration;

        use super::*;

        fn sample_event() -> BeaconEvent {
            BeaconEvent {
                machine_id: "mch_uds_test".to_owned(),
                overlay_ip: Ipv4Addr::new(10, 64, 0, 55),
                app_port: 8080,
                app_ready: true,
                restored_seq: 1,
                restored_why: "point".to_owned(),
                labels: BTreeMap::new(),
                verified_at_ns: 42,
            }
        }

        #[tokio::test]
        async fn so_peercred_allows_matching_uid_and_rejects_mismatched_uid() {
            // SAFETY: `geteuid` has no preconditions.
            let my_uid = unsafe { libc::geteuid() };
            let pid = std::process::id();
            let sock = std::env::temp_dir()
                .join(format!("sluice-uds-test-{pid}"))
                .join("beacons.sock");

            // 1. Reject when our UID is not in policy
            let deny_policy = PeerUidPolicy::from_uids([my_uid.wrapping_add(1)]);
            let (server, _rx) = UdsBeaconServer::bind(&sock, deny_policy)
                .await
                .expect("bind UDS deny");
            let err = send_uds_beacon(server.path(), &sample_event())
                .await
                .expect_err("mismatched UID must be rejected");
            assert!(matches!(err, SysError::UnauthorizedPeerUid { uid } if uid == my_uid));
            server.shutdown();

            // 2. Allow when our UID is in policy
            let allow_policy = PeerUidPolicy::from_uids([my_uid]);
            let (server, mut rx) = UdsBeaconServer::bind(&sock, allow_policy)
                .await
                .expect("bind UDS allow");
            let ev = sample_event();
            send_uds_beacon(server.path(), &ev)
                .await
                .expect("authorized UID must succeed");
            let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("receive timeout")
                .expect("channel open");
            assert_eq!(got, ev);
            server.shutdown();
        }
    }
}
