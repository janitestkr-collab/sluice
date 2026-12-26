use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sluice_proto::BeaconEvent;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;

use crate::error::SysError;

pub const DEFAULT_UDS_PATH: &str = "/run/sluice/beacons.sock";
pub const DEFAULT_LOOPBACK_ADDR: &str = "127.0.0.1:9481";
pub const DEFAULT_MAX_CLOCK_SKEW_MS: i64 = 60_000;
pub const DEFAULT_REPLAY_TTL_MS: u64 = 60_000;
pub const MIN_HMAC_SECRET_BYTES: usize = 32;
pub const DEFAULT_USERNAME_REFRESH_COOLDOWN: Duration = Duration::from_secs(5);
pub const DEFAULT_BEACON_READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_MAX_CONCURRENT_CONNS: usize = 64;
pub const MAX_BEACON_LINE_BYTES: usize = 64 * 1024;
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

type HmacSha256 = Hmac<Sha256>;
type UserUidResolver = Arc<dyn Fn(&str) -> Option<u32> + Send + Sync>;

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn generate_nonce() -> Result<String, SysError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| {
        SysError::MalformedBeacon("OS CSPRNG failed to generate beacon nonce".to_owned())
    })?;
    Ok(hex::encode(bytes))
}

#[derive(Clone)]
pub struct PeerUidPolicy {
    allowed_uids: BTreeSet<u32>,
    allowed_usernames: BTreeSet<String>,
    resolved_uids: Arc<RwLock<BTreeSet<u32>>>,
    resolver: Option<UserUidResolver>,
    last_refresh: Arc<Mutex<Option<Instant>>>,
    refresh_cooldown: Duration,
}

impl Default for PeerUidPolicy {
    fn default() -> Self {
        Self {
            allowed_uids: BTreeSet::new(),
            allowed_usernames: BTreeSet::new(),
            resolved_uids: Arc::new(RwLock::new(BTreeSet::new())),
            resolver: None,
            last_refresh: Arc::new(Mutex::new(None)),
            refresh_cooldown: DEFAULT_USERNAME_REFRESH_COOLDOWN,
        }
    }
}

impl std::fmt::Debug for PeerUidPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerUidPolicy")
            .field("allowed_uids", &self.allowed_uids)
            .field("allowed_usernames", &self.allowed_usernames)
            .finish()
    }
}

impl PartialEq for PeerUidPolicy {
    fn eq(&self, other: &Self) -> bool {
        self.allowed_uids == other.allowed_uids && self.allowed_usernames == other.allowed_usernames
    }
}

impl Eq for PeerUidPolicy {}

impl PeerUidPolicy {
    pub fn from_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
            allowed_usernames: BTreeSet::new(),
            resolved_uids: Arc::new(RwLock::new(BTreeSet::new())),
            resolver: None,
            last_refresh: Arc::new(Mutex::new(None)),
            refresh_cooldown: DEFAULT_USERNAME_REFRESH_COOLDOWN,
        }
    }

    /// Configures dynamic username lookup (`getpwnam_r` on Linux) re-resolved on UID cache miss
    /// (subject to `refresh_cooldown`, defaulting to 5 seconds).
    ///
    /// Prevents the startup race where `sluiced` binds its UDS listener before `virtax-worker`
    /// creates a host service's system account (for example `virtax-sluice-hostd`).
    pub fn with_usernames<S: Into<String>>(
        mut self,
        usernames: impl IntoIterator<Item = S>,
    ) -> Self {
        for name in usernames {
            let trimmed = name.into().trim().to_owned();
            if !trimmed.is_empty() {
                self.allowed_usernames.insert(trimmed);
            }
        }
        self.refresh_usernames();
        self
    }

    /// Overrides the username-to-UID lookup function (intended for deterministic tests).
    pub fn with_resolver(
        mut self,
        resolver: impl Fn(&str) -> Option<u32> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Some(Arc::new(resolver));
        self.refresh_usernames();
        self
    }

    /// Configures the minimum cooldown between miss-triggered `refresh_usernames()` lookups.
    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    fn lookup_username(&self, username: &str) -> Option<u32> {
        if let Some(ref custom) = self.resolver {
            return custom(username);
        }
        #[cfg(target_os = "linux")]
        {
            resolve_user_uid(username)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = username;
            None
        }
    }

    fn claim_refresh_slot(&self) -> bool {
        let mut guard = self
            .last_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some(prev) = *guard
            && now.duration_since(prev) < self.refresh_cooldown
        {
            return false;
        }
        *guard = Some(now);
        true
    }

    fn refresh_usernames(&self) -> BTreeSet<u32> {
        let mut fresh = BTreeSet::new();
        for username in &self.allowed_usernames {
            if let Some(uid) = self.lookup_username(username) {
                fresh.insert(uid);
            }
        }
        let mut guard = self
            .resolved_uids
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = fresh.clone();
        fresh
    }

    fn is_cached_allowed(&self, uid: u32) -> bool {
        if self.allowed_uids.contains(&uid) {
            return true;
        }
        self.resolved_uids
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&uid)
    }

    pub fn is_allowed(&self, uid: u32) -> bool {
        if self.is_cached_allowed(uid) {
            return true;
        }
        if self.allowed_usernames.is_empty() || !self.claim_refresh_slot() {
            return false;
        }
        let fresh = self.refresh_usernames();
        fresh.contains(&uid)
    }

    /// Async counterpart to [`Self::is_allowed`] that offloads blocking NSS username lookups
    /// (`getpwnam_r`) onto Tokio's blocking pool with cooldown throttling.
    pub async fn is_allowed_async(&self, uid: u32) -> bool {
        if self.is_cached_allowed(uid) {
            return true;
        }
        if self.allowed_usernames.is_empty() || !self.claim_refresh_slot() {
            return false;
        }
        let policy = self.clone();
        match tokio::task::spawn_blocking(move || policy.refresh_usernames()).await {
            Ok(fresh) => fresh.contains(&uid),
            Err(err) => {
                tracing::warn!(%err, "spawn_blocking username refresh failed");
                false
            }
        }
    }

    pub fn verify(&self, uid: u32) -> Result<(), SysError> {
        if self.is_allowed(uid) {
            Ok(())
        } else {
            Err(SysError::UnauthorizedPeerUid { uid })
        }
    }

    pub async fn verify_async(&self, uid: u32) -> Result<(), SysError> {
        if self.is_allowed_async(uid).await {
            Ok(())
        } else {
            Err(SysError::UnauthorizedPeerUid { uid })
        }
    }

    #[cfg(target_os = "linux")]
    fn preferred_socket_gid(&self, owner_euid: u32) -> Option<u32> {
        if let Ok(group_name) = std::env::var("SLUICE_BEACON_GROUP") {
            let trimmed = group_name.trim();
            if !trimmed.is_empty()
                && let Some(gid) = resolve_group_gid(trimmed)
            {
                return Some(gid);
            }
        }
        if self.allowed_usernames.len() == 1
            && let Some(username) = self.allowed_usernames.iter().next()
            && let Some(gid) = resolve_user_gid(username)
        {
            return Some(gid);
        }
        if self.allowed_usernames.is_empty() {
            let mut foreign_uids = self
                .allowed_uids
                .iter()
                .copied()
                .filter(|&uid| uid != owner_euid);
            if let Some(uid) = foreign_uids.next()
                && foreign_uids.next().is_none()
            {
                return resolve_uid_gid(uid);
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn lookup_passwd_by_name(username: &str) -> Option<(u32, u32)> {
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
        Some((passwd.pw_uid, passwd.pw_gid))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn resolve_user_uid(username: &str) -> Option<u32> {
    lookup_passwd_by_name(username).map(|(uid, _gid)| uid)
}

#[cfg(target_os = "linux")]
pub fn resolve_user_gid(username: &str) -> Option<u32> {
    lookup_passwd_by_name(username).map(|(_uid, gid)| gid)
}

#[cfg(target_os = "linux")]
fn resolve_uid_gid(uid: u32) -> Option<u32> {
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    // SAFETY: `pwd` and `buf` are valid writable storage for `getpwuid_r`, and `result`
    // receives either null or `&mut pwd`.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        // SAFETY: `getpwuid_r` returned 0 with a non-null `result` pointing to initialized `pwd`.
        let passwd = unsafe { pwd.assume_init() };
        Some(passwd.pw_gid)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn resolve_group_gid(group: &str) -> Option<u32> {
    use std::ffi::CString;

    let c_name = CString::new(group).ok()?;
    let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::group = std::ptr::null_mut();

    // SAFETY: `c_name` is a valid NUL-terminated string, `grp` and `buf` are valid
    // writable storage for `getgrnam_r`, and `result` receives either null or `&mut grp`.
    let rc = unsafe {
        libc::getgrnam_r(
            c_name.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        // SAFETY: `getgrnam_r` returned 0 with a non-null `result` pointing to initialized `grp`.
        let group_entry = unsafe { grp.assume_init() };
        Some(group_entry.gr_gid)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeaconFrame {
    pub timestamp_ms: u64,
    #[serde(default)]
    pub nonce: String,
    pub payload_json: String,
    pub signature_hex: String,
}

#[derive(Default)]
struct ReplayCache {
    entries: HashMap<String, u64>,
    expiry_order: BinaryHeap<Reverse<(u64, String)>>,
}

impl ReplayCache {
    fn check_and_insert_until(&mut self, nonce: &str, now_ms: u64, expires_at: u64) -> bool {
        while let Some(Reverse((exp, _))) = self.expiry_order.peek() {
            if *exp > now_ms {
                break;
            }
            if let Some(Reverse((exp, old_nonce))) = self.expiry_order.pop()
                && self.entries.get(&old_nonce).copied() == Some(exp)
            {
                self.entries.remove(&old_nonce);
            }
        }

        if let Some(&existing_exp) = self.entries.get(nonce)
            && existing_exp > now_ms
        {
            return false;
        }

        while self.entries.len() >= MAX_REPLAY_CACHE_ENTRIES {
            let Some(Reverse((exp, old_nonce))) = self.expiry_order.pop() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&old_nonce).copied() == Some(exp) {
                self.entries.remove(&old_nonce);
            }
        }

        let effective_exp = expires_at.max(now_ms.saturating_add(1));
        self.entries.insert(nonce.to_owned(), effective_exp);
        self.expiry_order
            .push(Reverse((effective_exp, nonce.to_owned())));
        true
    }
}

#[derive(Clone)]
pub struct HmacBeaconAuth {
    secret: Vec<u8>,
    replay_cache: Arc<Mutex<ReplayCache>>,
}

impl std::fmt::Debug for HmacBeaconAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacBeaconAuth").finish_non_exhaustive()
    }
}

impl HmacBeaconAuth {
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, SysError> {
        let secret = secret.into();
        if secret.len() < MIN_HMAC_SECRET_BYTES {
            return Err(SysError::MalformedBeacon(format!(
                "HMAC secret must be at least {MIN_HMAC_SECRET_BYTES} bytes (got {})",
                secret.len()
            )));
        }
        Ok(Self {
            secret,
            replay_cache: Arc::new(Mutex::new(ReplayCache::default())),
        })
    }

    fn compute_mac(&self, timestamp_ms: u64, nonce: &str, payload_json: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .expect("HMAC-SHA256 accepts keys of any non-empty length");
        mac.update(timestamp_ms.to_string().as_bytes());
        mac.update(b"\n");
        mac.update(nonce.as_bytes());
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
        let nonce = generate_nonce()?;
        let mac = self.compute_mac(timestamp_ms, &nonce, &payload_json);
        let signature_hex = hex::encode(mac.finalize().into_bytes());
        Ok(SignedBeaconFrame {
            timestamp_ms,
            nonce,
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
        if frame.nonce.trim().is_empty() {
            return Err(SysError::InvalidSignature);
        }
        let sig_bytes = hex::decode(&frame.signature_hex).map_err(|_| SysError::InvalidSignature)?;
        let mac = self.compute_mac(frame.timestamp_ms, &frame.nonce, &frame.payload_json);
        mac.verify_slice(&sig_bytes)
            .map_err(|_| SysError::InvalidSignature)?;

        let skew_ms = max_skew_ms.max(0) as u64;
        let expires_at = frame
            .timestamp_ms
            .saturating_add(skew_ms)
            .saturating_add(1_000)
            .max(now_ms.saturating_add(DEFAULT_REPLAY_TTL_MS));
        let fresh = self
            .replay_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_and_insert_until(&frame.nonce, now_ms, expires_at);
        if !fresh {
            return Err(SysError::ReplayDetected);
        }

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
        Self::bind_with_limits(
            addr,
            auth,
            max_skew_ms,
            DEFAULT_BEACON_READ_TIMEOUT,
            DEFAULT_MAX_CONCURRENT_CONNS,
        )
        .await
    }

    pub async fn bind_with_limits(
        addr: SocketAddr,
        auth: HmacBeaconAuth,
        max_skew_ms: i64,
        read_timeout: Duration,
        max_concurrent_conns: usize,
    ) -> Result<(Self, mpsc::Receiver<BeaconEvent>), SysError> {
        if !addr.ip().is_loopback() {
            return Err(SysError::Io {
                path: addr.to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "LoopbackBeaconServer must bind to a loopback IP address",
                ),
            });
        }
        let listener = TcpListener::bind(addr).await.map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;
        let local_addr = listener.local_addr().map_err(|source| SysError::Io {
            path: addr.to_string(),
            source,
        })?;
        let (tx, rx) = mpsc::channel(256);
        let conn_sem = Arc::new(Semaphore::new(max_concurrent_conns.max(1)));

        let task = tokio::spawn(async move {
            loop {
                let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
                    break;
                };
                let (stream, _peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        drop(permit);
                        tracing::warn!(%err, "loopback beacon accept error; backing off");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                let auth = auth.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_loopback_conn(stream, &auth, max_skew_ms, read_timeout, &tx).await;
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
    read_timeout: Duration,
    tx: &mpsc::Sender<BeaconEvent>,
) -> Result<(), SysError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take((MAX_BEACON_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let read_res = tokio::time::timeout(read_timeout, reader.read_line(&mut line)).await;
    let n = match read_res {
        Ok(Ok(n)) => n,
        Ok(Err(source)) => {
            return Err(SysError::Io {
                path: "loopback-beacon".to_owned(),
                source,
            });
        }
        Err(_) => {
            let _ = write_half.write_all(b"ERR timeout\n").await;
            return Ok(());
        }
    };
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
        Err(SysError::ReplayDetected) => {
            let _ = write_half.write_all(b"ERR replay\n").await;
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
    send_signed_loopback_frame(addr, &frame).await
}

pub async fn send_signed_loopback_frame(
    addr: SocketAddr,
    frame: &SignedBeaconFrame,
) -> Result<(), SysError> {
    let mut payload = serde_json::to_string(frame)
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
        "ERR replay" => Err(SysError::ReplayDetected),
        "ERR timeout" => Err(SysError::ReadTimeout),
        other => Err(SysError::MalformedBeacon(format!(
            "server rejected beacon: {other}"
        ))),
    }
}

#[cfg(target_os = "linux")]
pub mod uds {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use sluice_proto::BeaconEvent;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, mpsc};
    use tokio::task::AbortHandle;

    use super::{
        ACCEPT_ERROR_BACKOFF, DEFAULT_BEACON_READ_TIMEOUT, DEFAULT_MAX_CONCURRENT_CONNS,
        MAX_BEACON_LINE_BYTES, PeerUidPolicy,
    };
    use crate::error::SysError;

    pub const DEFAULT_UDS_SOCKET_MODE: u32 = 0o660;

    fn validate_uds_parent_dir(parent: &Path) -> Result<u32, SysError> {
        let meta = fs::metadata(parent).map_err(|source| SysError::Io {
            path: parent.display().to_string(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(SysError::Io {
                path: parent.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDS parent path is not a directory",
                ),
            });
        }
        // SAFETY: `geteuid` is an async-signal-safe POSIX call with no preconditions.
        let euid = unsafe { libc::geteuid() };
        let owner_uid = meta.uid();
        if owner_uid != euid && owner_uid != 0 {
            return Err(SysError::Io {
                path: parent.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing UDS parent directory owned by uid {owner_uid} (expected {euid} or 0)"
                    ),
                ),
            });
        }
        let mode = meta.mode();
        if (mode & 0o002) != 0 {
            return Err(SysError::Io {
                path: parent.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing world-writable UDS parent directory (mode {:04o})",
                        mode & 0o7777
                    ),
                ),
            });
        }
        Ok(euid)
    }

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
            Self::bind_with_limits(
                path,
                policy,
                DEFAULT_BEACON_READ_TIMEOUT,
                DEFAULT_MAX_CONCURRENT_CONNS,
            )
            .await
        }

        pub async fn bind_with_limits(
            path: impl AsRef<Path>,
            policy: PeerUidPolicy,
            read_timeout: Duration,
            max_concurrent_conns: usize,
        ) -> Result<(Self, mpsc::Receiver<BeaconEvent>), SysError> {
            Self::bind_with_options(
                path,
                policy,
                read_timeout,
                max_concurrent_conns,
                DEFAULT_UDS_SOCKET_MODE,
                None,
            )
            .await
        }

        pub async fn bind_with_options(
            path: impl AsRef<Path>,
            policy: PeerUidPolicy,
            read_timeout: Duration,
            max_concurrent_conns: usize,
            socket_mode: u32,
            socket_gid: Option<u32>,
        ) -> Result<(Self, mpsc::Receiver<BeaconEvent>), SysError> {
            if (socket_mode & 0o007) != 0 {
                return Err(SysError::Io {
                    path: path.as_ref().display().to_string(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing world-accessible UDS socket mode {:04o} (use 0o660 or 0o600)",
                            socket_mode & 0o7777
                        ),
                    ),
                });
            }

            let path = path.as_ref().to_path_buf();
            // SAFETY: `geteuid` is an async-signal-safe POSIX call with no preconditions.
            let mut euid = unsafe { libc::geteuid() };
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let existed = parent.exists();
                if !existed {
                    fs::create_dir_all(parent).map_err(|source| SysError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                    let _ = fs::set_permissions(parent, Permissions::from_mode(0o755));
                }
                euid = validate_uds_parent_dir(parent)?;
                if parent == Path::new("/run/sluice") {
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

            let target_gid = socket_gid.or_else(|| policy.preferred_socket_gid(euid));
            if let Some(gid) = target_gid
                && let Err(source) = chown(&path, None, Some(gid))
            {
                if socket_gid.is_some() {
                    return Err(SysError::Io {
                        path: path.display().to_string(),
                        source,
                    });
                }
                tracing::debug!(
                    path = %path.display(),
                    gid,
                    %source,
                    "could not set UDS group ownership (requires root or group membership)"
                );
            }

            fs::set_permissions(&path, Permissions::from_mode(socket_mode)).map_err(|source| {
                SysError::Io {
                    path: path.display().to_string(),
                    source,
                }
            })?;

            let (tx, rx) = mpsc::channel(256);
            let conn_sem = Arc::new(Semaphore::new(max_concurrent_conns.max(1)));
            let task = tokio::spawn(async move {
                loop {
                    let Ok(permit) = Arc::clone(&conn_sem).acquire_owned().await else {
                        break;
                    };
                    let (stream, _addr) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(err) => {
                            drop(permit);
                            tracing::warn!(%err, "UDS beacon accept error; backing off");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };
                    let policy = policy.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_uds_conn(stream, &policy, read_timeout, &tx).await;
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
        read_timeout: Duration,
        tx: &mpsc::Sender<BeaconEvent>,
    ) -> Result<(), SysError> {
        let cred = stream.peer_cred().map_err(|source| SysError::Io {
            path: "SO_PEERCRED".to_owned(),
            source,
        })?;
        let (read_half, mut write_half) = stream.into_split();
        if policy.verify_async(cred.uid()).await.is_err() {
            let _ = write_half.write_all(b"ERR unauthorized\n").await;
            return Ok(());
        }

        let mut reader = BufReader::new(read_half.take((MAX_BEACON_LINE_BYTES + 1) as u64));
        let mut line = String::new();
        let read_res = tokio::time::timeout(read_timeout, reader.read_line(&mut line)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(source)) => {
                return Err(SysError::Io {
                    path: "uds-beacon".to_owned(),
                    source,
                });
            }
            Err(_) => {
                let _ = write_half.write_all(b"ERR timeout\n").await;
                return Ok(());
            }
        };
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
            "ERR timeout" => Err(SysError::ReadTimeout),
            other => Err(SysError::MalformedBeacon(format!(
                "UDS server rejected beacon: {other}"
            ))),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::collections::BTreeMap;
        use std::net::Ipv4Addr;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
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

            // Socket mode must default to 0o660 (never world-writable 0o666).
            let mode = fs::metadata(server.path()).expect("stat socket").mode() & 0o777;
            assert_eq!(mode, DEFAULT_UDS_SOCKET_MODE);
            server.shutdown();

            // 3. Refuse world-writable parent directories and world-accessible socket modes.
            let bad_dir = std::env::temp_dir().join(format!("sluice-uds-world-writable-{pid}"));
            let _ = fs::create_dir_all(&bad_dir);
            fs::set_permissions(&bad_dir, Permissions::from_mode(0o777))
                .expect("chmod world-writable");
            let bad_sock = bad_dir.join("beacons.sock");
            assert!(
                UdsBeaconServer::bind(&bad_sock, PeerUidPolicy::from_uids([my_uid]))
                    .await
                    .is_err(),
                "world-writable parent directory must be refused"
            );
            let _ = fs::remove_dir_all(&bad_dir);

            assert!(
                UdsBeaconServer::bind_with_options(
                    &sock,
                    PeerUidPolicy::from_uids([my_uid]),
                    DEFAULT_BEACON_READ_TIMEOUT,
                    DEFAULT_MAX_CONCURRENT_CONNS,
                    0o666,
                    None,
                )
                .await
                .is_err(),
                "0o666 socket mode must be refused"
            );
        }
    }
}
