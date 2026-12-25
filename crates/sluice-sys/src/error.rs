use thiserror::Error;

#[derive(Debug, Error)]
pub enum SysError {
    #[error("operation unsupported on this platform: {0}")]
    UnsupportedPlatform(&'static str),
    #[error("I/O error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("virtax_host ABI mismatch: expected {expected}, found {found}")]
    AbiMismatch { expected: u32, found: u32 },
    #[error("invalid virtax_host ABI string: {0:?}")]
    InvalidAbiValue(String),
    #[error("ioctl {name} failed: {source}")]
    IoctlFailed {
        name: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("bpf({op}) failed: {source}")]
    BpfSyscallFailed {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("BPF map not found: {0}")]
    BpfMapNotFound(&'static str),
    #[error("invalid CPU range specification: {0:?}")]
    InvalidCpuSpec(String),
    #[error("per-CPU drop slot length mismatch: expected {expected_cpus} CPUs, got {got_len}")]
    InvalidPerCpuData {
        expected_cpus: usize,
        got_len: usize,
    },
    #[error("peer UID {uid} is not authorized to send beacons")]
    UnauthorizedPeerUid { uid: u32 },
    #[error("invalid beacon HMAC-SHA256 signature")]
    InvalidSignature,
    #[error("beacon timestamp skew {delta_ms} ms exceeds allowed window")]
    TimestampOutOfWindow { delta_ms: i64 },
    #[error("replayed beacon nonce detected")]
    ReplayDetected,
    #[error("beacon connection read timed out")]
    ReadTimeout,
    #[error("malformed beacon frame: {0}")]
    MalformedBeacon(String),
}
