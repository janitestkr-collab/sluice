//! Direct `/dev/virtax-control` ABI v2 ioctls, unpinned `VIRTAX_DROPS` eBPF reader,
//! and `SO_PEERCRED` UDS / HMAC-SHA256 loopback beacon channel.

pub mod abi;
pub mod beacon;
pub mod ebpf;
pub mod error;

pub use error::SysError;
