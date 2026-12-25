use std::collections::BTreeMap;
use std::mem::{align_of, offset_of, size_of};

use sluice_proto::{DropsSnapshot, VIRTAX_DROPS_SLOTS};

use crate::error::SysError;

pub const VIRTAX_DROPS_MAP_NAME: &str = "VIRTAX_DROPS";
pub const VIRTAX_DROPS_MAX_ENTRIES: u32 = 32;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_OBJ_NAME_LEN: usize = 16;

pub mod reason {
    pub const NONE: u32 = 0;
    pub const SHORT: u32 = 1;
    pub const NOT_IPV4: u32 = 2;
    pub const NO_TAP: u32 = 3;
    pub const SPOOFED: u32 = 4;
    pub const ARP: u32 = 5;
    pub const OTHER_NETWORK: u32 = 6;
    pub const UNKNOWN_SOURCE: u32 = 7;
    pub const SENT_ON_TWICE: u32 = 8;
    pub const EGRESS: u32 = 9;
    pub const NO_ROUTE: u32 = 10;
    pub const NOT_WRAPPED: u32 = 11;
    pub const WRAPPING: u32 = 12;
    pub const DHCP: u32 = 13;
    pub const BLOCKED: u32 = 14;
    pub const REWRITING: u32 = 15;
    pub const NOT_LEFT_HERE: u32 = 16;
    pub const ANSWER_NOT_OURS: u32 = 17;
    pub const ANSWER_NO_ROUTE: u32 = 18;
    pub const NODE: u32 = 19;
    pub const UNLOOKED: u32 = 20;
    pub const EVICTED: u32 = 21;
    pub const NO_CONFIG: u32 = 22;
    pub const NOT_REDIRECTED: u32 = 23;
    pub const NOT_REACHED: u32 = 24;
    pub const UNKNOWN_SCOPE: u32 = 25;
    pub const NOT_AN_ENDPOINT: u32 = 26;
    pub const NO_NAMES: u32 = 27;
    pub const NOT_AN_ANSWER: u32 = 28;
    pub const HANDED_ACROSS: u32 = 29;
    pub const NOT_HANDED_ACROSS: u32 = 30;
    pub const MOST: u32 = 32;

    pub const fn name(reason: u32) -> &'static str {
        sluice_proto::types::drop_reason_name(reason as usize)
    }
}

/// Linux UAPI `<linux/bpf.h>` `struct bpf_map_info` prefix layout (88 bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; BPF_OBJ_NAME_LEN],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub pad: u32,
    pub map_extra: u64,
}

impl Default for BpfMapInfo {
    fn default() -> Self {
        Self {
            map_type: 0,
            id: 0,
            key_size: 0,
            value_size: 0,
            max_entries: 0,
            map_flags: 0,
            name: [0; BPF_OBJ_NAME_LEN],
            ifindex: 0,
            btf_vmlinux_value_type_id: 0,
            netns_dev: 0,
            netns_ino: 0,
            btf_id: 0,
            btf_key_type_id: 0,
            btf_value_type_id: 0,
            pad: 0,
            map_extra: 0,
        }
    }
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfAttrGetId {
    pub id: u32,
    pub next_id: u32,
    pub open_flags: u32,
    pub _pad: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfAttrGetInfo {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfAttrLookup {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

const _: () = {
    assert!(size_of::<BpfMapInfo>() == 88);
    assert!(align_of::<BpfMapInfo>() == 8);
    assert!(offset_of!(BpfMapInfo, map_type) == 0);
    assert!(offset_of!(BpfMapInfo, id) == 4);
    assert!(offset_of!(BpfMapInfo, key_size) == 8);
    assert!(offset_of!(BpfMapInfo, value_size) == 12);
    assert!(offset_of!(BpfMapInfo, max_entries) == 16);
    assert!(offset_of!(BpfMapInfo, map_flags) == 20);
    assert!(offset_of!(BpfMapInfo, name) == 24);
    assert!(offset_of!(BpfMapInfo, map_extra) == 80);

    assert!(size_of::<BpfAttrGetId>() == 16);
    assert!(size_of::<BpfAttrGetInfo>() == 16);
    assert!(size_of::<BpfAttrLookup>() == 32);
    assert!(offset_of!(BpfAttrLookup, key) == 8);
    assert!(offset_of!(BpfAttrLookup, value) == 16);
    assert!(offset_of!(BpfAttrLookup, flags) == 24);
};

/// Parses Linux `/sys/devices/system/cpu/possible` range lists (e.g. `"0-3"`, `"0-1,4-7"`)
/// and returns the per-CPU slot span (`max_cpu_id + 1`).
///
/// Linux `bpf_percpu_array_copy` indexes `buf + cpu * step` up to `max_possible_cpu_id`,
/// so callers allocating `BPF_MAP_LOOKUP_ELEM` buffers MUST size by `max_cpu_id + 1`
/// rather than the population count of listed CPUs.
pub fn parse_cpu_range_list(spec: &str) -> Result<usize, SysError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(SysError::InvalidCpuSpec(spec.to_owned()));
    }
    let mut max_cpu_id: Option<usize> = None;
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(SysError::InvalidCpuSpec(spec.to_owned()));
        }
        let part_max = if let Some((start_str, end_str)) = part.split_once('-') {
            let start: usize = start_str
                .parse()
                .map_err(|_| SysError::InvalidCpuSpec(spec.to_owned()))?;
            let end: usize = end_str
                .parse()
                .map_err(|_| SysError::InvalidCpuSpec(spec.to_owned()))?;
            if end < start {
                return Err(SysError::InvalidCpuSpec(spec.to_owned()));
            }
            end
        } else {
            part.parse::<usize>()
                .map_err(|_| SysError::InvalidCpuSpec(spec.to_owned()))?
        };
        max_cpu_id = Some(max_cpu_id.map_or(part_max, |cur| cur.max(part_max)));
    }
    max_cpu_id
        .and_then(|max_id| max_id.checked_add(1))
        .ok_or_else(|| SysError::InvalidCpuSpec(spec.to_owned()))
}

pub fn is_virtax_drops_map_info(
    name_bytes: &[u8],
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> bool {
    let end = name_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_bytes.len());
    let name = &name_bytes[..end];
    name == VIRTAX_DROPS_MAP_NAME.as_bytes()
        && map_type == BPF_MAP_TYPE_PERCPU_ARRAY
        && key_size == 4
        && value_size == 8
        && max_entries == VIRTAX_DROPS_MAX_ENTRIES
}

pub fn aggregate_per_cpu_drops(
    maps: &[(u32, Vec<Vec<u64>>)],
    num_possible_cpus: usize,
    captured_at_ms: u64,
) -> Result<DropsSnapshot, SysError> {
    if num_possible_cpus == 0 {
        return Err(SysError::InvalidCpuSpec("0 CPUs".to_owned()));
    }
    let mut slots = [0u64; VIRTAX_DROPS_SLOTS];
    let mut map_ids = Vec::with_capacity(maps.len());

    for (map_id, per_slot) in maps {
        if per_slot.len() != VIRTAX_DROPS_SLOTS {
            return Err(SysError::InvalidPerCpuData {
                expected_cpus: VIRTAX_DROPS_SLOTS,
                got_len: per_slot.len(),
            });
        }
        map_ids.push(*map_id);
        for (slot_idx, per_cpu) in per_slot.iter().enumerate() {
            if per_cpu.len() != num_possible_cpus {
                return Err(SysError::InvalidPerCpuData {
                    expected_cpus: num_possible_cpus,
                    got_len: per_cpu.len(),
                });
            }
            let sum = per_cpu
                .iter()
                .copied()
                .fold(0u64, |acc, v| acc.saturating_add(v));
            slots[slot_idx] = slots[slot_idx].saturating_add(sum);
        }
    }

    let mut by_reason = BTreeMap::new();
    for (idx, &count) in slots.iter().enumerate() {
        if count > 0 {
            let label = reason::name(idx as u32).to_owned();
            *by_reason.entry(label).or_insert(0) += count;
        }
    }

    Ok(DropsSnapshot {
        captured_at_ms,
        num_possible_cpus,
        map_ids,
        slots,
        by_reason,
    })
}

#[cfg(target_os = "linux")]
pub fn num_possible_cpus() -> Result<usize, SysError> {
    const PATH: &str = "/sys/devices/system/cpu/possible";
    let raw = std::fs::read_to_string(PATH).map_err(|source| SysError::Io {
        path: PATH.to_owned(),
        source,
    })?;
    parse_cpu_range_list(&raw)
}

#[cfg(not(target_os = "linux"))]
pub fn num_possible_cpus() -> Result<usize, SysError> {
    Err(SysError::UnsupportedPlatform(
        "/sys/devices/system/cpu/possible requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub fn read_virtax_drops() -> Result<DropsSnapshot, SysError> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::time::{SystemTime, UNIX_EPOCH};

    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_GET_NEXT_ID: libc::c_long = 12;
    const BPF_MAP_GET_FD_BY_ID: libc::c_long = 14;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

    let cpus = num_possible_cpus()?;
    let mut start_id = 0u32;
    let mut found_maps = Vec::new();

    loop {
        let mut next_attr = BpfAttrGetId {
            id: start_id,
            next_id: 0,
            open_flags: 0,
            _pad: 0,
        };
        // SAFETY: `next_attr` matches the Linux `<linux/bpf.h>` layout for
        // `BPF_MAP_GET_NEXT_ID` with exact size `size_of::<BpfAttrGetId>()`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_GET_NEXT_ID,
                &mut next_attr as *mut BpfAttrGetId,
                size_of::<BpfAttrGetId>() as libc::c_uint,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                break;
            }
            return Err(SysError::BpfSyscallFailed {
                op: "BPF_MAP_GET_NEXT_ID",
                source: err,
            });
        }
        let map_id = next_attr.next_id;
        start_id = map_id;

        let mut fd_attr = BpfAttrGetId {
            id: map_id,
            next_id: 0,
            open_flags: 0,
            _pad: 0,
        };
        // SAFETY: `fd_attr` matches `<linux/bpf.h>` for `BPF_MAP_GET_FD_BY_ID`.
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_GET_FD_BY_ID,
                &mut fd_attr as *mut BpfAttrGetId,
                size_of::<BpfAttrGetId>() as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(SysError::BpfSyscallFailed {
                op: "BPF_MAP_GET_FD_BY_ID",
                source: err,
            });
        }
        // SAFETY: `raw_fd >= 0` is a newly created kernel file descriptor owned by this scope.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as libc::c_int) };

        let mut info = BpfMapInfo::default();
        let mut info_attr = BpfAttrGetInfo {
            bpf_fd: owned_fd.as_raw_fd() as u32,
            info_len: size_of::<BpfMapInfo>() as u32,
            info: &mut info as *mut BpfMapInfo as u64,
        };
        // SAFETY: `owned_fd` is valid and `info_attr.info` points to zeroed `BpfMapInfo`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_OBJ_GET_INFO_BY_FD,
                &mut info_attr as *mut BpfAttrGetInfo,
                size_of::<BpfAttrGetInfo>() as libc::c_uint,
            )
        };
        if rc < 0 {
            return Err(SysError::BpfSyscallFailed {
                op: "BPF_OBJ_GET_INFO_BY_FD",
                source: std::io::Error::last_os_error(),
            });
        }

        if !is_virtax_drops_map_info(
            &info.name,
            info.map_type,
            info.key_size,
            info.value_size,
            info.max_entries,
        ) {
            continue;
        }

        let mut per_slot = Vec::with_capacity(VIRTAX_DROPS_SLOTS);
        for key in 0..VIRTAX_DROPS_MAX_ENTRIES {
            let mut per_cpu = vec![0u64; cpus];
            let mut lookup = BpfAttrLookup {
                map_fd: owned_fd.as_raw_fd() as u32,
                _pad: 0,
                key: &key as *const u32 as u64,
                value: per_cpu.as_mut_ptr() as u64,
                flags: 0,
            };
            // SAFETY: `key` is a valid 4-byte key and `per_cpu` is an 8-byte aligned
            // buffer of `max_possible_cpu_id + 1` `u64` slots matching `value_size == 8`,
            // covering every index written by `bpf_percpu_array_copy` even on sparse CPU masks.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    BPF_MAP_LOOKUP_ELEM,
                    &mut lookup as *mut BpfAttrLookup,
                    size_of::<BpfAttrLookup>() as libc::c_uint,
                )
            };
            if rc < 0 {
                return Err(SysError::BpfSyscallFailed {
                    op: "BPF_MAP_LOOKUP_ELEM",
                    source: std::io::Error::last_os_error(),
                });
            }
            per_slot.push(per_cpu);
        }
        found_maps.push((map_id, per_slot));
    }

    if found_maps.is_empty() {
        return Err(SysError::BpfMapNotFound(VIRTAX_DROPS_MAP_NAME));
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    aggregate_per_cpu_drops(&found_maps, cpus, now_ms)
}

#[cfg(not(target_os = "linux"))]
pub fn read_virtax_drops() -> Result<DropsSnapshot, SysError> {
    Err(SysError::UnsupportedPlatform(
        "BPF_MAP_GET_NEXT_ID requires Linux",
    ))
}
