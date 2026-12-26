use std::mem::{align_of, offset_of, size_of};

pub use sluice_proto::CowPhysicalDelta;
use sluice_proto::{CowRegionEntry, CowSnapshot};

use crate::error::SysError;

pub const VIRTAX_CONTROL_PATH: &str = "/dev/virtax-control";
pub const VIRTAX_ABI_SYSFS_PATH: &str = "/sys/module/virtax_host/parameters/abi";

pub const PAGE_SIZE: u64 = 4096;
pub const NAME_SIZE: usize = 64;
pub const PATH_SIZE: usize = 4096;
pub const MOST_LAYERS: usize = 64;
pub const ABI_VERSION: u32 = 2;
pub const VIRTAX_IOCTL_MAGIC: u8 = b'x';
pub const MAX_REGION_PAGES: usize = 1024;

pub type Name = [u8; NAME_SIZE];
pub type Path = [u8; PATH_SIZE];

pub const FAILURE_NONE: u32 = 0;
pub const FAILURE_NO_SUCH_LAYER: u32 = 1;
pub const FAILURE_NO_SUCH_REGION: u32 = 2;
pub const FAILURE_LAYER_EXISTS: u32 = 3;
pub const FAILURE_NOT_SHARED: u32 = 4;
pub const FAILURE_NO_SUCH_MEMORY: u32 = 5;
pub const FAILURE_LAYER_IN_USE: u32 = 6;
pub const FAILURE_REGION_IN_USE: u32 = 7;
pub const FAILURE_LAYER_INCOMPLETE: u32 = 8;
pub const FAILURE_NOT_TOGETHER: u32 = 9;
pub const FAILURE_NO_ROOM: u32 = 10;

pub const LAYER_PROVIDED: u32 = 0;
pub const LAYER_SHARED: u32 = 1;
pub const LAYER_OWN: u32 = 2;
pub const TAKE_OPEN: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Layer {
    pub name: Name,
    pub is: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub name: Name,
    pub size: u64,
    pub depth: u32,
    pub reserved: u32,
    pub chain: [Layer; MOST_LAYERS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pages {
    pub from: u64,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub in_memory: u64,
    pub put_away: u64,
    pub room: u64,
    pub layers: u64,
    pub regions: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub region: Name,
    pub own: Name,
    pub memory: Name,
    pub size: u64,
    pub held: u64,
    pub away: u64,
    pub taken: u32,
    pub mapped: u32,
}

impl Default for Listed {
    fn default() -> Self {
        Self {
            region: [0; NAME_SIZE],
            own: [0; NAME_SIZE],
            memory: [0; NAME_SIZE],
            size: 0,
            held: 0,
            away: 0,
            taken: 0,
            mapped: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regions {
    pub entries: u64,
    pub capacity: u64,
    pub from: u64,
    pub count: u64,
    pub total: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Holds {
    pub layer: Name,
    pub runs: u64,
    pub capacity: u64,
    pub count: u64,
    pub failure: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Open {
    pub layer: Name,
    pub size: u64,
    pub failure: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Runs {
    pub runs: u64,
    pub capacity: u64,
    pub count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Take {
    pub memory: Name,
    pub size: u64,
    pub failure: u32,
    pub mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Release {
    pub first: u64,
    pub count: u64,
    pub released: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Written {
    pub region: Name,
    pub runs: u64,
    pub capacity: u64,
    pub count: u64,
    pub from: u64,
    pub next: u64,
    pub failure: u32,
    pub reserved: u32,
}

pub const fn iowr(magic: u8, nr: u8, size: usize) -> u32 {
    (3u32 << 30) | ((size as u32) << 16) | ((magic as u32) << 8) | (nr as u32)
}

pub const IOCTL_HELD: u32 = iowr(VIRTAX_IOCTL_MAGIC, 12, size_of::<Held>());
pub const IOCTL_REGIONS: u32 = iowr(VIRTAX_IOCTL_MAGIC, 16, size_of::<Regions>());

// Compile-time ABI v2 layout & ioctl encoding assertions matching Virtax worker/kernel/c/abi.h and worker/kernel/zig/abi.zig (MIT option of GPL-2.0-only OR MIT).
const _: () = {
    assert!(size_of::<Held>() == 40);
    assert!(align_of::<Held>() == 8);
    assert!(offset_of!(Held, in_memory) == 0);
    assert!(offset_of!(Held, put_away) == 8);
    assert!(offset_of!(Held, room) == 16);
    assert!(offset_of!(Held, layers) == 24);
    assert!(offset_of!(Held, regions) == 32);

    assert!(size_of::<Listed>() == 224);
    assert!(align_of::<Listed>() == 8);
    assert!(offset_of!(Listed, region) == 0);
    assert!(offset_of!(Listed, own) == 64);
    assert!(offset_of!(Listed, memory) == 128);
    assert!(offset_of!(Listed, size) == 192);
    assert!(offset_of!(Listed, held) == 200);
    assert!(offset_of!(Listed, away) == 208);
    assert!(offset_of!(Listed, taken) == 216);
    assert!(offset_of!(Listed, mapped) == 220);

    assert!(size_of::<Regions>() == 40);
    assert!(align_of::<Regions>() == 8);
    assert!(offset_of!(Regions, entries) == 0);
    assert!(offset_of!(Regions, capacity) == 8);
    assert!(offset_of!(Regions, from) == 16);
    assert!(offset_of!(Regions, count) == 24);
    assert!(offset_of!(Regions, total) == 32);

    assert!(size_of::<Layer>() == 72);
    assert!(size_of::<Region>() == 4688);
    assert!(size_of::<Pages>() == 16);
    assert!(size_of::<Holds>() == 96);
    assert!(size_of::<Open>() == 80);
    assert!(size_of::<Runs>() == 24);
    assert!(size_of::<Take>() == 80);
    assert!(size_of::<Release>() == 24);
    assert!(size_of::<Written>() == 112);

    assert!(IOCTL_HELD == 0xC028_780C);
    assert!(IOCTL_REGIONS == 0xC028_7810);
};

pub fn parse_abi_version(raw: &str) -> Result<u32, SysError> {
    let trimmed = raw.trim();
    let parsed: u32 = trimmed
        .parse()
        .map_err(|_| SysError::InvalidAbiValue(trimmed.to_owned()))?;
    if parsed != ABI_VERSION {
        return Err(SysError::AbiMismatch {
            expected: ABI_VERSION,
            found: parsed,
        });
    }
    Ok(parsed)
}

pub fn c_name_to_string(raw: &Name) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub fn name_from_str(s: &str) -> Name {
    let mut out = [0u8; NAME_SIZE];
    let bytes = s.as_bytes();
    let len = bytes.len().min(NAME_SIZE.saturating_sub(1));
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

pub fn extract_machine_id(memory_name: &str) -> Option<String> {
    if let Some(id) = memory_name.strip_prefix("virtax-")
        && id.starts_with("mch_")
    {
        return Some(id.to_owned());
    }
    if memory_name.starts_with("mch_") {
        return Some(memory_name.to_owned());
    }
    None
}

pub fn build_cow_snapshot(
    abi_version: u32,
    held: &Held,
    listed: &[Listed],
    captured_at_ms: u64,
) -> CowSnapshot {
    let regions = listed
        .iter()
        .map(|entry| {
            let memory = c_name_to_string(&entry.memory);
            let machine_id = extract_machine_id(&memory);
            CowRegionEntry {
                region: c_name_to_string(&entry.region),
                own_layer: c_name_to_string(&entry.own),
                memory,
                machine_id,
                size_bytes: entry.size,
                held_bytes: entry.held.saturating_mul(PAGE_SIZE),
                away_bytes: entry.away.saturating_mul(PAGE_SIZE),
                taken: entry.taken != 0,
                mapped: entry.mapped != 0,
            }
        })
        .collect();

    CowSnapshot {
        abi_version,
        captured_at_ms,
        in_memory_bytes: held.in_memory,
        put_away_bytes: held.put_away,
        room_bytes: held.room,
        layers: held.layers,
        regions_total: held.regions,
        regions,
    }
}

/// Computes physical host RAM growth (`Held.in_memory`) and per-VM private dirty deltas
/// between a `baseline` and `current` `CowSnapshot`.
pub fn cow_physical_delta(
    current: &CowSnapshot,
    baseline: &CowSnapshot,
    machine_ids: &[&str],
    single_vm_in_memory_delta: Option<u64>,
) -> CowPhysicalDelta {
    current.physical_delta_since(baseline, machine_ids, single_vm_in_memory_delta)
}

/// Paginates `IOCTL_REGIONS`-style responses with a hard `MAX_REGION_PAGES` iteration cap
/// so a misbehaving or growing `total` cannot trigger unbounded memory growth.
pub fn collect_region_pages<F>(mut fetch_page: F) -> Result<Vec<Listed>, SysError>
where
    F: FnMut(u64, &mut [Listed]) -> Result<(usize, u64), SysError>,
{
    const PAGE_CAP: usize = 256;
    let mut page = vec![Listed::default(); PAGE_CAP];
    let mut all_listed = Vec::new();
    let mut from = 0u64;

    for _ in 0..MAX_REGION_PAGES {
        let (raw_count, total) = fetch_page(from, &mut page)?;
        let got = raw_count.min(PAGE_CAP);
        all_listed.extend_from_slice(&page[..got]);
        from = from.saturating_add(got as u64);
        if got == 0 || from >= total {
            return Ok(all_listed);
        }
    }

    Err(SysError::IoctlFailed {
        name: "VIRTAX_CONTROL_REGIONS",
        source: std::io::Error::other(format!(
            "region pagination exceeded MAX_REGION_PAGES ({MAX_REGION_PAGES})"
        )),
    })
}

#[cfg(target_os = "linux")]
pub fn read_abi_version() -> Result<u32, SysError> {
    let raw = std::fs::read_to_string(VIRTAX_ABI_SYSFS_PATH).map_err(|source| SysError::Io {
        path: VIRTAX_ABI_SYSFS_PATH.to_owned(),
        source,
    })?;
    parse_abi_version(&raw)
}

#[cfg(not(target_os = "linux"))]
pub fn read_abi_version() -> Result<u32, SysError> {
    Err(SysError::UnsupportedPlatform(
        "virtax_host ABI sysfs parameter requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub fn read_cow_snapshot() -> Result<CowSnapshot, SysError> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    let abi_version = read_abi_version()?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(VIRTAX_CONTROL_PATH)
        .map_err(|source| SysError::Io {
            path: VIRTAX_CONTROL_PATH.to_owned(),
            source,
        })?;
    let fd = file.as_raw_fd();

    let mut held = Held::default();
    // SAFETY: `fd` is a valid open descriptor for `/dev/virtax-control`, `IOCTL_HELD`
    // encodes `_IOWR('x', 12, 40)` verified at compile time against ABI v2, and `&mut held`
    // points to a properly aligned 40-byte `Held` struct.
    let rc = unsafe { libc::ioctl(fd, IOCTL_HELD as libc::Ioctl, &mut held) };
    if rc < 0 {
        return Err(SysError::IoctlFailed {
            name: "VIRTAX_CONTROL_HELD",
            source: std::io::Error::last_os_error(),
        });
    }

    let all_listed = collect_region_pages(|from, page| {
        let mut req = Regions {
            entries: page.as_mut_ptr() as u64,
            capacity: page.len() as u64,
            from,
            count: 0,
            total: 0,
        };
        // SAFETY: `fd` is open on `/dev/virtax-control`, `IOCTL_REGIONS` encodes
        // `_IOWR('x', 16, 40)`, and `req.entries` points to `page.len()` initialized
        // 224-byte `Listed` structs valid for the duration of the ioctl call.
        let rc = unsafe { libc::ioctl(fd, IOCTL_REGIONS as libc::Ioctl, &mut req) };
        if rc < 0 {
            return Err(SysError::IoctlFailed {
                name: "VIRTAX_CONTROL_REGIONS",
                source: std::io::Error::last_os_error(),
            });
        }
        Ok((req.count as usize, req.total))
    })?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    Ok(build_cow_snapshot(abi_version, &held, &all_listed, now_ms))
}

#[cfg(not(target_os = "linux"))]
pub fn read_cow_snapshot() -> Result<CowSnapshot, SysError> {
    Err(SysError::UnsupportedPlatform(
        "/dev/virtax-control ioctls require Linux",
    ))
}
