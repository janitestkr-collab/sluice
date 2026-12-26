use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sluice_proto::pb::virtax::cluster::{Doing, LastCalledOff, Placed};
use sluice_proto::pb::virtax::control::cluster::{EventsRequest, PoolRequest, VersionRequest, event};
use sluice_proto::pb::virtax::control::disk::{
    CopyRequest, FromImageRequest, ListRequest as DiskListRequest, ReadyRequest as DiskReadyRequest,
    RemoveRequest as DiskRemoveRequest,
};
use sluice_proto::pb::virtax::control::fs::{
    Chunk as FsChunk, WriteRequest, WriteStart, write_request,
};
use sluice_proto::pb::virtax::control::machine::{
    CaptureRequest, CreateRequest, GetRequest as MachineGetRequest, HibernateRequest,
    ListRequest as MachineListRequest, RemoveRequest as MachineRemoveRequest, ResizeRequest,
    StartRequest, StopRequest, WakeRequest,
};
use sluice_proto::pb::virtax::control::point::{
    GetRequest as PointGetRequest, ListRequest as PointListRequest, PinRequest,
    ReadyRequest as PointReadyRequest, RemoveRequest as PointRemoveRequest, UnpinRequest,
};
use sluice_proto::pb::virtax::machine::{
    Described, Device, Disk, Egress, FromOci, FromPoint, Inside, Labels, Matching, NetDevice,
    Phase, Pinned, Point, PointDisk, PortOrRange, PortRange, Rule, Rules, Run, Shape, Size, Start,
    Tags, UsesService, device, egress, port_or_range, rule, start,
};
use sluice_proto::{EgressPolicy, VirtaxClient};
use sluice_proxy::InsideTunnelDialer;
use sluice_proxy::connector::VirtaxInsideTunnelDialer;
use tokio::sync::{broadcast, mpsc};

use crate::error::CtrlError;

/// Strict 256 KiB chunk cap for Virtax `Fs.Write` streams to stay well below gRPC frame limits.
pub const FS_WRITE_CHUNK_BYTES: usize = 256 * 1024;

/// Default VM memory allocation (512 MiB) when creating machines without an explicit size override.
pub const DEFAULT_MACHINE_MEMORY_BYTES: u64 = 512 * 1024 * 1024;

/// Default VM vCPU count when creating machines without an explicit size override.
pub const DEFAULT_MACHINE_CPUS: u32 = 1;

/// Ownership and metadata label keys attached to all Sluice-managed Virtax resources.
pub const LABEL_MANAGED: &str = "sluice.managed";
pub const LABEL_SERVICE: &str = "sluice.service";
pub const LABEL_REVISION: &str = "sluice.revision";
pub const LABEL_ROLE: &str = "sluice.role";
pub const LABEL_ORIGIN_POINT: &str = "sluice.origin_point";
pub const LABEL_APP_PORT: &str = "sluice.app_port";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterVersionInfo {
    pub build: String,
    pub rules: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PoolUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub reserve_bytes: u64,
}

impl PoolUsage {
    pub fn usable_bytes(self) -> u64 {
        self.total_bytes.saturating_sub(self.reserve_bytes)
    }

    pub fn utilization(self) -> f64 {
        let usable = self.usable_bytes();
        if usable == 0 {
            return 1.0;
        }
        (self.used_bytes as f64) / (usable as f64)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterEvent {
    MachineCreated {
        at: u64,
        machine: String,
    },
    MachineRemoved {
        at: u64,
        machine: String,
    },
    MachinePhase {
        at: u64,
        machine: String,
        from: Phase,
        to: Phase,
    },
    MachineCalledOff {
        at: u64,
        machine: String,
        why: String,
    },
    PointCaptured {
        at: u64,
        point: String,
        of: String,
    },
    PointReady {
        at: u64,
        point: String,
        of: String,
    },
    PointFailed {
        at: u64,
        point: String,
        of: String,
        why: String,
    },
    PointRemoved {
        at: u64,
        point: String,
        of: String,
    },
    DiskReady {
        at: u64,
        disk: String,
    },
    Other {
        at: u64,
    },
}

/// Guest service attachment threaded into Virtax `FromOci.inside.services` (`UsesService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestServiceSpec {
    pub service: String,
    pub config_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineSource {
    OciDisk {
        disk_id: String,
        cpus: u32,
        memory_bytes: u64,
        command: Vec<String>,
        args: Vec<String>,
        guest_services: Vec<GuestServiceSpec>,
    },
    FromPoint {
        point_id: String,
        disk_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateMachineSpec {
    pub name: String,
    pub source: MachineSource,
    pub network_id: String,
    pub egress: EgressPolicy,
    pub labels: BTreeMap<String, String>,
    pub tags: Vec<String>,
    pub on_worker: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsWriteReport {
    pub machine_id: String,
    pub path: String,
    pub bytes_written: u64,
    pub chunk_count: usize,
    pub max_chunk_bytes: usize,
}

/// Abstract Virtax control plane backend implemented by `GrpcVirtaxBackend` and `InMemoryVirtaxBackend`.
pub trait VirtaxControlBackend: Send + Sync + 'static {
    fn cluster_version(&self) -> BoxFuture<'_, Result<ClusterVersionInfo, CtrlError>>;
    fn cluster_pool(&self) -> BoxFuture<'_, Result<PoolUsage, CtrlError>>;
    fn subscribe_events(
        &self,
        after: Option<u64>,
    ) -> BoxFuture<'_, Result<mpsc::Receiver<ClusterEvent>, CtrlError>>;

    fn create_disk_from_image(
        &self,
        image: &str,
        credential: Option<String>,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>>;
    fn copy_disk(
        &self,
        source_disk_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>>;
    fn wait_disk_ready(&self, disk_id: &str) -> BoxFuture<'_, Result<Disk, CtrlError>>;
    fn list_disks(
        &self,
        unused: Option<bool>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Disk>, CtrlError>>;
    fn remove_disk(&self, disk_id: &str) -> BoxFuture<'_, Result<(), CtrlError>>;

    fn create_machine(&self, spec: CreateMachineSpec) -> BoxFuture<'_, Result<Placed, CtrlError>>;
    fn get_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Placed, CtrlError>>;
    fn list_machines(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Placed>, CtrlError>>;
    fn start_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>>;
    fn stop_machine(
        &self,
        machine_id: &str,
        force: bool,
        grace_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<(), CtrlError>>;
    fn hibernate_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>>;
    fn wake_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>>;
    fn remove_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Vec<String>, CtrlError>>;
    fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> BoxFuture<'_, Result<Placed, CtrlError>>;

    fn capture_point(
        &self,
        machine_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>>;
    fn wait_point_ready(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>>;
    fn pin_point(
        &self,
        point_id: &str,
        workers: Vec<String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>>;
    fn unpin_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>>;
    fn get_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>>;
    fn list_points(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Point>, CtrlError>>;
    fn remove_point(&self, point_id: &str) -> BoxFuture<'_, Result<(), CtrlError>>;

    fn write_file_chunked(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> BoxFuture<'_, Result<FsWriteReport, CtrlError>>;

    fn inside_tunnel_dialer(&self) -> Option<Arc<dyn InsideTunnelDialer>> {
        None
    }
}

/// Extracts the first IPv4 overlay address from a Virtax `Placed` machine description.
pub fn extract_overlay_ip(placed: &Placed) -> Option<Ipv4Addr> {
    let shape = placed.shape.as_ref()?;
    for dev in &shape.devices {
        if let Some(device::Kind::Net(net)) = &dev.kind
            && let Some(raw) = &net.address
        {
            let ip_part = raw.split('/').next().unwrap_or(raw).trim();
            if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// Extracts the first block/boot disk ID from a Virtax `Placed` machine description.
pub fn extract_boot_disk_id(placed: &Placed) -> Option<String> {
    let shape = placed.shape.as_ref()?;
    for dev in &shape.devices {
        if let Some(device::Kind::Block(blk)) = &dev.kind
            && !blk.disk.is_empty()
        {
            return Some(blk.disk.clone());
        }
    }
    None
}

/// Converts Sluice `stop_machine` millisecond grace timeout into Virtax `StopRequest.grace` seconds.
///
/// Virtax interprets `StopRequest.grace` in seconds (`Duration::from_secs`). Force stops send `None`.
pub fn stop_grace_ms_to_secs(force: bool, grace_ms: Option<u64>) -> Option<u64> {
    if force {
        None
    } else {
        grace_ms.map(|ms| ms.div_ceil(1_000))
    }
}

/// Returns `true` when a Virtax machine has settled at `target` (`phase == target && wanted == target`).
pub fn is_machine_settled(placed: &Placed, target: Phase) -> bool {
    placed.phase() == target && placed.wanted() == target
}

/// Polls `Machine.Get` until a Virtax machine reaches settled `target` phase (`phase == wanted == target`).
///
/// Fails fast if waiting for `Phase::Running` and the machine is called off, exits, or settles `Stopped`.
pub async fn wait_for_machine_phase(
    backend: &dyn VirtaxControlBackend,
    machine_id: &str,
    target: Phase,
    timeout: Duration,
) -> Result<Placed, CtrlError> {
    let deadline = Instant::now() + timeout;
    loop {
        let placed = backend.get_machine(machine_id).await?;
        if is_machine_settled(&placed, target) {
            return Ok(placed);
        }
        if target == Phase::Running {
            if let Some(called_off) = placed.called_off {
                return Err(CtrlError::BackendRpc {
                    op: "Machine.WaitRunning",
                    detail: format!(
                        "machine {machine_id} start was called off: {}",
                        called_off.why
                    ),
                });
            }
            if let Some(ended) = placed.ended {
                return Err(CtrlError::BackendRpc {
                    op: "Machine.WaitRunning",
                    detail: format!("machine {machine_id} exited before Running: {ended:?}"),
                });
            }
            if is_machine_settled(&placed, Phase::Stopped) {
                return Err(CtrlError::BackendRpc {
                    op: "Machine.WaitRunning",
                    detail: format!("machine {machine_id} settled Stopped instead of Running"),
                });
            }
        }
        if Instant::now() >= deadline {
            return Err(CtrlError::BackendRpc {
                op: "Machine.WaitPhase",
                detail: format!(
                    "machine {machine_id} did not reach settled {target:?} within {}ms (phase={:?}, wanted={:?})",
                    timeout.as_millis(),
                    placed.phase(),
                    placed.wanted()
                ),
            });
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Stops a Virtax machine, awaits settled `Phase::Stopped`, removes the machine, and deletes any left disks.
pub async fn stop_and_remove_machine_settled(
    backend: &dyn VirtaxControlBackend,
    machine_id: &str,
    force: bool,
    grace_ms: Option<u64>,
    stop_timeout: Duration,
) -> Result<Vec<String>, CtrlError> {
    let current = match backend.get_machine(machine_id).await {
        Ok(m) => m,
        Err(CtrlError::MachineNotFound(_)) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    if !is_machine_settled(&current, Phase::Stopped) {
        if let Err(err) = backend.stop_machine(machine_id, force, grace_ms).await
            && !matches!(err, CtrlError::MachineNotFound(_))
        {
            tracing::warn!(machine_id, %err, force, "Machine.Stop returned error during teardown");
        }
        if wait_for_machine_phase(backend, machine_id, Phase::Stopped, stop_timeout)
            .await
            .is_err()
            && !force
        {
            tracing::warn!(
                machine_id,
                "graceful stop did not settle in time; escalating to force stop"
            );
            let _ = backend.stop_machine(machine_id, true, None).await;
            wait_for_machine_phase(backend, machine_id, Phase::Stopped, Duration::from_secs(10))
                .await?;
        }
    }

    let left_disks = match backend.remove_machine(machine_id).await {
        Ok(disks) => disks,
        Err(CtrlError::MachineNotFound(_)) => Vec::new(),
        Err(err) => {
            tracing::warn!(machine_id, %err, "Machine.Remove failed after stop");
            return Err(err);
        }
    };

    let mut removed_disks = Vec::new();
    for disk_id in left_disks {
        match backend.remove_disk(&disk_id).await {
            Ok(()) => removed_disks.push(disk_id),
            Err(CtrlError::DiskNotFound(_)) => {}
            Err(err) => {
                tracing::warn!(machine_id, %disk_id, %err, "failed to remove left disk after Machine.Remove");
            }
        }
    }
    Ok(removed_disks)
}

fn build_inside_oci(
    command: Vec<String>,
    args: Vec<String>,
    guest_services: Vec<GuestServiceSpec>,
) -> Option<Inside> {
    let run = if command.is_empty() && args.is_empty() {
        None
    } else {
        Some(Run {
            command,
            args,
            workdir: None,
            user: None,
            when_it_ends: None,
            stop_signal: None,
        })
    };
    let services: Vec<UsesService> = guest_services
        .into_iter()
        .filter(|gs| !gs.service.trim().is_empty())
        .map(|gs| UsesService {
            service: gs.service,
            config: gs.config_json,
        })
        .collect();
    if run.is_none() && services.is_empty() {
        None
    } else {
        Some(Inside {
            run,
            environment: None,
            services,
        })
    }
}

/// Converts a Sluice `EgressPolicy` into a Virtax protobuf `Egress` configuration, validating
/// rule protocols, CIDRs, and port ranges before encoding.
///
/// Virtax eBPF treats `Egress::Rules([])` as default-ALLOW; deny-all and empty `Rules` MUST
/// fail closed as `Everything(false)`, and wildcard ports (`0..=0`) MUST be encoded as an empty
/// `ports` vector (not `Port(0)`). Unknown protocol strings or invalid CIDRs are rejected with
/// `CtrlError::InvalidArgument` rather than silently widening to all IP protocols.
pub fn try_to_virtax_egress(policy: &EgressPolicy) -> Result<Egress, CtrlError> {
    match policy {
        EgressPolicy::All => Ok(Egress {
            egress: Some(egress::Egress::Everything(true)),
        }),
        EgressPolicy::None => Ok(Egress {
            egress: Some(egress::Egress::Everything(false)),
        }),
        EgressPolicy::Rules { rules } => {
            if rules.is_empty() {
                return Ok(Egress {
                    egress: Some(egress::Egress::Everything(false)),
                });
            }
            let mut mapped = Vec::with_capacity(rules.len());
            for r in rules {
                if !sluice_proto::is_valid_cidr(&r.cidr) {
                    return Err(CtrlError::InvalidArgument(format!(
                        "invalid egress rule CIDR {:?} (expected valid IPv4 or IPv6 addr/prefix_len)",
                        r.cidr
                    )));
                }
                let protocol = match r.protocol.to_ascii_lowercase().as_str() {
                    "" | "any" => None,
                    "tcp" => Some(rule::Protocol::Tcp as i32),
                    "udp" => Some(rule::Protocol::Udp as i32),
                    "icmp" => Some(rule::Protocol::Icmp as i32),
                    _ => {
                        return Err(CtrlError::InvalidArgument(format!(
                            "unsupported egress rule protocol {:?} (expected one of \"\", \"any\", \"tcp\", \"udp\", \"icmp\")",
                            r.protocol
                        )));
                    }
                };
                let all_ports = r.port_start == 0 && r.port_end == 0;
                let valid_range =
                    r.port_start > 0 && r.port_end > 0 && r.port_start <= r.port_end;
                if !all_ports && !valid_range {
                    return Err(CtrlError::InvalidArgument(format!(
                        "invalid egress rule port range {}..={}",
                        r.port_start, r.port_end
                    )));
                }
                let action = if r.allow {
                    rule::Action::Allow as i32
                } else {
                    rule::Action::Deny as i32
                };
                let ports = if all_ports {
                    Vec::new()
                } else if r.port_start == r.port_end {
                    vec![PortOrRange {
                        port_or_range: Some(port_or_range::PortOrRange::Port(u32::from(
                            r.port_start,
                        ))),
                    }]
                } else {
                    vec![PortOrRange {
                        port_or_range: Some(port_or_range::PortOrRange::Ports(PortRange {
                            from: u32::from(r.port_start),
                            to: u32::from(r.port_end),
                        })),
                    }]
                };
                mapped.push(Rule {
                    action,
                    to: r.cidr.clone(),
                    protocol,
                    ports,
                });
            }
            Ok(Egress {
                egress: Some(egress::Egress::Rules(Rules { rules: mapped })),
            })
        }
    }
}

/// Converts a Sluice `EgressPolicy` into a Virtax protobuf `Egress` configuration, failing closed
/// to `Everything(false)` on empty `Rules` or any invalid rule protocol/CIDR/port range.
///
/// Production machine creation calls [`try_to_virtax_egress`] to return an explicit
/// `CtrlError::InvalidArgument` on invalid rules.
pub fn to_virtax_egress(policy: &EgressPolicy) -> Egress {
    match try_to_virtax_egress(policy) {
        Ok(egress) => egress,
        Err(err) => {
            tracing::error!(
                %err,
                "invalid egress policy passed to to_virtax_egress; failing closed to Everything(false)"
            );
            Egress {
                egress: Some(egress::Egress::Everything(false)),
            }
        }
    }
}

fn build_described(
    name: Option<String>,
    labels: BTreeMap<String, String>,
    tags: Vec<String>,
) -> Described {
    Described {
        name,
        labels: Some(Labels {
            labels: labels.into_iter().collect(),
        }),
        tags: if tags.is_empty() {
            None
        } else {
            Some(Tags { tags })
        },
    }
}

fn map_machine_rpc_err(op: &'static str, machine_id: &str, status: tonic::Status) -> CtrlError {
    if status.code() == tonic::Code::NotFound {
        CtrlError::MachineNotFound(machine_id.to_owned())
    } else {
        CtrlError::BackendRpc {
            op,
            detail: status.to_string(),
        }
    }
}

fn map_point_rpc_err(op: &'static str, point_id: &str, status: tonic::Status) -> CtrlError {
    if status.code() == tonic::Code::NotFound {
        CtrlError::PointNotFound(point_id.to_owned())
    } else {
        CtrlError::BackendRpc {
            op,
            detail: status.to_string(),
        }
    }
}

fn map_disk_rpc_err(op: &'static str, disk_id: &str, status: tonic::Status) -> CtrlError {
    if status.code() == tonic::Code::NotFound {
        CtrlError::DiskNotFound(disk_id.to_owned())
    } else {
        CtrlError::BackendRpc {
            op,
            detail: status.to_string(),
        }
    }
}

/// Real gRPC Virtax control backend speaking portless `:7400` / `https://` via `VirtaxClient`.
#[derive(Clone)]
pub struct GrpcVirtaxBackend {
    client: VirtaxClient,
}

impl GrpcVirtaxBackend {
    pub fn new(client: VirtaxClient) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &VirtaxClient {
        &self.client
    }
}

impl VirtaxControlBackend for GrpcVirtaxBackend {
    fn cluster_version(&self) -> BoxFuture<'_, Result<ClusterVersionInfo, CtrlError>> {
        let mut client = self.client.cluster();
        Box::pin(async move {
            let ans = client
                .version(VersionRequest {})
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Cluster.Version",
                    detail: s.to_string(),
                })?
                .into_inner();
            Ok(ClusterVersionInfo {
                build: ans.build,
                rules: ans.rules,
            })
        })
    }

    fn cluster_pool(&self) -> BoxFuture<'_, Result<PoolUsage, CtrlError>> {
        let mut client = self.client.cluster();
        Box::pin(async move {
            let ans = client
                .pool(PoolRequest {})
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Cluster.Pool",
                    detail: s.to_string(),
                })?
                .into_inner();
            let total_bytes = ans
                .volumes
                .iter()
                .fold(0u64, |acc, v| acc.saturating_add(v.size));
            let used_bytes = ans
                .volumes
                .iter()
                .fold(0u64, |acc, v| acc.saturating_add(v.used));
            Ok(PoolUsage {
                total_bytes,
                used_bytes,
                reserve_bytes: ans.reserve,
            })
        })
    }

    fn subscribe_events(
        &self,
        after: Option<u64>,
    ) -> BoxFuture<'_, Result<mpsc::Receiver<ClusterEvent>, CtrlError>> {
        let mut client = self.client.cluster();
        Box::pin(async move {
            let mut stream = client
                .events(EventsRequest {
                    after,
                    follow: Some(true),
                    machine: None,
                    node: None,
                })
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Cluster.Events",
                    detail: s.to_string(),
                })?
                .into_inner();

            let (tx, rx) = mpsc::channel(256);
            tokio::spawn(async move {
                while let Ok(Some(ev)) = stream.message().await {
                    let mapped = match ev.what {
                        Some(event::What::MachineCreated(m)) => ClusterEvent::MachineCreated {
                            at: ev.at,
                            machine: m.machine,
                        },
                        Some(event::What::MachineRemoved(m)) => ClusterEvent::MachineRemoved {
                            at: ev.at,
                            machine: m.machine,
                        },
                        Some(event::What::MachinePhase(m)) => ClusterEvent::MachinePhase {
                            at: ev.at,
                            machine: m.machine,
                            from: Phase::try_from(m.from).unwrap_or(Phase::Stopped),
                            to: Phase::try_from(m.to).unwrap_or(Phase::Stopped),
                        },
                        Some(event::What::MachineCalledOff(m)) => ClusterEvent::MachineCalledOff {
                            at: ev.at,
                            machine: m.machine,
                            why: m.why,
                        },
                        Some(event::What::PointCaptured(p)) => ClusterEvent::PointCaptured {
                            at: ev.at,
                            point: p.point,
                            of: p.of,
                        },
                        Some(event::What::PointReady(p)) => ClusterEvent::PointReady {
                            at: ev.at,
                            point: p.point,
                            of: p.of,
                        },
                        Some(event::What::PointFailed(p)) => ClusterEvent::PointFailed {
                            at: ev.at,
                            point: p.point,
                            of: p.of,
                            why: p.why,
                        },
                        Some(event::What::PointRemoved(p)) => ClusterEvent::PointRemoved {
                            at: ev.at,
                            point: p.point,
                            of: p.of,
                        },
                        Some(event::What::DiskReady(d)) => ClusterEvent::DiskReady {
                            at: ev.at,
                            disk: d.disk,
                        },
                        _ => ClusterEvent::Other { at: ev.at },
                    };
                    if tx.send(mapped).await.is_err() {
                        break;
                    }
                }
            });

            Ok(rx)
        })
    }

    fn create_disk_from_image(
        &self,
        image: &str,
        credential: Option<String>,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let mut client = self.client.disk();
        let req = FromImageRequest {
            image: image.to_owned(),
            credentials: None,
            credential: credential.filter(|c| !c.trim().is_empty()),
            described: Some(build_described(name, labels, Vec::new())),
            architecture: None,
        };
        Box::pin(async move {
            Ok(client
                .from_image(req)
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Disk.FromImage",
                    detail: s.to_string(),
                })?
                .into_inner())
        })
    }

    fn copy_disk(
        &self,
        source_disk_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let mut client = self.client.disk();
        let source_id = source_disk_id.to_owned();
        let req = CopyRequest {
            disk: source_id.clone(),
            described: Some(build_described(name, labels, Vec::new())),
        };
        Box::pin(async move {
            Ok(client
                .copy(req)
                .await
                .map_err(|s| map_disk_rpc_err("Disk.Copy", &source_id, s))?
                .into_inner())
        })
    }

    fn wait_disk_ready(&self, disk_id: &str) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let mut client = self.client.disk();
        let target_id = disk_id.to_owned();
        let req = DiskReadyRequest {
            disk: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .ready(req)
                .await
                .map_err(|s| map_disk_rpc_err("Disk.Ready", &target_id, s))?
                .into_inner())
        })
    }

    fn list_disks(
        &self,
        unused: Option<bool>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Disk>, CtrlError>> {
        let mut client = self.client.disk();
        let req = DiskListRequest {
            frozen: None,
            unused,
            matching: Some(Matching {
                name: None,
                labels: labels.into_iter().collect(),
                tags: Vec::new(),
            }),
        };
        Box::pin(async move {
            Ok(client
                .list(req)
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Disk.List",
                    detail: s.to_string(),
                })?
                .into_inner()
                .disks)
        })
    }

    fn remove_disk(&self, disk_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.disk();
        let target_id = disk_id.to_owned();
        let req = DiskRemoveRequest {
            disk: target_id.clone(),
        };
        Box::pin(async move {
            client
                .remove(req)
                .await
                .map_err(|s| map_disk_rpc_err("Disk.Remove", &target_id, s))?;
            Ok(())
        })
    }

    fn create_machine(&self, spec: CreateMachineSpec) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let mut client = self.client.machine();
        let (start_from, src_point_id, src_disk_id) = match spec.source {
            MachineSource::OciDisk {
                disk_id,
                cpus,
                memory_bytes,
                command,
                args,
                guest_services,
            } => (
                start::From::Oci(FromOci {
                    disk: disk_id.clone(),
                    size: Some(Size {
                        cpus,
                        memory: memory_bytes,
                        most: None,
                    }),
                    inside: build_inside_oci(command, args, guest_services),
                    interrupt_controller: None,
                }),
                None,
                Some(disk_id),
            ),
            MachineSource::FromPoint { point_id, disk_id } => (
                start::From::Point(FromPoint {
                    point: point_id.clone(),
                    disk: disk_id.clone(),
                }),
                Some(point_id),
                Some(disk_id),
            ),
        };

        let egress = match try_to_virtax_egress(&spec.egress) {
            Ok(egress) => egress,
            Err(err) => return Box::pin(async move { Err(err) }),
        };

        let net_device = Device {
            kind: Some(device::Kind::Net(NetDevice {
                name: "eth0".to_owned(),
                network: spec.network_id,
                address: None,
                egress: Some(egress),
                names: Vec::new(),
                scope: None,
            })),
        };

        let req = CreateRequest {
            start: Some(Start {
                from: Some(start_from),
            }),
            described: Some(build_described(Some(spec.name), spec.labels, spec.tags)),
            devices: vec![net_device],
            on: spec.on_worker,
        };

        Box::pin(async move {
            Ok(client
                .create(req)
                .await
                .map_err(|s| {
                    if s.code() == tonic::Code::NotFound {
                        let msg = s.message().to_ascii_lowercase();
                        if let Some(ref pt) = src_point_id
                            && msg.contains("point")
                        {
                            return CtrlError::PointNotFound(pt.clone());
                        }
                        if let Some(ref dsk) = src_disk_id
                            && msg.contains("disk")
                        {
                            return CtrlError::DiskNotFound(dsk.clone());
                        }
                    }
                    CtrlError::BackendRpc {
                        op: "Machine.Create",
                        detail: s.to_string(),
                    }
                })?
                .into_inner())
        })
    }

    fn get_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = MachineGetRequest {
            machine: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .get(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Get", &target_id, s))?
                .into_inner())
        })
    }

    fn list_machines(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Placed>, CtrlError>> {
        let mut client = self.client.machine();
        let req = MachineListRequest {
            on: None,
            phase: None,
            kind: None,
            network: None,
            disk: None,
            matching: Some(Matching {
                name: None,
                labels: labels.into_iter().collect(),
                tags: Vec::new(),
            }),
        };
        Box::pin(async move {
            Ok(client
                .list(req)
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Machine.List",
                    detail: s.to_string(),
                })?
                .into_inner()
                .machines)
        })
    }

    fn start_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = StartRequest {
            machine: target_id.clone(),
        };
        Box::pin(async move {
            client
                .start(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Start", &target_id, s))?;
            Ok(())
        })
    }

    fn stop_machine(
        &self,
        machine_id: &str,
        force: bool,
        grace_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = StopRequest {
            machine: target_id.clone(),
            force: Some(force),
            grace: stop_grace_ms_to_secs(force, grace_ms),
        };
        Box::pin(async move {
            client
                .stop(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Stop", &target_id, s))?;
            Ok(())
        })
    }

    fn hibernate_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = HibernateRequest {
            machine: target_id.clone(),
        };
        Box::pin(async move {
            client
                .hibernate(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Hibernate", &target_id, s))?;
            Ok(())
        })
    }

    fn wake_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = WakeRequest {
            machine: target_id.clone(),
        };
        Box::pin(async move {
            client
                .wake(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Wake", &target_id, s))?;
            Ok(())
        })
    }

    fn remove_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Vec<String>, CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = MachineRemoveRequest {
            machine: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .remove(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Remove", &target_id, s))?
                .into_inner()
                .left)
        })
    }

    fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = ResizeRequest {
            machine: target_id.clone(),
            cpus,
            memory: memory_bytes,
        };
        Box::pin(async move {
            Ok(client
                .resize(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Resize", &target_id, s))?
                .into_inner())
        })
    }

    fn capture_point(
        &self,
        machine_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let mut client = self.client.machine();
        let target_id = machine_id.to_owned();
        let req = CaptureRequest {
            machine: target_id.clone(),
            described: Some(build_described(name, labels, Vec::new())),
        };
        Box::pin(async move {
            Ok(client
                .capture(req)
                .await
                .map_err(|s| map_machine_rpc_err("Machine.Capture", &target_id, s))?
                .into_inner())
        })
    }

    fn wait_point_ready(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let mut client = self.client.point();
        let target_id = point_id.to_owned();
        let req = PointReadyRequest {
            point: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .ready(req)
                .await
                .map_err(|s| map_point_rpc_err("Point.Ready", &target_id, s))?
                .into_inner())
        })
    }

    fn pin_point(
        &self,
        point_id: &str,
        workers: Vec<String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let mut client = self.client.point();
        let target_id = point_id.to_owned();
        let req = PinRequest {
            point: target_id.clone(),
            on: workers,
        };
        Box::pin(async move {
            Ok(client
                .pin(req)
                .await
                .map_err(|s| map_point_rpc_err("Point.Pin", &target_id, s))?
                .into_inner())
        })
    }

    fn unpin_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let mut client = self.client.point();
        let target_id = point_id.to_owned();
        let req = UnpinRequest {
            point: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .unpin(req)
                .await
                .map_err(|s| map_point_rpc_err("Point.Unpin", &target_id, s))?
                .into_inner())
        })
    }

    fn get_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let mut client = self.client.point();
        let target_id = point_id.to_owned();
        let req = PointGetRequest {
            point: target_id.clone(),
        };
        Box::pin(async move {
            Ok(client
                .get(req)
                .await
                .map_err(|s| map_point_rpc_err("Point.Get", &target_id, s))?
                .into_inner())
        })
    }

    fn list_points(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Point>, CtrlError>> {
        let mut client = self.client.point();
        let req = PointListRequest {
            of: None,
            matching: Some(Matching {
                name: None,
                labels: labels.into_iter().collect(),
                tags: Vec::new(),
            }),
        };
        Box::pin(async move {
            Ok(client
                .list(req)
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Point.List",
                    detail: s.to_string(),
                })?
                .into_inner()
                .points)
        })
    }

    fn remove_point(&self, point_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let mut client = self.client.point();
        let target_id = point_id.to_owned();
        let req = PointRemoveRequest {
            point: target_id.clone(),
        };
        Box::pin(async move {
            client
                .remove(req)
                .await
                .map_err(|s| map_point_rpc_err("Point.Remove", &target_id, s))?;
            Ok(())
        })
    }

    fn write_file_chunked(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> BoxFuture<'_, Result<FsWriteReport, CtrlError>> {
        let mut client = self.client.fs();
        let machine = machine_id.to_owned();
        let path_owned = path.to_owned();
        let payload = data.to_vec();

        Box::pin(async move {
            let mut messages = Vec::with_capacity(1 + payload.len().div_ceil(FS_WRITE_CHUNK_BYTES));
            messages.push(WriteRequest {
                request: Some(write_request::Request::Start(WriteStart {
                    machine: machine.clone(),
                    path: path_owned.as_bytes().to_vec(),
                    mode,
                    size: Some(payload.len() as u64),
                    user: None,
                })),
            });

            let mut chunk_count = 0usize;
            let mut max_chunk_bytes = 0usize;
            for chunk in payload.chunks(FS_WRITE_CHUNK_BYTES) {
                chunk_count += 1;
                max_chunk_bytes = max_chunk_bytes.max(chunk.len());
                messages.push(WriteRequest {
                    request: Some(write_request::Request::Chunk(FsChunk {
                        bytes: chunk.to_vec(),
                    })),
                });
            }

            let entry = client
                .write(tokio_stream::iter(messages))
                .await
                .map_err(|s| CtrlError::BackendRpc {
                    op: "Fs.Write",
                    detail: s.to_string(),
                })?
                .into_inner();

            Ok(FsWriteReport {
                machine_id: machine,
                path: path_owned,
                bytes_written: entry.size.max(payload.len() as u64),
                chunk_count,
                max_chunk_bytes,
            })
        })
    }

    fn inside_tunnel_dialer(&self) -> Option<Arc<dyn InsideTunnelDialer>> {
        Some(Arc::new(VirtaxInsideTunnelDialer::new(self.client.clone())))
    }
}

/// Call counters and telemetry recorded by `InMemoryVirtaxBackend` for deterministic tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackendMetrics {
    pub wake_calls: usize,
    pub hibernate_calls: usize,
    pub start_calls: usize,
    pub stop_calls: usize,
    pub last_stop_grace_secs: Option<u64>,
    pub last_disk_credential: Option<String>,
    pub remove_machine_calls: usize,
    pub capture_calls: usize,
    pub pin_calls: usize,
    pub unpin_calls: usize,
    pub remove_point_calls: usize,
    pub disk_copy_calls: usize,
    pub remove_disk_calls: usize,
    pub from_point_create_calls: usize,
    pub resize_calls: usize,
    pub point_operations: Vec<String>,
    pub fs_write_chunks: Vec<usize>,
}

struct InMemoryState {
    next_id: u64,
    next_ip_host: u16,
    event_seq: u64,
    version: ClusterVersionInfo,
    pool: PoolUsage,
    default_overlay_ip: Option<Ipv4Addr>,
    omit_overlay_ip: bool,
    async_phase_delay: Duration,
    disks: HashMap<String, Disk>,
    machines: HashMap<String, Placed>,
    machine_disks: HashMap<String, Vec<String>>,
    points: HashMap<String, Point>,
    point_unready_until_wait: bool,
    fail_drill_points: HashMap<String, String>,
    fail_all_restore_drills: Option<String>,
    fail_pre_copied_from_point: bool,
    fail_hibernate_error: Option<String>,
    fail_wake_error: Option<String>,
    written_files: HashMap<(String, String), Vec<u8>>,
    metrics: BackendMetrics,
    tunnel_dialer: Option<Arc<dyn InsideTunnelDialer>>,
    event_tx: broadcast::Sender<ClusterEvent>,
}

/// Deterministic in-memory Virtax cluster backend for unit and integration testing.
#[derive(Clone)]
pub struct InMemoryVirtaxBackend {
    state: Arc<Mutex<InMemoryState>>,
}

impl std::fmt::Debug for InMemoryVirtaxBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryVirtaxBackend")
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryVirtaxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryVirtaxBackend {
    pub fn new() -> Self {
        let (event_tx, _) = broadcast::channel(512);
        Self {
            state: Arc::new(Mutex::new(InMemoryState {
                next_id: 1,
                next_ip_host: 10,
                event_seq: 1,
                version: ClusterVersionInfo {
                    build: "v0.1.20".to_owned(),
                    rules: 10,
                },
                pool: PoolUsage {
                    total_bytes: 64 * 1024 * 1024 * 1024,
                    used_bytes: 8 * 1024 * 1024 * 1024,
                    reserve_bytes: 4 * 1024 * 1024 * 1024,
                },
                default_overlay_ip: None,
                omit_overlay_ip: false,
                async_phase_delay: Duration::ZERO,
                disks: HashMap::new(),
                machines: HashMap::new(),
                machine_disks: HashMap::new(),
                points: HashMap::new(),
                point_unready_until_wait: true,
                fail_drill_points: HashMap::new(),
                fail_all_restore_drills: None,
                fail_pre_copied_from_point: false,
                fail_hibernate_error: None,
                fail_wake_error: None,
                written_files: HashMap::new(),
                metrics: BackendMetrics::default(),
                tunnel_dialer: None,
                event_tx,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InMemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_pool_usage(&self, usage: PoolUsage) {
        self.lock().pool = usage;
    }

    pub fn set_default_overlay_ip(&self, ip: Option<Ipv4Addr>) {
        self.lock().default_overlay_ip = ip;
    }

    pub fn set_omit_overlay_ip(&self, omit: bool) {
        self.lock().omit_overlay_ip = omit;
    }

    pub fn set_async_phase_delay(&self, delay: Duration) {
        self.lock().async_phase_delay = delay;
    }

    pub fn set_fail_all_restore_drills(&self, reason: Option<String>) {
        self.lock().fail_all_restore_drills = reason;
    }

    pub fn fail_restore_drill_for_point(&self, point_id: impl Into<String>, reason: impl Into<String>) {
        self.lock()
            .fail_drill_points
            .insert(point_id.into(), reason.into());
    }

    pub fn set_fail_pre_copied_from_point(&self, fail: bool) {
        self.lock().fail_pre_copied_from_point = fail;
    }

    pub fn set_fail_hibernate(&self, reason: Option<String>) {
        self.lock().fail_hibernate_error = reason;
    }

    pub fn set_fail_wake(&self, reason: Option<String>) {
        self.lock().fail_wake_error = reason;
    }

    pub fn set_inside_tunnel_dialer(&self, dialer: Option<Arc<dyn InsideTunnelDialer>>) {
        self.lock().tunnel_dialer = dialer;
    }

    pub fn metrics(&self) -> BackendMetrics {
        self.lock().metrics.clone()
    }

    pub fn written_file(&self, machine_id: &str, path: &str) -> Option<Vec<u8>> {
        self.lock()
            .written_files
            .get(&(machine_id.to_owned(), path.to_owned()))
            .cloned()
    }

    pub fn point_count(&self) -> usize {
        self.lock().points.len()
    }

    pub fn machine_count(&self) -> usize {
        self.lock().machines.len()
    }

    pub fn disk_count(&self) -> usize {
        self.lock().disks.len()
    }

    pub fn insert_orphan_disk(&self, disk_id: &str, labels: BTreeMap<String, String>) {
        let mut st = self.lock();
        st.disks.insert(
            disk_id.to_owned(),
            Disk {
                id: disk_id.to_owned(),
                size: 512 * 1024 * 1024,
                ready: true,
                frozen: false,
                name: disk_id.to_owned(),
                labels: labels.into_iter().collect(),
                ..Default::default()
            },
        );
    }

    pub fn insert_raw_point(&self, point: Point) {
        self.lock().points.insert(point.id.clone(), point);
    }

    pub fn set_machine_phase(&self, machine_id: &str, phase: Phase) {
        let mut st = self.lock();
        if let Some(m) = st.machines.get_mut(machine_id) {
            let from = Phase::try_from(m.phase).unwrap_or(Phase::Stopped);
            m.phase = phase as i32;
            m.wanted = phase as i32;
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                at,
                machine: machine_id.to_owned(),
                from,
                to: phase,
            });
        }
    }
}

impl InMemoryState {
    fn next_id(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}_{id:04}")
    }

    fn next_event_seq(&mut self) -> u64 {
        let seq = self.event_seq;
        self.event_seq += 1;
        seq
    }

    fn alloc_ip(&mut self) -> Ipv4Addr {
        if let Some(ip) = self.default_overlay_ip {
            return ip;
        }
        let host = self.next_ip_host;
        self.next_ip_host = self.next_ip_host.saturating_add(1);
        let third = ((host / 250) % 250) as u8;
        let fourth = ((host % 250) + 2) as u8;
        Ipv4Addr::new(10, 64, third, fourth)
    }

    fn is_disk_in_use(&self, disk_id: &str) -> bool {
        self.machine_disks
            .values()
            .any(|list| list.iter().any(|d| d == disk_id))
            || self
                .points
                .values()
                .any(|p| p.disks.iter().any(|pd| pd.disk == disk_id))
    }
}

fn ready_err<T: Send + 'static>(err: CtrlError) -> BoxFuture<'static, Result<T, CtrlError>> {
    Box::pin(async move { Err(err) })
}

fn labels_match(actual: &HashMap<String, String>, filter: &BTreeMap<String, String>) -> bool {
    filter
        .iter()
        .all(|(k, v)| actual.get(k).is_some_and(|av| av == v))
}

impl VirtaxControlBackend for InMemoryVirtaxBackend {
    fn cluster_version(&self) -> BoxFuture<'_, Result<ClusterVersionInfo, CtrlError>> {
        let info = self.lock().version.clone();
        Box::pin(async move { Ok(info) })
    }

    fn cluster_pool(&self) -> BoxFuture<'_, Result<PoolUsage, CtrlError>> {
        let pool = self.lock().pool;
        Box::pin(async move { Ok(pool) })
    }

    fn subscribe_events(
        &self,
        _after: Option<u64>,
    ) -> BoxFuture<'_, Result<mpsc::Receiver<ClusterEvent>, CtrlError>> {
        let mut rx_bcast = self.lock().event_tx.subscribe();
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            while let Ok(ev) = rx_bcast.recv().await {
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
        });
        Box::pin(async move { Ok(rx) })
    }

    fn create_disk_from_image(
        &self,
        image: &str,
        credential: Option<String>,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let res = {
            let mut st = self.lock();
            st.metrics.last_disk_credential = credential.filter(|c| !c.trim().is_empty());
            let id = st.next_id("dsk");
            let disk = Disk {
                id: id.clone(),
                size: 1024 * 1024 * 1024,
                ready: true,
                frozen: false,
                name: name.unwrap_or_else(|| format!("img-{image}")),
                labels: labels.into_iter().collect(),
                ..Default::default()
            };
            st.disks.insert(id.clone(), disk.clone());
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::DiskReady { at, disk: id });
            Ok(disk)
        };
        Box::pin(async move { res })
    }

    fn copy_disk(
        &self,
        source_disk_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(src) = st.disks.get(source_disk_id).cloned() else {
                return ready_err(CtrlError::DiskNotFound(source_disk_id.to_owned()));
            };
            if !src.ready {
                return ready_err(CtrlError::BackendRpc {
                    op: "Disk.Copy",
                    detail: format!("source disk {source_disk_id} is not ready"),
                });
            }
            st.metrics.disk_copy_calls += 1;
            let id = st.next_id("dsk");
            let disk = Disk {
                id: id.clone(),
                size: src.size,
                ready: true,
                frozen: false,
                name: name.unwrap_or_else(|| format!("copy-{}", src.id)),
                labels: labels.into_iter().collect(),
                ..Default::default()
            };
            st.disks.insert(id.clone(), disk.clone());
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::DiskReady { at, disk: id });
            Ok(disk)
        };
        Box::pin(async move { res })
    }

    fn wait_disk_ready(&self, disk_id: &str) -> BoxFuture<'_, Result<Disk, CtrlError>> {
        let res = self
            .lock()
            .disks
            .get(disk_id)
            .cloned()
            .ok_or_else(|| CtrlError::DiskNotFound(disk_id.to_owned()));
        Box::pin(async move { res })
    }

    fn list_disks(
        &self,
        unused: Option<bool>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Disk>, CtrlError>> {
        let res = {
            let st = self.lock();
            let mut out: Vec<Disk> = st
                .disks
                .values()
                .filter(|d| labels_match(&d.labels, &labels))
                .filter(|d| match unused {
                    Some(true) => !st.is_disk_in_use(&d.id),
                    Some(false) => st.is_disk_in_use(&d.id),
                    None => true,
                })
                .cloned()
                .collect();
            out.sort_by(|a, b| a.id.cmp(&b.id));
            out
        };
        Box::pin(async move { Ok(res) })
    }

    fn remove_disk(&self, disk_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let res = {
            let mut st = self.lock();
            if st.is_disk_in_use(disk_id) {
                Err(CtrlError::BackendRpc {
                    op: "Disk.Remove",
                    detail: format!("disk {disk_id} is still in use"),
                })
            } else if st.disks.remove(disk_id).is_some() {
                st.metrics.remove_disk_calls += 1;
                Ok(())
            } else {
                Err(CtrlError::DiskNotFound(disk_id.to_owned()))
            }
        };
        Box::pin(async move { res })
    }

    fn create_machine(&self, spec: CreateMachineSpec) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let egress = match try_to_virtax_egress(&spec.egress) {
            Ok(egress) => egress,
            Err(err) => return ready_err(err),
        };
        let state_arc = Arc::clone(&self.state);
        let res = {
            let mut st = self.lock();
            let (cpus, memory, boot_disk_id, from_point_id, inside) = match &spec.source {
                MachineSource::OciDisk {
                    disk_id,
                    cpus,
                    memory_bytes,
                    command,
                    args,
                    guest_services,
                } => {
                    if !st.disks.contains_key(disk_id) {
                        return ready_err(CtrlError::DiskNotFound(disk_id.clone()));
                    }
                    (
                        *cpus,
                        *memory_bytes,
                        disk_id.clone(),
                        None,
                        build_inside_oci(command.clone(), args.clone(), guest_services.clone()),
                    )
                }
                MachineSource::FromPoint { point_id, disk_id } => {
                    let Some(pt) = st.points.get(point_id).cloned() else {
                        return ready_err(CtrlError::PointNotFound(point_id.clone()));
                    };
                    if !pt.ready {
                        return ready_err(CtrlError::PointNotReady {
                            point_id: point_id.clone(),
                            reason: "point is not ready".to_owned(),
                        });
                    }
                    let Some(disk) = st.disks.get(disk_id).cloned() else {
                        return ready_err(CtrlError::DiskNotFound(disk_id.clone()));
                    };
                    if st.fail_pre_copied_from_point
                        && disk.labels.get(LABEL_ROLE).map(String::as_str) == Some("disk-bank")
                    {
                        return ready_err(CtrlError::BackendRpc {
                            op: "Machine.Create",
                            detail: "pre-copied disk-bank disk rejected by FromPoint".to_owned(),
                        });
                    }
                    st.metrics.from_point_create_calls += 1;
                    let (cpus, mem) = pt
                        .shape
                        .as_ref()
                        .map(|s| (s.cpus.max(1), s.memory.max(128 * 1024 * 1024)))
                        .unwrap_or((DEFAULT_MACHINE_CPUS, DEFAULT_MACHINE_MEMORY_BYTES));
                    (cpus, mem, disk_id.clone(), Some(point_id.clone()), pt.inside)
                }
            };

            let id = st.next_id("mch");
            let ip_opt = if st.omit_overlay_ip {
                None
            } else {
                Some(st.alloc_ip().to_string())
            };
            let block_dev = Device {
                kind: Some(device::Kind::Block(
                    sluice_proto::pb::virtax::machine::BlockDevice {
                        name: "vda".to_owned(),
                        disk: boot_disk_id.clone(),
                        mount_at: None,
                    },
                )),
            };
            let net_dev = Device {
                kind: Some(device::Kind::Net(NetDevice {
                    name: "eth0".to_owned(),
                    network: spec.network_id,
                    address: ip_opt,
                    egress: Some(egress),
                    names: Vec::new(),
                    scope: None,
                })),
            };

            // Simulate Virtax v0.1.20 auto-start (`wanted = Running`) and boot-failure `called_off`.
            let failure_reason = from_point_id.as_ref().and_then(|origin| {
                st.fail_drill_points.get(origin).cloned().or_else(|| {
                    (spec.labels.get(LABEL_ROLE).map(String::as_str) == Some("drill"))
                        .then(|| st.fail_all_restore_drills.clone())
                        .flatten()
                })
            });

            let delay = st.async_phase_delay;
            let (initial_phase, initial_wanted, called_off) = if let Some(why) = failure_reason {
                (
                    Phase::Stopped,
                    Phase::Stopped,
                    Some(LastCalledOff {
                        doing: Doing::Start as i32,
                        why,
                        at: None,
                    }),
                )
            } else if delay.is_zero() {
                (Phase::Running, Phase::Running, None)
            } else {
                (Phase::Stopped, Phase::Running, None)
            };

            let placed = Placed {
                id: id.clone(),
                shape: Some(Shape {
                    cpus,
                    memory,
                    most: None,
                    kind: 0,
                    devices: vec![block_dev, net_dev],
                }),
                inside,
                on: spec.on_worker.or_else(|| Some("worker-0".to_owned())),
                phase: initial_phase as i32,
                wanted: initial_wanted as i32,
                name: spec.name,
                labels: spec.labels.into_iter().collect(),
                tags: spec.tags,
                from: from_point_id,
                called_off,
                ..Default::default()
            };
            st.machine_disks.insert(id.clone(), vec![boot_disk_id]);
            st.machines.insert(id.clone(), placed.clone());
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::MachineCreated {
                at,
                machine: id.clone(),
            });
            if initial_phase == Phase::Running {
                let at2 = st.next_event_seq();
                let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                    at: at2,
                    machine: id,
                    from: Phase::Stopped,
                    to: Phase::Running,
                });
            } else if initial_wanted == Phase::Running {
                let machine_id = id;
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut st = state_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(m) = st.machines.get_mut(&machine_id)
                        && m.wanted() == Phase::Running
                        && m.phase() == Phase::Stopped
                    {
                        m.phase = Phase::Running as i32;
                        let at2 = st.next_event_seq();
                        let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                            at: at2,
                            machine: machine_id,
                            from: Phase::Stopped,
                            to: Phase::Running,
                        });
                    }
                });
            }
            Ok(placed)
        };
        Box::pin(async move { res })
    }

    fn get_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let res = self
            .lock()
            .machines
            .get(machine_id)
            .cloned()
            .ok_or_else(|| CtrlError::MachineNotFound(machine_id.to_owned()));
        Box::pin(async move { res })
    }

    fn list_machines(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Placed>, CtrlError>> {
        let res = {
            let st = self.lock();
            let mut out: Vec<Placed> = st
                .machines
                .values()
                .filter(|m| labels_match(&m.labels, &labels))
                .cloned()
                .collect();
            out.sort_by(|a, b| a.id.cmp(&b.id));
            out
        };
        Box::pin(async move { Ok(res) })
    }

    fn start_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(m) = st.machines.get(machine_id).cloned() else {
                return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
            };
            // Match upstream Virtax v0.1.20 `apply.rs:3457`: must be settled AND `wanted == Stopped`.
            if !is_machine_settled(&m, Phase::Stopped) {
                return ready_err(CtrlError::BackendRpc {
                    op: "Machine.Start",
                    detail: format!(
                        "virtax.machine.WrongPhase: phase={:?} wanted={:?}",
                        m.phase(),
                        m.wanted()
                    ),
                });
            }
            if let Some(ref origin) = m.from {
                if let Some(reason) = st.fail_drill_points.get(origin).cloned() {
                    return ready_err(CtrlError::BackendRpc {
                        op: "Machine.Start",
                        detail: reason,
                    });
                }
                if m.labels.get(LABEL_ROLE).map(String::as_str) == Some("drill")
                    && let Some(reason) = st.fail_all_restore_drills.clone()
                {
                    return ready_err(CtrlError::BackendRpc {
                        op: "Machine.Start",
                        detail: reason,
                    });
                }
            }
            let from = m.phase();
            if let Some(entry) = st.machines.get_mut(machine_id) {
                entry.phase = Phase::Running as i32;
                entry.wanted = Phase::Running as i32;
                entry.called_off = None;
            }
            st.metrics.start_calls += 1;
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                at,
                machine: machine_id.to_owned(),
                from,
                to: Phase::Running,
            });
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn stop_machine(
        &self,
        machine_id: &str,
        force: bool,
        grace_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<(), CtrlError>> {
        let state_arc = Arc::clone(&self.state);
        let res = {
            let mut st = self.lock();
            let delay = st.async_phase_delay;
            let from = {
                let Some(m) = st.machines.get(machine_id) else {
                    return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
                };
                m.phase()
            };
            st.metrics.stop_calls += 1;
            st.metrics.last_stop_grace_secs = stop_grace_ms_to_secs(force, grace_ms);
            if delay.is_zero() || from == Phase::Stopped {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.phase = Phase::Stopped as i32;
                    m.wanted = Phase::Stopped as i32;
                }
                let at = st.next_event_seq();
                let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                    at,
                    machine: machine_id.to_owned(),
                    from,
                    to: Phase::Stopped,
                });
            } else {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.wanted = Phase::Stopped as i32;
                }
                let machine_owned = machine_id.to_owned();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut st = state_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = st.machines.get_mut(&machine_owned)
                        && entry.wanted() == Phase::Stopped
                        && entry.phase() != Phase::Stopped
                    {
                        let prev = entry.phase();
                        entry.phase = Phase::Stopped as i32;
                        let at = st.next_event_seq();
                        let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                            at,
                            machine: machine_owned,
                            from: prev,
                            to: Phase::Stopped,
                        });
                    }
                });
            }
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn hibernate_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let state_arc = Arc::clone(&self.state);
        let res = {
            let mut st = self.lock();
            if let Some(reason) = st.fail_hibernate_error.clone() {
                return ready_err(CtrlError::BackendRpc {
                    op: "Machine.Hibernate",
                    detail: reason,
                });
            }
            let delay = st.async_phase_delay;
            let from = {
                let Some(m) = st.machines.get(machine_id) else {
                    return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
                };
                // Match upstream Virtax v0.1.20 `apply.rs:908`: must be settled `Phase::Running`.
                if !is_machine_settled(m, Phase::Running) {
                    return ready_err(CtrlError::BackendRpc {
                        op: "Machine.Hibernate",
                        detail: format!(
                            "virtax.machine.WrongPhase: phase={:?} wanted={:?}",
                            m.phase(),
                            m.wanted()
                        ),
                    });
                }
                m.phase()
            };
            st.metrics.hibernate_calls += 1;
            if delay.is_zero() {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.phase = Phase::Hibernated as i32;
                    m.wanted = Phase::Hibernated as i32;
                }
                let at = st.next_event_seq();
                let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                    at,
                    machine: machine_id.to_owned(),
                    from,
                    to: Phase::Hibernated,
                });
            } else {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.wanted = Phase::Hibernated as i32;
                }
                let machine_owned = machine_id.to_owned();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut st = state_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = st.machines.get_mut(&machine_owned)
                        && entry.wanted() == Phase::Hibernated
                        && entry.phase() != Phase::Hibernated
                    {
                        let prev = entry.phase();
                        entry.phase = Phase::Hibernated as i32;
                        let at = st.next_event_seq();
                        let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                            at,
                            machine: machine_owned,
                            from: prev,
                            to: Phase::Hibernated,
                        });
                    }
                });
            }
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn wake_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let state_arc = Arc::clone(&self.state);
        let res = {
            let mut st = self.lock();
            if let Some(reason) = st.fail_wake_error.clone() {
                return ready_err(CtrlError::BackendRpc {
                    op: "Machine.Wake",
                    detail: reason,
                });
            }
            let delay = st.async_phase_delay;
            let from = {
                let Some(m) = st.machines.get(machine_id) else {
                    return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
                };
                if !is_machine_settled(m, Phase::Hibernated) {
                    return ready_err(CtrlError::BackendRpc {
                        op: "Machine.Wake",
                        detail: format!(
                            "virtax.machine.WrongPhase: phase={:?} wanted={:?}",
                            m.phase(),
                            m.wanted()
                        ),
                    });
                }
                m.phase()
            };
            st.metrics.wake_calls += 1;
            if delay.is_zero() {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.phase = Phase::Running as i32;
                    m.wanted = Phase::Running as i32;
                }
                let at = st.next_event_seq();
                let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                    at,
                    machine: machine_id.to_owned(),
                    from,
                    to: Phase::Running,
                });
            } else {
                if let Some(m) = st.machines.get_mut(machine_id) {
                    m.wanted = Phase::Running as i32;
                }
                let machine_owned = machine_id.to_owned();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut st = state_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = st.machines.get_mut(&machine_owned)
                        && entry.wanted() == Phase::Running
                        && entry.phase() != Phase::Running
                    {
                        let prev = entry.phase();
                        entry.phase = Phase::Running as i32;
                        let at = st.next_event_seq();
                        let _ = st.event_tx.send(ClusterEvent::MachinePhase {
                            at,
                            machine: machine_owned,
                            from: prev,
                            to: Phase::Running,
                        });
                    }
                });
            }
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn remove_machine(&self, machine_id: &str) -> BoxFuture<'_, Result<Vec<String>, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(m) = st.machines.get(machine_id) else {
                return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
            };
            // Match upstream Virtax v0.1.20 `apply.rs:3302`: must be settled `Phase::Stopped`.
            if !is_machine_settled(m, Phase::Stopped) {
                return ready_err(CtrlError::BackendRpc {
                    op: "Machine.Remove",
                    detail: format!(
                        "virtax.machine.WrongPhase: phase={:?} wanted={:?}",
                        m.phase(),
                        m.wanted()
                    ),
                });
            }
            st.machines.remove(machine_id);
            st.metrics.remove_machine_calls += 1;
            let left = st.machine_disks.remove(machine_id).unwrap_or_default();
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::MachineRemoved {
                at,
                machine: machine_id.to_owned(),
            });
            Ok(left)
        };
        Box::pin(async move { res })
    }

    fn resize_machine(
        &self,
        machine_id: &str,
        cpus: Option<u32>,
        memory_bytes: Option<u64>,
    ) -> BoxFuture<'_, Result<Placed, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(m) = st.machines.get_mut(machine_id) else {
                return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
            };
            if let Some(shape) = m.shape.as_mut() {
                if let Some(c) = cpus {
                    shape.cpus = c;
                }
                if let Some(mem) = memory_bytes {
                    shape.memory = mem;
                }
            }
            let updated = m.clone();
            st.metrics.resize_calls += 1;
            Ok(updated)
        };
        Box::pin(async move { res })
    }

    fn capture_point(
        &self,
        machine_id: &str,
        name: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(m) = st.machines.get(machine_id).cloned() else {
                return ready_err(CtrlError::MachineNotFound(machine_id.to_owned()));
            };
            st.metrics.capture_calls += 1;
            let pt_id = st.next_id("pnt");
            let frozen_disk_id = st.next_id("dsk_frz");
            let mut disk_labels = labels.clone();
            disk_labels.insert(LABEL_ROLE.to_owned(), "point-frozen".to_owned());
            let frozen_disk = Disk {
                id: frozen_disk_id.clone(),
                size: 1024 * 1024 * 1024,
                ready: !st.point_unready_until_wait,
                frozen: true,
                name: format!("frozen-{pt_id}"),
                labels: disk_labels.into_iter().collect(),
                ..Default::default()
            };
            st.disks.insert(frozen_disk_id.clone(), frozen_disk);

            let point = Point {
                id: pt_id.clone(),
                of: machine_id.to_owned(),
                shape: m.shape,
                disks: vec![PointDisk {
                    name: "vda".to_owned(),
                    disk: frozen_disk_id,
                }],
                ready: !st.point_unready_until_wait,
                name: name.unwrap_or_else(|| pt_id.clone()),
                labels: labels.into_iter().collect(),
                ..Default::default()
            };
            st.points.insert(pt_id.clone(), point.clone());
            st.metrics.point_operations.push(format!("capture:{pt_id}"));
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::PointCaptured {
                at,
                point: pt_id,
                of: machine_id.to_owned(),
            });
            Ok(point)
        };
        Box::pin(async move { res })
    }

    fn wait_point_ready(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(mut pt) = st.points.get(point_id).cloned() else {
                return ready_err(CtrlError::PointNotFound(point_id.to_owned()));
            };
            pt.ready = true;
            for pd in &pt.disks {
                if let Some(d) = st.disks.get_mut(&pd.disk) {
                    d.ready = true;
                }
            }
            st.points.insert(point_id.to_owned(), pt.clone());
            st.metrics.point_operations.push(format!("ready:{point_id}"));
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::PointReady {
                at,
                point: pt.id.clone(),
                of: pt.of.clone(),
            });
            Ok(pt)
        };
        Box::pin(async move { res })
    }

    fn pin_point(
        &self,
        point_id: &str,
        workers: Vec<String>,
    ) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(pt) = st.points.get_mut(point_id) else {
                return ready_err(CtrlError::PointNotFound(point_id.to_owned()));
            };
            let on = if workers.is_empty() {
                vec!["worker-0".to_owned()]
            } else {
                workers.clone()
            };
            pt.pinned = Some(Pinned {
                workers: on.len() as u32,
                on,
                waiting: None,
                to: workers,
            });
            let cloned = pt.clone();
            st.metrics.pin_calls += 1;
            st.metrics.point_operations.push(format!("pin:{point_id}"));
            Ok(cloned)
        };
        Box::pin(async move { res })
    }

    fn unpin_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(pt) = st.points.get_mut(point_id) else {
                return ready_err(CtrlError::PointNotFound(point_id.to_owned()));
            };
            pt.pinned = None;
            let cloned = pt.clone();
            st.metrics.unpin_calls += 1;
            st.metrics.point_operations.push(format!("unpin:{point_id}"));
            Ok(cloned)
        };
        Box::pin(async move { res })
    }

    fn get_point(&self, point_id: &str) -> BoxFuture<'_, Result<Point, CtrlError>> {
        let res = self
            .lock()
            .points
            .get(point_id)
            .cloned()
            .ok_or_else(|| CtrlError::PointNotFound(point_id.to_owned()));
        Box::pin(async move { res })
    }

    fn list_points(
        &self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<Vec<Point>, CtrlError>> {
        let res = {
            let st = self.lock();
            let mut out: Vec<Point> = st
                .points
                .values()
                .filter(|p| labels_match(&p.labels, &labels))
                .cloned()
                .collect();
            out.sort_by(|a, b| a.id.cmp(&b.id));
            out
        };
        Box::pin(async move { Ok(res) })
    }

    fn remove_point(&self, point_id: &str) -> BoxFuture<'_, Result<(), CtrlError>> {
        let res = {
            let mut st = self.lock();
            let Some(pt) = st.points.get(point_id).cloned() else {
                return ready_err(CtrlError::PointNotFound(point_id.to_owned()));
            };
            if pt.pinned.is_some() {
                return ready_err(CtrlError::BackendRpc {
                    op: "Point.Remove",
                    detail: format!("point {point_id} is still pinned; unpin first"),
                });
            }
            st.points.remove(point_id);
            st.metrics.remove_point_calls += 1;
            st.metrics.point_operations.push(format!("remove:{point_id}"));
            let at = st.next_event_seq();
            let _ = st.event_tx.send(ClusterEvent::PointRemoved {
                at,
                point: pt.id,
                of: pt.of,
            });
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn write_file_chunked(
        &self,
        machine_id: &str,
        path: &str,
        data: &[u8],
        _mode: Option<u32>,
    ) -> BoxFuture<'_, Result<FsWriteReport, CtrlError>> {
        let machine = machine_id.to_owned();
        let path_owned = path.to_owned();
        let bytes = data.to_vec();
        let res = {
            let mut st = self.lock();
            if !st.machines.contains_key(&machine) {
                Err(CtrlError::MachineNotFound(machine))
            } else {
                let mut reassembled = Vec::with_capacity(bytes.len());
                let mut chunk_count = 0usize;
                let mut max_chunk_bytes = 0usize;
                for chunk in bytes.chunks(FS_WRITE_CHUNK_BYTES) {
                    chunk_count += 1;
                    max_chunk_bytes = max_chunk_bytes.max(chunk.len());
                    st.metrics.fs_write_chunks.push(chunk.len());
                    reassembled.extend_from_slice(chunk);
                }
                let written = reassembled.len() as u64;
                st.written_files
                    .insert((machine.clone(), path_owned.clone()), reassembled);
                Ok(FsWriteReport {
                    machine_id: machine,
                    path: path_owned,
                    bytes_written: written,
                    chunk_count,
                    max_chunk_bytes,
                })
            }
        };
        Box::pin(async move { res })
    }

    fn inside_tunnel_dialer(&self) -> Option<Arc<dyn InsideTunnelDialer>> {
        self.lock().tunnel_dialer.clone()
    }
}
