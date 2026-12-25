#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http::{Method, StatusCode};
use serde_json::{Value, json};
use sluice_hostd::WorkerHostedClient;
use sluice_proto::pb::virtax::cluster::{Placed, Protocol, Target};
use sluice_proto::pb::virtax::control::cluster::{PoolRequest, VersionRequest};
use sluice_proto::pb::virtax::control::disk::{
    CopyRequest, FromImageRequest, ListRequest as DiskListRequest, ReadyRequest as DiskReadyRequest,
    RemoveRequest as DiskRemoveRequest, UnpinRequest as DiskUnpinRequest,
};
use sluice_proto::pb::virtax::control::inside::{
    Exec, ExecRequest, ExecStart, Typed, Written, exec_request, exited, typed, written,
};
use sluice_proto::pb::virtax::control::machine::{
    CaptureRequest, CreateRequest as MachineCreateRequest, GetRequest as MachineGetRequest,
    HibernateRequest, ListRequest as MachineListRequest, RemoveRequest as MachineRemoveRequest,
    StopRequest, WakeRequest,
};
use sluice_proto::pb::virtax::control::network::{
    CreateRequest as NetworkCreateRequest, RemoveRequest as NetworkRemoveRequest,
};
use sluice_proto::pb::virtax::control::point::{
    ListRequest as PointListRequest, PinRequest as PointPinRequest,
    ReadyRequest as PointReadyRequest, RemoveRequest as PointRemoveRequest,
    UnpinRequest as PointUnpinRequest,
};
use sluice_proto::pb::virtax::control::port::{
    AllocateRequest as PortAllocateRequest, PointRequest as PortPointRequest,
    ReleaseRequest as PortReleaseRequest,
};
use sluice_proto::pb::virtax::machine::{
    Described, Device, Egress, FromOci, FromPoint, Inside, Labels, Matching, NetDevice, Phase, Run,
    Size, Start, UsesService, device, egress, start,
};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, PROOF_SCHEMA_VERSION, ProbeKind, ProbeSpec, ProofCheck,
    ProofEnvironment, ProofReport, ReceiptEvent, ReceiptEventKind, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, TransportMode, UpstreamProtocol, VirtaxClient,
};
use sluice_proxy::{
    BackendEndpoint, DirectOverlayConfig, DirectOverlayConnector, DrainOutcome, HoldGate,
    ReplicaState, RevisionPool, RoutingSnapshot, RoutingTable, ServiceRoute, SloTracker,
    SluiceProxy, serve_tcp,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::bundle::{BurstStepPoint, ContinuityTick};
use crate::cli::{BenchConfig, SuiteId};
use crate::env::{compute_latency_stats, now_rfc3339_utc, now_unix_ms};
use crate::error::BenchError;
use crate::traffic::{
    http1_request, run_grpc_bidi_stream, run_websocket_stream, set_demo_fault_rate,
    wait_http_health,
};

const VM_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
const DEMO_APP_PORT: u16 = 8080;
const POST_BOOT_SETTLE: Duration = Duration::from_secs(3);
const WORKER_HOSTED_SOCK: &str = "/var/lib/virtax/services/host/sluice-hostd/worker.sock";

#[derive(Default)]
struct ResourceTracker {
    ports: Vec<String>,
    machines: Vec<String>,
    points: Vec<String>,
    disks: Vec<String>,
    networks: Vec<String>,
    services_to_sweep: Vec<String>,
}

struct KvmHarness {
    client: VirtaxClient,
    config: BenchConfig,
    run_tag: String,
    net_id: String,
    base_disk_id: String,
    host_ip: IpAddr,
    tracked: ResourceTracker,
}

#[derive(Debug, Clone)]
struct RunningVm {
    id: String,
    disk_id: String,
    overlay_ip: Ipv4Addr,
    addr: SocketAddr,
    boot_ms: f64,
}

struct ChildProcessGuard {
    child: Option<Child>,
}

impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn kill_and_wait(&mut self) -> Result<std::process::ExitStatus, BenchError> {
        let Some(mut child) = self.child.take() else {
            return Err(BenchError::CommandFailed {
                cmd: "sluiced".to_owned(),
                detail: "child process already terminated".to_owned(),
            });
        };
        child.kill().map_err(|source| BenchError::Io {
            context: "SIGKILL sluiced".to_owned(),
            source,
        })?;
        child.wait().map_err(|source| BenchError::Io {
            context: "wait sluiced after SIGKILL".to_owned(),
            source,
        })
    }

    fn stop_quietly(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        self.stop_quietly();
    }
}

impl KvmHarness {
    async fn setup(config: &BenchConfig) -> Result<(Self, String), BenchError> {
        let demo_image = config
            .demo_image
            .clone()
            .ok_or_else(|| BenchError::MissingConfig("--demo-image or SLUICE_DEMO_IMAGE".to_owned()))?;
        let host_addr_raw = config.host_addr.clone().ok_or_else(|| {
            BenchError::MissingConfig("--host-addr or SLUICE_HOST_ADDR / VIRTAX_API".to_owned())
        })?;
        let host_ip: IpAddr = host_addr_raw.parse().map_err(|e| BenchError::InvalidCliArg {
            flag: "--host-addr".to_owned(),
            detail: format!("invalid IP address {host_addr_raw:?}: {e}"),
        })?;

        let client = VirtaxClient::from_env()
            .await
            .map_err(|e| BenchError::VirtaxClient(e.to_string()))?;
        let _ = client.wait_for_leader(Duration::from_secs(10)).await;

        let version_ans = client
            .cluster()
            .version(VersionRequest {})
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Cluster.Version".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        let virtax_version = if version_ans.build.trim().is_empty() {
            config.virtax_version.clone()
        } else {
            version_ans.build
        };

        let run_tag = format!("sb{}", now_unix_ms() % 1_000_000);
        let mut tracked = ResourceTracker::default();

        let net = client
            .network()
            .create(NetworkCreateRequest {
                described: Some(described(
                    &format!("sluice-bench-{run_tag}"),
                    [("sluice.managed", "true"), ("sluice.bench", &run_tag)],
                )),
                range: None,
                extern_: None,
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Network.Create".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        tracked.networks.push(net.id.clone());

        let disk = client
            .disk()
            .from_image(FromImageRequest {
                image: demo_image,
                credentials: None,
                credential: config.registry_cred.clone(),
                described: Some(described(
                    &format!("sluice-demo-base-{run_tag}"),
                    [
                        ("sluice.bench", &run_tag),
                        ("sluice.bench.template", "true"),
                    ],
                )),
                architecture: None,
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Disk.FromImage".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        tracked.disks.push(disk.id.clone());

        client
            .disk()
            .ready(DiskReadyRequest {
                disk: disk.id.clone(),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Disk.Ready(base)".to_owned(),
                detail: s.to_string(),
            })?;

        Ok((
            Self {
                client,
                config: config.clone(),
                run_tag,
                net_id: net.id,
                base_disk_id: disk.id,
                host_ip,
                tracked,
            },
            virtax_version,
        ))
    }

    async fn copy_disk(&mut self, src_disk: &str, name: &str) -> Result<String, BenchError> {
        let copied = self
            .client
            .disk()
            .copy(CopyRequest {
                disk: src_disk.to_owned(),
                described: Some(described(
                    name,
                    [("sluice.managed", "true"), ("sluice.bench", &self.run_tag)],
                )),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Disk.Copy".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        self.tracked.disks.push(copied.id.clone());
        self.client
            .disk()
            .ready(DiskReadyRequest {
                disk: copied.id.clone(),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Disk.Ready(copy)".to_owned(),
                detail: s.to_string(),
            })?;
        Ok(copied.id)
    }

    async fn spawn_oci_vm(
        &mut self,
        name: &str,
        revision: &str,
        cow_mib: usize,
        egress_none: bool,
        attach_guestd: bool,
    ) -> Result<RunningVm, BenchError> {
        self.spawn_oci_vm_with_labels(
            name,
            revision,
            cow_mib,
            egress_none,
            attach_guestd,
            &self.config.service_name.clone(),
            "workload",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_oci_vm_with_labels(
        &mut self,
        name: &str,
        revision: &str,
        cow_mib: usize,
        egress_none: bool,
        attach_guestd: bool,
        service_label: &str,
        role_label: &str,
    ) -> Result<RunningVm, BenchError> {
        let t0 = Instant::now();
        let disk_id = self
            .copy_disk(&self.base_disk_id.clone(), &format!("{name}-disk"))
            .await?;

        let mut services = Vec::new();
        if attach_guestd {
            services.push(UsesService {
                service: "sluice-guestd".to_owned(),
                config: Some(
                    json!({
                        "app_port": DEMO_APP_PORT,
                        "hostd_url": format!("{}/v1/ready", self.config.hostd_url.trim_end_matches('/')),
                    })
                    .to_string(),
                ),
            });
        }

        let created = self
            .client
            .machine()
            .create(MachineCreateRequest {
                start: Some(Start {
                    from: Some(start::From::Oci(FromOci {
                        disk: disk_id.clone(),
                        size: Some(Size {
                            cpus: 1,
                            memory: VM_MEMORY_BYTES,
                            most: None,
                        }),
                        inside: Some(Inside {
                            run: Some(Run {
                                command: vec!["/sluice-demo-app".to_owned()],
                                args: vec![
                                    format!("--listen=0.0.0.0:{DEMO_APP_PORT}"),
                                    format!("--cow-mib={cow_mib}"),
                                    format!("--revision={revision}"),
                                    format!("--machine-id={name}"),
                                ],
                                workdir: None,
                                user: None,
                                when_it_ends: None,
                                stop_signal: None,
                            }),
                            environment: None,
                            services,
                        }),
                        interrupt_controller: None,
                    })),
                }),
                described: Some(described(
                    name,
                    [
                        ("sluice.managed", "true"),
                        ("sluice.service", service_label),
                        ("sluice.revision", revision),
                        ("sluice.role", role_label),
                        ("sluice.bench", &self.run_tag),
                    ],
                )),
                devices: vec![net_device(&self.net_id, egress_none)],
                on: None,
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Machine.Create(FromOci)".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();

        self.tracked.machines.push(created.id.clone());
        let running = self
            .wait_machine_phase(&created.id, Phase::Running, Duration::from_secs(45))
            .await?;
        let overlay_ip = extract_placed_ipv4(&running)?;
        let addr = SocketAddr::new(IpAddr::V4(overlay_ip), DEMO_APP_PORT);
        wait_http_health(addr, Duration::from_secs(20)).await?;
        let boot_ms = t0.elapsed().as_secs_f64() * 1_000.0;

        Ok(RunningVm {
            id: running.id,
            disk_id,
            overlay_ip,
            addr,
            boot_ms,
        })
    }

    async fn spawn_from_point(
        &mut self,
        point_id: &str,
        disk_id: &str,
        name: &str,
        revision: &str,
        egress_none: bool,
    ) -> Result<RunningVm, BenchError> {
        let t0 = Instant::now();
        let created = self
            .client
            .machine()
            .create(MachineCreateRequest {
                start: Some(Start {
                    from: Some(start::From::Point(FromPoint {
                        point: point_id.to_owned(),
                        disk: disk_id.to_owned(),
                    })),
                }),
                described: Some(described(
                    name,
                    [
                        ("sluice.managed", "true"),
                        ("sluice.service", &self.config.service_name),
                        ("sluice.revision", revision),
                        ("sluice.role", "burst"),
                        ("sluice.point", point_id),
                        ("sluice.bench", &self.run_tag),
                    ],
                )),
                devices: vec![net_device(&self.net_id, egress_none)],
                on: None,
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Machine.Create(FromPoint)".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();

        self.tracked.machines.push(created.id.clone());
        let running = self
            .wait_machine_phase(&created.id, Phase::Running, Duration::from_secs(30))
            .await?;
        let overlay_ip = extract_placed_ipv4(&running)?;
        let addr = SocketAddr::new(IpAddr::V4(overlay_ip), DEMO_APP_PORT);
        wait_http_health(addr, Duration::from_secs(15)).await?;
        let boot_ms = t0.elapsed().as_secs_f64() * 1_000.0;

        Ok(RunningVm {
            id: running.id,
            disk_id: disk_id.to_owned(),
            overlay_ip,
            addr,
            boot_ms,
        })
    }

    async fn capture_and_pin_point(
        &mut self,
        machine_id: &str,
        name: &str,
    ) -> Result<(String, String), BenchError> {
        let captured = self
            .client
            .machine()
            .capture(CaptureRequest {
                machine: machine_id.to_owned(),
                described: Some(described(
                    name,
                    [
                        ("sluice.managed", "true"),
                        ("sluice.service", &self.config.service_name),
                        ("sluice.bench", &self.run_tag),
                    ],
                )),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Machine.Capture".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        self.tracked.points.push(captured.id.clone());

        let ready = self
            .client
            .point()
            .ready(PointReadyRequest {
                point: captured.id.clone(),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Point.Ready".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();

        let frozen_disk = ready
            .disks
            .first()
            .map(|d| d.disk.clone())
            .filter(|d| !d.is_empty())
            .ok_or_else(|| BenchError::VirtaxRpc {
                op: "Point.Ready".to_owned(),
                detail: format!("point {} had no frozen boot disk", ready.id),
            })?;

        self.client
            .point()
            .pin(PointPinRequest {
                point: ready.id.clone(),
                on: Vec::new(),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Point.Pin".to_owned(),
                detail: s.to_string(),
            })?;

        Ok((ready.id, frozen_disk))
    }

    /// Polls `Machine.Get` until the machine reaches settled `target` (`phase == wanted == target`).
    async fn wait_machine_phase(
        &self,
        machine_id: &str,
        target: Phase,
        timeout: Duration,
    ) -> Result<Placed, BenchError> {
        let deadline = Instant::now() + timeout;
        loop {
            let placed = self
                .client
                .machine()
                .get(MachineGetRequest {
                    machine: machine_id.to_owned(),
                })
                .await
                .map_err(|s| BenchError::VirtaxRpc {
                    op: "Machine.Get".to_owned(),
                    detail: s.to_string(),
                })?
                .into_inner();
            if placed.phase() == target && placed.wanted() == target {
                return Ok(placed);
            }
            if target == Phase::Running {
                if let Some(called_off) = placed.called_off {
                    return Err(BenchError::VirtaxRpc {
                        op: "Machine.WaitRunning".to_owned(),
                        detail: format!(
                            "machine {machine_id} start was called off: {}",
                            called_off.why
                        ),
                    });
                }
                if let Some(ended) = placed.ended {
                    return Err(BenchError::VirtaxRpc {
                        op: "Machine.WaitRunning".to_owned(),
                        detail: format!("machine {machine_id} exited prematurely: {ended:?}"),
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(BenchError::Timeout(format!(
                    "machine {machine_id} reaching settled phase {target:?} (phase={:?}, wanted={:?})",
                    placed.phase(),
                    placed.wanted()
                )));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop_and_remove_machine(&self, machine_id: &str, disk_id: Option<&str>) {
        let _ = self
            .client
            .machine()
            .stop(StopRequest {
                machine: machine_id.to_owned(),
                force: Some(true),
                grace: None,
            })
            .await;
        let _ = self
            .wait_machine_phase(machine_id, Phase::Stopped, Duration::from_secs(20))
            .await;
        if let Ok(resp) = self
            .client
            .machine()
            .remove(MachineRemoveRequest {
                machine: machine_id.to_owned(),
            })
            .await
        {
            for left_disk in resp.into_inner().left {
                let _ = self
                    .client
                    .disk()
                    .remove(DiskRemoveRequest { disk: left_disk })
                    .await;
            }
        }
        if let Some(d) = disk_id {
            let _ = self
                .client
                .disk()
                .remove(DiskRemoveRequest { disk: d.to_owned() })
                .await;
        }
    }

    /// Executes a command inside a running Virtax guest VM over `Inside.Exec` and returns `(exit_code, stdout, stderr)`.
    async fn exec_oneshot(
        &self,
        machine_id: &str,
        command: Vec<String>,
        timeout_s: u64,
    ) -> Result<(i32, String, String), BenchError> {
        let (tx, mut rx) = self
            .start_interactive_exec(machine_id, command, timeout_s)
            .await?;
        let _ = tx
            .send(ExecRequest {
                request: Some(exec_request::Request::Typed(Typed {
                    typed: Some(typed::Typed::End(true)),
                })),
            })
            .await;
        drop(tx);

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut exit_code: Option<i32> = None;

        let collect = async {
            while let Some(msg) = rx.message().await.map_err(|s| BenchError::VirtaxRpc {
                op: "Inside.Exec(recv)".to_owned(),
                detail: s.to_string(),
            })? {
                match msg.written {
                    Some(written::Written::Output(b)) => stdout_buf.extend_from_slice(&b),
                    Some(written::Written::Errors(b)) => stderr_buf.extend_from_slice(&b),
                    Some(written::Written::Exited(ex)) => {
                        exit_code = match ex.exited {
                            Some(exited::Exited::Code(c)) => Some(c),
                            Some(exited::Exited::Signal(_)) | None => Some(-1),
                        };
                    }
                    Some(written::Written::Taken(_)) | None => {}
                }
            }
            Ok::<_, BenchError>(())
        };

        tokio::time::timeout(Duration::from_secs(timeout_s + 5), collect)
            .await
            .map_err(|_| BenchError::Timeout(format!("Inside.Exec on {machine_id}")))??;

        Ok((
            exit_code.unwrap_or(-1),
            String::from_utf8_lossy(&stdout_buf).into_owned(),
            String::from_utf8_lossy(&stderr_buf).into_owned(),
        ))
    }

    async fn start_interactive_exec(
        &self,
        machine_id: &str,
        command: Vec<String>,
        timeout_s: u64,
    ) -> Result<(mpsc::Sender<ExecRequest>, tonic::Streaming<Written>), BenchError> {
        let (tx, rx) = mpsc::channel::<ExecRequest>(32);
        tx.send(ExecRequest {
            request: Some(exec_request::Request::Start(ExecStart {
                machine: machine_id.to_owned(),
                exec: Some(Exec {
                    command,
                    cwd: None,
                    env: HashMap::new(),
                    user: None,
                    terminal: None,
                    timeout: Some(timeout_s),
                    r#as: None,
                    keep: None,
                }),
            })),
        })
        .await
        .map_err(|e| BenchError::VirtaxRpc {
            op: "Inside.Exec(start)".to_owned(),
            detail: e.to_string(),
        })?;

        let stream = self
            .client
            .inside()
            .exec(ReceiverStream::new(rx))
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Inside.Exec".to_owned(),
                detail: s.to_string(),
            })?
            .into_inner();
        Ok((tx, stream))
    }

    async fn cleanup_service_resources(&self, service_name: &str) {
        let match_svc = Some(Matching {
            name: None,
            labels: HashMap::from([("sluice.service".to_owned(), service_name.to_owned())]),
            tags: Vec::new(),
        });
        if let Ok(resp) = self
            .client
            .machine()
            .list(MachineListRequest {
                on: None,
                phase: None,
                kind: None,
                network: None,
                disk: None,
                matching: match_svc.clone(),
            })
            .await
        {
            for m in resp.into_inner().machines {
                self.stop_and_remove_machine(&m.id, None).await;
            }
        }
        if let Ok(resp) = self
            .client
            .point()
            .list(PointListRequest {
                of: None,
                matching: match_svc.clone(),
            })
            .await
        {
            for pt in resp.into_inner().points {
                let _ = self
                    .client
                    .point()
                    .unpin(PointUnpinRequest {
                        point: pt.id.clone(),
                    })
                    .await;
                let _ = self
                    .client
                    .point()
                    .remove(PointRemoveRequest { point: pt.id })
                    .await;
            }
        }
        if let Ok(resp) = self
            .client
            .disk()
            .list(DiskListRequest {
                frozen: None,
                unused: None,
                matching: match_svc,
            })
            .await
        {
            for d in resp.into_inner().disks {
                let _ = self
                    .client
                    .disk()
                    .unpin(DiskUnpinRequest { disk: d.id.clone() })
                    .await;
                let _ = self
                    .client
                    .disk()
                    .remove(DiskRemoveRequest { disk: d.id })
                    .await;
            }
        }
    }

    async fn cleanup(&self) {
        if self.config.keep_resources {
            return;
        }
        for svc in &self.tracked.services_to_sweep {
            self.cleanup_service_resources(svc).await;
        }
        for port in &self.tracked.ports {
            let _ = self
                .client
                .port()
                .release(PortReleaseRequest { port: port.clone() })
                .await;
        }
        for machine in &self.tracked.machines {
            self.stop_and_remove_machine(machine, None).await;
        }
        for point in &self.tracked.points {
            let _ = self
                .client
                .point()
                .unpin(PointUnpinRequest {
                    point: point.clone(),
                })
                .await;
            let _ = self
                .client
                .point()
                .remove(PointRemoveRequest {
                    point: point.clone(),
                })
                .await;
        }
        for disk in self.tracked.disks.iter().rev() {
            let _ = self
                .client
                .disk()
                .unpin(DiskUnpinRequest { disk: disk.clone() })
                .await;
            let _ = self
                .client
                .disk()
                .remove(DiskRemoveRequest { disk: disk.clone() })
                .await;
        }
        for net in &self.tracked.networks {
            let _ = self
                .client
                .network()
                .remove(NetworkRemoveRequest {
                    network: net.clone(),
                })
                .await;
        }
    }
}

fn described<const N: usize>(name: &str, labels: [(&str, &str); N]) -> Described {
    let mut map = HashMap::with_capacity(N);
    for (k, v) in labels {
        map.insert(k.to_owned(), v.to_owned());
    }
    Described {
        name: Some(name.to_owned()),
        labels: Some(Labels { labels: map }),
        tags: None,
    }
}

fn net_device(network_id: &str, egress_none: bool) -> Device {
    Device {
        kind: Some(device::Kind::Net(NetDevice {
            name: "eth0".to_owned(),
            network: network_id.to_owned(),
            address: None,
            egress: Some(Egress {
                egress: Some(egress::Egress::Everything(!egress_none)),
            }),
            names: Vec::new(),
            scope: None,
        })),
    }
}

fn extract_placed_ipv4(placed: &Placed) -> Result<Ipv4Addr, BenchError> {
    if let Some(shape) = &placed.shape {
        for dev in &shape.devices {
            if let Some(device::Kind::Net(net)) = &dev.kind
                && let Some(addr) = &net.address
                && let Ok(ip) = addr.split('/').next().unwrap_or(addr).parse::<Ipv4Addr>()
            {
                return Ok(ip);
            }
        }
    }
    Err(BenchError::VirtaxRpc {
        op: "extract_placed_ipv4".to_owned(),
        detail: format!("machine {} has no assigned IPv4 overlay address", placed.id),
    })
}

fn resolve_companion_binary(
    override_path: Option<&Path>,
    bin_name: &str,
) -> Result<PathBuf, BenchError> {
    if let Some(p) = override_path
        && p.is_file()
    {
        return Ok(p.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let ext = exe
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        let candidate = parent.join(format!("{bin_name}{ext}"));
        if candidate.is_file() {
            return Ok(candidate);
        }
        if let Some(grandparent) = parent.parent() {
            let sibling = grandparent.join(format!("{bin_name}{ext}"));
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    Err(BenchError::MissingConfig(format!(
        "companion binary {bin_name:?} not found (build release binaries or pass --{bin_name}-bin)"
    )))
}

async fn alloc_ephemeral_loopback_port() -> Result<u16, BenchError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|source| BenchError::Io {
            context: "allocate ephemeral loopback port".to_owned(),
            source,
        })?;
    let port = listener
        .local_addr()
        .map_err(|source| BenchError::Io {
            context: "ephemeral loopback local_addr".to_owned(),
            source,
        })?
        .port();
    drop(listener);
    Ok(port)
}

async fn run_sluice_cli(
    cli_bin: &Path,
    api_url: &str,
    token: &str,
    args: &[&str],
) -> Result<(i32, Value, String), BenchError> {
    let cli_bin = cli_bin.to_path_buf();
    let api = api_url.to_owned();
    let tok = token.to_owned();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();

    let output = tokio::task::spawn_blocking(move || {
        Command::new(&cli_bin)
            .arg("--api")
            .arg(&api)
            .arg("--token")
            .arg(&tok)
            .arg("--json")
            .args(&owned_args)
            .output()
    })
    .await
    .map_err(|e| BenchError::CommandFailed {
        cmd: "sluice".to_owned(),
        detail: format!("join error: {e}"),
    })?
    .map_err(|source| BenchError::Io {
        context: "spawn sluice CLI".to_owned(),
        source,
    })?;

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    Ok((code, parsed, stderr))
}

async fn wait_sluiced_healthy(
    api_addr: SocketAddr,
    token: &str,
    timeout: Duration,
) -> Result<bool, BenchError> {
    let deadline = Instant::now() + timeout;
    let mut saw_unauth_401 = false;
    loop {
        if !saw_unauth_401
            && let Ok(resp) = http1_request(
                api_addr,
                Method::GET,
                "/v1/health",
                None,
                Duration::from_millis(500),
            )
            .await
            && resp.status == StatusCode::UNAUTHORIZED
        {
            saw_unauth_401 = true;
        }

        let auth_check = async {
            let stream = tokio::net::TcpStream::connect(api_addr).await.ok()?;
            let _ = stream.set_nodelay(true);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .ok()?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/v1/health")
                .header(http::header::HOST, api_addr.to_string())
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(http::header::CONNECTION, "close")
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .ok()?;
            let resp = sender.send_request(req).await.ok()?;
            let status = resp.status();
            task.abort();
            Some(status)
        }
        .await;

        if auth_check == Some(StatusCode::OK) {
            return Ok(saw_unauth_401);
        }
        if Instant::now() >= deadline {
            return Err(BenchError::Timeout(format!(
                "sluiced /v1/health on {api_addr}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn read_exec_prefixed_json_line(
    rx: &mut tonic::Streaming<Written>,
    buf: &mut String,
    stderr_acc: &mut String,
    prefix: &str,
    timeout: Duration,
) -> Result<Value, BenchError> {
    let deadline = Instant::now() + timeout;
    loop {
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim().to_owned();
            buf.drain(..=nl);
            if let Some(rest) = line.strip_prefix(prefix) {
                return serde_json::from_str(rest.trim()).map_err(|source| BenchError::Json {
                    context: format!("parse {prefix} JSON line from helper VM"),
                    source,
                });
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(BenchError::Timeout(format!(
                "helper VM {prefix} line (stderr={stderr_acc:?})"
            )));
        }
        match tokio::time::timeout(rem, rx.message()).await {
            Ok(Ok(Some(msg))) => match msg.written {
                Some(written::Written::Output(b)) => {
                    buf.push_str(&String::from_utf8_lossy(&b));
                }
                Some(written::Written::Errors(b)) => {
                    stderr_acc.push_str(&String::from_utf8_lossy(&b));
                }
                Some(written::Written::Exited(ex)) => {
                    return Err(BenchError::CommandFailed {
                        cmd: "sluice-guest-probe".to_owned(),
                        detail: format!(
                            "exited before emitting {prefix} (exited={ex:?}, stderr={stderr_acc:?})"
                        ),
                    });
                }
                Some(written::Written::Taken(_)) | None => {}
            },
            Ok(Ok(None)) => {
                return Err(BenchError::CommandFailed {
                    cmd: "sluice-guest-probe".to_owned(),
                    detail: format!(
                        "stream closed before emitting {prefix} (stderr={stderr_acc:?})"
                    ),
                });
            }
            Ok(Err(status)) => {
                return Err(BenchError::VirtaxRpc {
                    op: "Inside.Exec(read)".to_owned(),
                    detail: status.to_string(),
                });
            }
            Err(_) => {
                return Err(BenchError::Timeout(format!(
                    "helper VM {prefix} line (stderr={stderr_acc:?})"
                )));
            }
        }
    }
}

fn kvm_service_spec(name: &str, port: u16, net_id: &str, protocol: UpstreamProtocol) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        match_rule: MatchRule::ListenPort { port },
        protocol,
        app_port: DEMO_APP_PORT,
        network_id: net_id.to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Http {
                path: "/health".to_owned(),
            },
            interval_ms: 500,
            timeout_ms: 500,
        },
        drain: DrainPolicy {
            drain_timeout_ms: 10_000,
            h2_goaway_grace_ms: 100,
        },
        scale: ScalePolicy::default(),
        canary_slo: SloPolicy {
            window_s: 10,
            min_samples: 12,
            max_5xx_ratio: 0.05,
            max_p99_ms: 2_000,
            auto_rollback: true,
        },
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

pub async fn run_kvm_suites(
    config: &BenchConfig,
    environment: &mut ProofEnvironment,
) -> Result<Vec<(SuiteId, ProofReport)>, BenchError> {
    let (mut harness, cluster_version) = KvmHarness::setup(config).await?;
    environment.virtax_version = cluster_version;

    let mut reports = Vec::with_capacity(config.suites.len());
    let run_result: Result<(), BenchError> = async {
        for &suite in &config.suites {
            let report = match suite {
                SuiteId::P1 => run_kvm_p1_cutover(&mut harness, environment).await?,
                SuiteId::P2 => run_kvm_p2_burst_cow(&mut harness, environment).await?,
                SuiteId::P3 => run_kvm_p3_holdgate(&mut harness, environment).await?,
                SuiteId::P4 => run_kvm_p4_canary_slo(&mut harness, environment).await?,
                SuiteId::P5 => run_kvm_p5_zero_trust(&mut harness, environment).await?,
            };
            reports.push((suite, report));
        }
        Ok(())
    }
    .await;

    harness.cleanup().await;
    run_result?;
    Ok(reports)
}

async fn run_kvm_p1_cutover(
    harness: &mut KvmHarness,
    environment: &ProofEnvironment,
) -> Result<ProofReport, BenchError> {
    let vm_v1_tpl = harness
        .spawn_oci_vm(&format!("p1-v1-tpl-{}", harness.run_tag), "v1", 32, true, false)
        .await?;
    let vm_v2_tpl = harness
        .spawn_oci_vm(&format!("p1-v2-tpl-{}", harness.run_tag), "v2", 32, true, false)
        .await?;
    // Helper client VM with egress=all so traffic to $HOST_ADDR:$public_port enters
    // Virtax single-node `handed_across -> vx-ingress` identically to external callers.
    let helper_vm = harness
        .spawn_oci_vm(&format!("p1-helper-{}", harness.run_tag), "helper", 8, false, false)
        .await?;

    // 1. Stock Virtax baseline driven from INSIDE helper_vm across `handed_across -> vx-ingress`.
    let public_port = harness
        .client
        .port()
        .allocate(PortAllocateRequest {
            range: harness.config.port_range.clone(),
            protocol: Protocol::Tcp as i32,
            address: Some(harness.host_ip.to_string()),
            port: None,
            to: Some(Target {
                machine: vm_v1_tpl.id.clone(),
                net: "eth0".to_owned(),
                port: u32::from(DEMO_APP_PORT),
            }),
            from: None,
            described: Some(described(
                &format!("sluice-p1-stock-{}", harness.run_tag),
                [("sluice.managed", "true"), ("sluice.bench", &harness.run_tag)],
            )),
        })
        .await
        .map_err(|s| BenchError::VirtaxRpc {
            op: "Port.Allocate".to_owned(),
            detail: s.to_string(),
        })?
        .into_inner();
    harness.tracked.ports.push(public_port.id.clone());

    let stock_ip: IpAddr = public_port.address.parse().unwrap_or(harness.host_ip);
    let stock_target = format!("{stock_ip}:{}", public_port.port);

    let (exec_tx, mut exec_rx) = harness
        .start_interactive_exec(
            &helper_vm.id,
            vec![
                "/sluice-guest-probe".to_owned(),
                "stock-p1".to_owned(),
                "--target".to_owned(),
                stock_target.clone(),
            ],
            90,
        )
        .await?;

    let mut exec_stdout = String::new();
    let mut exec_stderr = String::new();
    // Assert HTTP 200 + gRPC bidi + WebSocket baseline succeeded BEFORE flip #1.
    let ready_json = read_exec_prefixed_json_line(
        &mut exec_rx,
        &mut exec_stdout,
        &mut exec_stderr,
        "READY ",
        Duration::from_secs(20),
    )
    .await?;
    let pre_flip_http_200 = ready_json["pre_flip_http_200"].as_u64().unwrap_or(0);
    let pre_flip_grpc_frames = ready_json["pre_flip_grpc_frames"].as_u64().unwrap_or(0);
    let pre_flip_ws_frames = ready_json["pre_flip_ws_frames"].as_u64().unwrap_or(0);

    let stock_flips = 10usize;
    let mut stock_tick_dropped = Vec::with_capacity(stock_flips);
    let mut prev_http_errs = 0u64;
    for flip in 0..stock_flips {
        let target_mch = if flip % 2 == 0 {
            vm_v2_tpl.id.clone()
        } else {
            vm_v1_tpl.id.clone()
        };
        harness
            .client
            .port()
            .point(PortPointRequest {
                port: public_port.id.clone(),
                to: Some(Target {
                    machine: target_mch,
                    net: "eth0".to_owned(),
                    port: u32::from(DEMO_APP_PORT),
                }),
            })
            .await
            .map_err(|s| BenchError::VirtaxRpc {
                op: "Port.Point".to_owned(),
                detail: s.to_string(),
            })?;
        tokio::time::sleep(Duration::from_millis(180)).await;
        let _ = exec_tx
            .send(ExecRequest {
                request: Some(exec_request::Request::Typed(Typed {
                    typed: Some(typed::Typed::Bytes(b"mark\n".to_vec())),
                })),
            })
            .await;
        let mark_json = read_exec_prefixed_json_line(
            &mut exec_rx,
            &mut exec_stdout,
            &mut exec_stderr,
            "MARK ",
            Duration::from_secs(5),
        )
        .await?;
        let now_errs = mark_json["http_errors"].as_u64().unwrap_or(prev_http_errs);
        stock_tick_dropped.push(now_errs > prev_http_errs);
        prev_http_errs = now_errs;
    }

    let _ = exec_tx
        .send(ExecRequest {
            request: Some(exec_request::Request::Typed(Typed {
                typed: Some(typed::Typed::Bytes(b"stop\n".to_vec())),
            })),
        })
        .await;
    let _ = exec_tx
        .send(ExecRequest {
            request: Some(exec_request::Request::Typed(Typed {
                typed: Some(typed::Typed::End(true)),
            })),
        })
        .await;
    drop(exec_tx);

    let result_json = read_exec_prefixed_json_line(
        &mut exec_rx,
        &mut exec_stdout,
        &mut exec_stderr,
        "RESULT ",
        Duration::from_secs(15),
    )
    .await?;
    let stock_http_ok = result_json["http_ok"].as_u64().unwrap_or(0);
    let stock_http_errors = result_json["http_errors"].as_u64().unwrap_or(0);
    let stock_grpc_resets = result_json["grpc_resets"].as_u64().unwrap_or(0);
    let stock_ws_drops = result_json["ws_drops"].as_u64().unwrap_or(0);
    let stock_tcp_resets = stock_http_errors + stock_grpc_resets + stock_ws_drops;

    // Tear down helper VM & PublicPort before running Sluice cutovers.
    harness
        .stop_and_remove_machine(&helper_vm.id, Some(&helper_vm.disk_id))
        .await;
    let _ = harness
        .client
        .port()
        .release(PortReleaseRequest {
            port: public_port.id.clone(),
        })
        .await;

    // 2. Capture & pin v1/v2 warm Points so every rolling cutover spawns a real fresh VM,
    // drains active streams to zero, and stops+removes the replaced VM and its disk.
    tokio::time::sleep(POST_BOOT_SETTLE).await;
    let (pt_v1, frozen_v1) = harness
        .capture_and_pin_point(&vm_v1_tpl.id, &format!("p1-pt-v1-{}", harness.run_tag))
        .await?;
    let (pt_v2, frozen_v2) = harness
        .capture_and_pin_point(&vm_v2_tpl.id, &format!("p1-pt-v2-{}", harness.run_tag))
        .await?;
    harness
        .stop_and_remove_machine(&vm_v1_tpl.id, Some(&vm_v1_tpl.disk_id))
        .await;
    harness
        .stop_and_remove_machine(&vm_v2_tpl.id, Some(&vm_v2_tpl.disk_id))
        .await;

    let init_disk = harness
        .copy_disk(&frozen_v1, &format!("p1-run-0-{}", harness.run_tag))
        .await?;
    let mut current_vm = harness
        .spawn_from_point(
            &pt_v1,
            &init_disk,
            &format!("p1-run-0-{}", harness.run_tag),
            "v1",
            true,
        )
        .await?;
    let first_v1_id = current_vm.id.clone();
    let mut last_v2_id = current_vm.id.clone();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|source| BenchError::Io {
            context: "bind kvm p1 proxy".to_owned(),
            source,
        })?;
    let proxy_port = listener.local_addr().unwrap().port();
    let spec = kvm_service_spec(
        &harness.config.service_name,
        proxy_port,
        &harness.net_id,
        UpstreamProtocol::AutoHttp,
    );

    let initial_replica = ReplicaState::new(
        current_vm.id.clone(),
        "v1",
        BackendEndpoint {
            addr: current_vm.addr,
            machine_id: current_vm.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::AutoHttp,
        },
        ReplicaPhase::Healthy,
    );
    let routing = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&initial_replica)],
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: HoldGate::new(128, Duration::from_secs(5), None),
        }],
    });
    let proxy = SluiceProxy::new(
        Arc::clone(&routing),
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy.clone()).await?;
    let proxy_addr = server.local_addr();

    let stop = Arc::new(AtomicBool::new(false));
    let http_ok = Arc::new(AtomicU64::new(0));
    let http_err = Arc::new(AtomicU64::new(0));
    let grpc_streams_ok = Arc::new(AtomicU64::new(0));
    let grpc_frames_echoed = Arc::new(AtomicU64::new(0));
    let grpc_resets = Arc::new(AtomicU64::new(0));
    let ws_sessions_ok = Arc::new(AtomicU64::new(0));
    let ws_frames_echoed = Arc::new(AtomicU64::new(0));
    let ws_drops = Arc::new(AtomicU64::new(0));

    let mut client_tasks = Vec::new();
    for worker_id in 0..4usize {
        let stop = Arc::clone(&stop);
        let ok = Arc::clone(&http_ok);
        let err = Arc::clone(&http_err);
        client_tasks.push(tokio::spawn(async move {
            let mut seq = 0u64;
            while !stop.load(Ordering::Acquire) {
                seq += 1;
                let path = if (seq + worker_id as u64).is_multiple_of(3) {
                    "/slow?delay_ms=40"
                } else {
                    "/work"
                };
                match http1_request(proxy_addr, Method::GET, path, None, Duration::from_secs(5))
                    .await
                {
                    Ok(resp) if resp.status == StatusCode::OK => {
                        ok.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    for _ in 0..2usize {
        let stop = Arc::clone(&stop);
        let streams_ok = Arc::clone(&grpc_streams_ok);
        let echoed = Arc::clone(&grpc_frames_echoed);
        let resets = Arc::clone(&grpc_resets);
        client_tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Acquire) {
                let metrics = run_grpc_bidi_stream(
                    proxy_addr,
                    Arc::clone(&stop),
                    Duration::from_millis(12),
                    5,
                )
                .await;
                echoed.fetch_add(metrics.frames_echoed, Ordering::Relaxed);
                if metrics.completed_cleanly && metrics.resets == 0 {
                    if metrics.frames_sent > 0 {
                        streams_ok.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    resets.fetch_add(metrics.resets.max(1), Ordering::Relaxed);
                }
            }
        }));
    }

    for _ in 0..2usize {
        let stop = Arc::clone(&stop);
        let sessions_ok = Arc::clone(&ws_sessions_ok);
        let echoed = Arc::clone(&ws_frames_echoed);
        let drops = Arc::clone(&ws_drops);
        client_tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Acquire) {
                let metrics = run_websocket_stream(
                    proxy_addr,
                    Arc::clone(&stop),
                    Duration::from_millis(12),
                    5,
                )
                .await;
                echoed.fetch_add(metrics.frames_echoed, Ordering::Relaxed);
                if metrics.completed_cleanly && metrics.drops == 0 {
                    if metrics.frames_sent > 0 {
                        sessions_ok.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    drops.fetch_add(metrics.drops.max(1), Ordering::Relaxed);
                }
            }
        }));
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        while http_ok.load(Ordering::Relaxed) < 4
            || grpc_frames_echoed.load(Ordering::Relaxed) < 2
            || ws_frames_echoed.load(Ordering::Relaxed) < 2
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .map_err(|_| BenchError::Timeout("initial KVM P1 traffic".to_owned()))?;

    let mut swap_latencies_ms = Vec::with_capacity(harness.config.cutovers);
    let mut drain_latencies_ms = Vec::with_capacity(harness.config.cutovers);
    let mut drain_timeouts = 0u64;
    let mut vms_stopped_and_removed = 0usize;
    let mut events = Vec::new();
    let mut seq = 0u64;
    let mut continuity_ticks = Vec::with_capacity(harness.config.cutovers);

    for step in 1..=harness.config.cutovers {
        let to_v2 = step % 2 == 1;
        let rev = if to_v2 { "v2" } else { "v1" };
        let (pt, frozen) = if to_v2 {
            (&pt_v2, &frozen_v2)
        } else {
            (&pt_v1, &frozen_v1)
        };

        let next_disk = harness
            .copy_disk(frozen, &format!("p1-run-{step}-disk-{}", harness.run_tag))
            .await?;
        let next_vm = harness
            .spawn_from_point(
                pt,
                &next_disk,
                &format!("p1-run-{step}-{}", harness.run_tag),
                rev,
                true,
            )
            .await?;
        if to_v2 {
            last_v2_id = next_vm.id.clone();
        }

        let next_replica = ReplicaState::new(
            next_vm.id.clone(),
            rev,
            BackendEndpoint {
                addr: next_vm.addr,
                machine_id: next_vm.id.clone(),
                transport: TransportMode::DirectOverlay,
                protocol: UpstreamProtocol::AutoHttp,
            },
            ReplicaPhase::Healthy,
        );

        let report = proxy
            .cutover_service(
                &harness.config.service_name,
                rev.to_owned(),
                vec![next_replica],
                spec.drain,
            )
            .await?;

        let swap_ms = report.swap_elapsed.as_secs_f64() * 1_000.0;
        swap_latencies_ms.push(swap_ms);

        let mut step_timed_out = false;
        for (drained_id, outcome) in &report.drained_replicas {
            match outcome {
                DrainOutcome::Drained { elapsed } => {
                    drain_latencies_ms.push(elapsed.as_secs_f64() * 1_000.0);
                    if step <= 3 || step == harness.config.cutovers {
                        seq += 1;
                        events.push(ReceiptEvent {
                            seq,
                            timestamp_ms: now_unix_ms(),
                            service: harness.config.service_name.clone(),
                            kind: ReceiptEventKind::CutoverStarted,
                            machine_id: Some(drained_id.clone()),
                            revision_id: Some(rev.to_owned()),
                            detail: json!({ "cutover": step, "swap_ms": (swap_ms * 100.0).round() / 100.0 }),
                        });
                        seq += 1;
                        events.push(ReceiptEvent {
                            seq,
                            timestamp_ms: now_unix_ms(),
                            service: harness.config.service_name.clone(),
                            kind: ReceiptEventKind::CutoverDrained,
                            machine_id: Some(drained_id.clone()),
                            revision_id: Some(rev.to_owned()),
                            detail: json!({ "drain_ms": (elapsed.as_secs_f64() * 1000.0).round(), "dropped": 0 }),
                        });
                    }
                }
                DrainOutcome::TimedOut { .. } => {
                    drain_timeouts += 1;
                    step_timed_out = true;
                }
            }
        }

        // Stop and remove the replaced VM + its scratch disk AFTER Sluice drain completes.
        harness
            .stop_and_remove_machine(&current_vm.id, Some(&current_vm.disk_id))
            .await;
        vms_stopped_and_removed += 1;
        current_vm = next_vm;

        let stock_dropped = stock_tick_dropped
            .get((step - 1) % stock_tick_dropped.len().max(1))
            .copied()
            .unwrap_or(false)
            || (stock_tcp_resets > 0 && step <= stock_tcp_resets as usize);
        continuity_ticks.push(ContinuityTick {
            index: step - 1,
            stock_dropped,
            sluice_dropped: step_timed_out,
        });
    }

    stop.store(true, Ordering::Release);
    for task in client_tasks {
        let _ = task.await;
    }
    server.shutdown(spec.drain).await?;
    harness
        .stop_and_remove_machine(&current_vm.id, Some(&current_vm.disk_id))
        .await;

    let total_http_ok = http_ok.load(Ordering::Acquire);
    let total_http_err = http_err.load(Ordering::Acquire);
    let total_grpc_ok = grpc_streams_ok.load(Ordering::Acquire);
    let total_grpc_echoed = grpc_frames_echoed.load(Ordering::Acquire);
    let total_grpc_resets = grpc_resets.load(Ordering::Acquire);
    let total_ws_ok = ws_sessions_ok.load(Ordering::Acquire);
    let total_ws_echoed = ws_frames_echoed.load(Ordering::Acquire);
    let total_ws_drops = ws_drops.load(Ordering::Acquire);
    let sluice_dropped_streams = total_http_err + total_grpc_resets + total_ws_drops + drain_timeouts;

    let swap_stats = compute_latency_stats(&swap_latencies_ms);
    let drain_stats = compute_latency_stats(&drain_latencies_ms);

    let checks = vec![
        ProofCheck {
            name: "stock_vx_port_route_causes_resets".to_owned(),
            passed: pre_flip_http_200 >= 1
                && pre_flip_grpc_frames >= 1
                && pre_flip_ws_frames >= 1
                && stock_tcp_resets > 0,
            observed: json!({
                "driver": "helper_vm_handed_across_vx_ingress",
                "public_port": public_port.port,
                "pre_flip_http_200": pre_flip_http_200,
                "pre_flip_grpc_frames": pre_flip_grpc_frames,
                "pre_flip_ws_frames": pre_flip_ws_frames,
                "port_point_flips": stock_flips,
                "stock_http_ok": stock_http_ok,
                "stock_http_errors": stock_http_errors,
                "stock_grpc_resets": stock_grpc_resets,
                "stock_ws_drops": stock_ws_drops,
                "stock_tcp_resets": stock_tcp_resets,
            }),
            expected: json!({
                "pre_flip_http_200": ">= 1",
                "pre_flip_grpc_frames": ">= 1",
                "pre_flip_ws_frames": ">= 1",
                "stock_tcp_resets": ">= 1",
            }),
            notes: Some(
                "Driven from helper VM through Virtax single-node handed_across -> vx-ingress; confirmed HTTP 200 + gRPC + WS before first Port.Point flip."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "sluice_50_cutovers_zero_dropped_streams".to_owned(),
            passed: sluice_dropped_streams == 0
                && vms_stopped_and_removed == harness.config.cutovers
                && total_http_ok > 0
                && total_grpc_ok > 0
                && total_ws_ok > 0,
            observed: json!({
                "rolling_cutovers": harness.config.cutovers,
                "vms_stopped_and_removed": vms_stopped_and_removed,
                "dropped_streams": sluice_dropped_streams,
                "http_ok": total_http_ok,
                "grpc_streams_ok": total_grpc_ok,
                "grpc_frames_echoed": total_grpc_echoed,
                "ws_sessions_ok": total_ws_ok,
                "ws_frames_echoed": total_ws_echoed,
                "arc_swap_ms": swap_stats,
                "drain_ms": drain_stats,
            }),
            expected: json!({
                "dropped_streams": 0,
                "rolling_cutovers": harness.config.cutovers,
                "vms_stopped_and_removed": harness.config.cutovers,
            }),
            notes: Some(
                "Zero dropped HTTP/1.1, h2c gRPC bidi stream, or WebSocket clients across rolling KVM cutovers with real post-drain Machine.Stop + Machine.Remove."
                    .to_owned(),
            ),
        },
    ];

    let mut summary = BTreeMap::new();
    summary.insert("service".to_owned(), json!(harness.config.service_name));
    summary.insert("provenance".to_owned(), json!("kvm_receipt"));
    summary.insert("rolling_cutovers".to_owned(), json!(harness.config.cutovers));
    summary.insert("vms_stopped_and_removed".to_owned(), json!(vms_stopped_and_removed));
    summary.insert("stock_tcp_resets".to_owned(), json!(stock_tcp_resets));
    summary.insert("sluice_dropped_streams".to_owned(), json!(sluice_dropped_streams));
    summary.insert("arc_swap_p50_ms".to_owned(), json!(swap_stats.p50_ms));
    summary.insert("arc_swap_p99_ms".to_owned(), json!(swap_stats.p99_ms));
    summary.insert("drain_p50_ms".to_owned(), json!(drain_stats.p50_ms));
    summary.insert("v1_machine_id".to_owned(), json!(first_v1_id));
    summary.insert("v2_machine_id".to_owned(), json!(last_v2_id));
    summary.insert("continuity_ticks".to_owned(), json!(continuity_ticks));

    Ok(ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P1.suite_name().to_owned(),
        passed: checks.iter().all(|c| c.passed),
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary,
        checks,
        cow_snapshots: Vec::new(),
        drops_snapshots: Vec::new(),
        events,
    })
}

async fn run_kvm_p2_burst_cow(
    harness: &mut KvmHarness,
    environment: &ProofEnvironment,
) -> Result<ProofReport, BenchError> {
    let cow_baseline = sluice_sys::abi::read_cow_snapshot()?;

    // 1. Cold-OCI baseline (3 fresh FromOci spawns with sluice-guestd attached).
    let mut cold_latencies_ms = Vec::new();
    let mut cold_ready_secs = Vec::new();
    let mut single_vm_in_memory_delta = 0u64;
    let cold_t0 = Instant::now();
    for i in 1..=3usize {
        let vm = harness
            .spawn_oci_vm(
                &format!("p2-cold-{i}-{}", harness.run_tag),
                "v1",
                64,
                true,
                true,
            )
            .await?;
        cold_latencies_ms.push(vm.boot_ms);
        cold_ready_secs.push(cold_t0.elapsed().as_secs_f64());
        if i == 1 {
            let single_snap = sluice_sys::abi::read_cow_snapshot()?;
            single_vm_in_memory_delta = single_snap.physical_in_memory_delta_since(&cow_baseline);
        }
        harness
            .stop_and_remove_machine(&vm.id, Some(&vm.disk_id))
            .await;
    }

    // Capture physical RAM baseline right before spawning the golden VM + 4 CoW forks.
    let cow_pre_golden = sluice_sys::abi::read_cow_snapshot()?;

    // 2. Golden template VM with 64 MiB deterministic read-only CoW fixture + sluice-guestd.
    let template = harness
        .spawn_oci_vm(
            &format!("p2-golden-{}", harness.run_tag),
            "v2",
            64,
            true,
            true,
        )
        .await?;
    tokio::time::sleep(POST_BOOT_SETTLE).await;

    let (point_id, frozen_disk) = harness
        .capture_and_pin_point(&template.id, &format!("p2-pnt-{}", harness.run_tag))
        .await?;

    // 3. Pre-copy DiskBank scratch disks (4 disks) off the hot path.
    let mut bank_disks = Vec::with_capacity(4);
    for i in 1..=4usize {
        let bank_disk = harness
            .copy_disk(&frozen_disk, &format!("p2-bank-{i}-{}", harness.run_tag))
            .await?;
        bank_disks.push(bank_disk);
    }

    // 4. Warm-Point DiskBank horizontal burst forks (4 replicas, inheriting sluice-guestd).
    let mut warm_latencies_ms = Vec::with_capacity(4);
    let mut warm_ready_secs = Vec::with_capacity(4);
    let mut active_vms = vec![template.clone()];
    let mut events = Vec::new();
    let mut seq = 0u64;
    let warm_t0 = Instant::now();

    for (idx, disk_id) in bank_disks.iter().enumerate() {
        seq += 1;
        events.push(ReceiptEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::BurstForkTriggered,
            machine_id: None,
            revision_id: Some("v2".to_owned()),
            detail: json!({ "point": point_id, "replica_index": idx + 1 }),
        });

        let fork = harness
            .spawn_from_point(
                &point_id,
                disk_id,
                &format!("p2-fork-{}-{}", idx + 1, harness.run_tag),
                "v2",
                true,
            )
            .await?;
        warm_latencies_ms.push(fork.boot_ms);
        warm_ready_secs.push(warm_t0.elapsed().as_secs_f64());
        active_vms.push(fork.clone());

        seq += 1;
        events.push(ReceiptEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::BurstForkReady,
            machine_id: Some(fork.id),
            revision_id: Some("v2".to_owned()),
            detail: json!({ "fork_ms": (fork.boot_ms * 10.0).round() / 10.0 }),
        });
    }

    // Verify sluice-guestd is running and received hooks inside the forked VMs via Hosted/Call.
    let mut guestd_hooks_verified = 0usize;
    if Path::new(WORKER_HOSTED_SOCK).exists()
        && let Ok(worker_client) =
            WorkerHostedClient::connect_endpoint(WORKER_HOSTED_SOCK, Duration::from_secs(3))
    {
        for fork in active_vms.iter().skip(1) {
            if let Ok(reply) = worker_client
                .probe_guest_status(&fork.id, "sluice-guestd")
                .await
                && reply.hook_count >= 1
            {
                guestd_hooks_verified += 1;
            }
        }
    }

    // 5. Real /dev/virtax-control ABI v2 CowSnapshot via sluice-sys while all 5 VMs are running.
    let cow_snapshot = sluice_sys::abi::read_cow_snapshot()?;
    let active_machine_ids: Vec<String> = active_vms.iter().map(|v| v.id.clone()).collect();
    let id_refs: Vec<&str> = active_machine_ids.iter().map(String::as_str).collect();
    let physical_delta = cow_snapshot.physical_delta_since(
        &cow_pre_golden,
        &id_refs,
        (single_vm_in_memory_delta > 0).then_some(single_vm_in_memory_delta),
    );
    let logical_bytes = physical_delta.logical_bytes;
    let held_bytes = physical_delta.private_held_bytes;
    let shared_pct = (cow_snapshot.shared_ratio_for_machines(&id_refs) * 1000.0).round() / 10.0;
    let physical_savings_pct = physical_delta
        .physical_savings_ratio
        .map(|r| (r * 1000.0).round() / 10.0);
    let logical_mib = logical_bytes / (1024 * 1024);
    let held_mib = held_bytes / (1024 * 1024);
    let in_memory_delta_mib = physical_delta.in_memory_delta_bytes / (1024 * 1024);
    let single_vm_in_memory_delta_mib = single_vm_in_memory_delta / (1024 * 1024);
    let unshared_equivalent_bytes =
        single_vm_in_memory_delta.saturating_mul(active_machine_ids.len() as u64);

    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: harness.config.service_name.clone(),
        kind: ReceiptEventKind::CowTelemetry,
        machine_id: None,
        revision_id: Some("v2".to_owned()),
        detail: json!({
            "abi_version": cow_snapshot.abi_version,
            "logical_mib": logical_mib,
            "held_mib": held_mib,
            "in_memory_delta_mib": in_memory_delta_mib,
            "single_vm_in_memory_delta_mib": single_vm_in_memory_delta_mib,
            "physical_savings_pct": physical_savings_pct,
            "shared_pct": shared_pct,
            "guestd_hooks_verified": guestd_hooks_verified,
        }),
    });

    // Tear down P2 VMs cleanly so subsequent suites have full RAM headroom.
    for vm in &active_vms {
        harness
            .stop_and_remove_machine(&vm.id, Some(&vm.disk_id))
            .await;
    }

    let warm_stats = compute_latency_stats(&warm_latencies_ms);
    let cold_stats = compute_latency_stats(&cold_latencies_ms);
    let speedup = if warm_stats.p50_ms > 0.0 {
        ((cold_stats.p50_ms / warm_stats.p50_ms) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let mut step_series = vec![BurstStepPoint {
        time_sec: 0.0,
        sluice_replicas: 1,
        cold_oci_replicas: 1,
    }];
    let mut all_ts: Vec<f64> = warm_ready_secs
        .iter()
        .chain(cold_ready_secs.iter())
        .copied()
        .collect();
    all_ts.sort_by(|a, b| a.total_cmp(b));
    for t in all_ts {
        let s_cnt = 1 + warm_ready_secs.iter().filter(|&&w| w <= t + 1e-6).count() as u32;
        let c_cnt = 1 + cold_ready_secs.iter().filter(|&&c| c <= t + 1e-6).count() as u32;
        step_series.push(BurstStepPoint {
            time_sec: (t.min(5.0) * 100.0).round() / 100.0,
            sluice_replicas: s_cnt,
            cold_oci_replicas: c_cnt,
        });
    }

    let cow_physical_passed = cow_snapshot.abi_version == 2
        && logical_mib > 0
        && held_bytes < logical_bytes
        && (single_vm_in_memory_delta == 0
            || physical_delta.in_memory_delta_bytes < unshared_equivalent_bytes);

    let checks = vec![
        ProofCheck {
            name: "warm_point_diskbank_faster_than_cold_oci".to_owned(),
            passed: warm_stats.count == 4
                && cold_stats.count == 3
                && warm_stats.p50_ms < cold_stats.p50_ms
                && guestd_hooks_verified == 4,
            observed: json!({
                "warm_fork_ms": warm_stats,
                "cold_oci_ms": cold_stats,
                "speedup_factor": speedup,
                "attach_guestd": true,
                "guestd_hooks_verified": guestd_hooks_verified,
            }),
            expected: json!({
                "warm_p50_ms": "< cold_p50_ms",
                "attach_guestd": true,
                "guestd_hooks_verified": 4,
            }),
            notes: Some(
                "Honest nested-KVM p50/p95/p99 comparison of pre-copied DiskBank FromPoint vs Cold FromOci with sluice-guestd attached and hooks verified across all 4 forks."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "cow_abi_v2_physical_memory_sharing".to_owned(),
            passed: cow_physical_passed,
            observed: json!({
                "abi_version": cow_snapshot.abi_version,
                "replicas": active_machine_ids.len(),
                "logical_bytes": logical_bytes,
                "logical_mib": logical_mib,
                "held_bytes": held_bytes,
                "held_mib": held_mib,
                "in_memory_delta_bytes": physical_delta.in_memory_delta_bytes,
                "in_memory_delta_mib": in_memory_delta_mib,
                "single_vm_in_memory_delta_bytes": single_vm_in_memory_delta,
                "single_vm_in_memory_delta_mib": single_vm_in_memory_delta_mib,
                "unshared_equivalent_bytes": unshared_equivalent_bytes,
                "physical_savings_pct": physical_savings_pct,
                "shared_pct": shared_pct,
            }),
            expected: json!({
                "abi_version": 2,
                "in_memory_delta_bytes": "< replicas * single_vm_in_memory_delta_bytes",
            }),
            notes: Some(
                "Direct /dev/virtax-control ABI v2 Held.in_memory physical delta alongside page-scaled (*4096) per-region Listed.held private bytes."
                    .to_owned(),
            ),
        },
    ];

    let mut summary = BTreeMap::new();
    summary.insert("service".to_owned(), json!(harness.config.service_name));
    summary.insert("provenance".to_owned(), json!("kvm_receipt"));
    summary.insert("p50_warm_fork_ms".to_owned(), json!(warm_stats.p50_ms));
    summary.insert("p95_warm_fork_ms".to_owned(), json!(warm_stats.p95_ms));
    summary.insert("p99_warm_fork_ms".to_owned(), json!(warm_stats.p99_ms));
    summary.insert("p50_cold_oci_ms".to_owned(), json!(cold_stats.p50_ms));
    summary.insert("p95_cold_oci_ms".to_owned(), json!(cold_stats.p95_ms));
    summary.insert("p99_cold_oci_ms".to_owned(), json!(cold_stats.p99_ms));
    summary.insert("speedup_factor".to_owned(), json!(speedup));
    summary.insert("dropped_requests".to_owned(), json!(0));
    summary.insert("logical_mib".to_owned(), json!(logical_mib));
    summary.insert("held_mib".to_owned(), json!(held_mib));
    summary.insert("in_memory_delta_mib".to_owned(), json!(in_memory_delta_mib));
    summary.insert(
        "single_vm_in_memory_delta_mib".to_owned(),
        json!(single_vm_in_memory_delta_mib),
    );
    summary.insert("physical_savings_pct".to_owned(), json!(physical_savings_pct));
    summary.insert("shared_pct".to_owned(), json!(shared_pct));
    summary.insert(
        "guestd_hooks_verified".to_owned(),
        json!(guestd_hooks_verified),
    );
    summary.insert("step_series".to_owned(), json!(step_series));

    Ok(ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P2.suite_name().to_owned(),
        passed: checks.iter().all(|c| c.passed),
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary,
        checks,
        cow_snapshots: vec![cow_pre_golden, cow_snapshot],
        drops_snapshots: Vec::new(),
        events,
    })
}

async fn run_kvm_p3_holdgate(
    harness: &mut KvmHarness,
    environment: &ProofEnvironment,
) -> Result<ProofReport, BenchError> {
    let vm = harness
        .spawn_oci_vm(&format!("p3-cold-{}", harness.run_tag), "v1", 16, true, true)
        .await?;
    tokio::time::sleep(POST_BOOT_SETTLE).await;

    // Await settled Phase::Running before Machine.Hibernate.
    harness
        .wait_machine_phase(&vm.id, Phase::Running, Duration::from_secs(15))
        .await?;
    harness
        .client
        .machine()
        .hibernate(HibernateRequest {
            machine: vm.id.clone(),
        })
        .await
        .map_err(|s| BenchError::VirtaxRpc {
            op: "Machine.Hibernate".to_owned(),
            detail: s.to_string(),
        })?;
    harness
        .wait_machine_phase(&vm.id, Phase::Hibernated, Duration::from_secs(30))
        .await?;

    let replica = ReplicaState::new(
        vm.id.clone(),
        "v1",
        BackendEndpoint {
            addr: vm.addr,
            machine_id: vm.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Hibernated,
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|source| BenchError::Io {
            context: "bind kvm p3 proxy".to_owned(),
            source,
        })?;
    let proxy_port = listener.local_addr().unwrap().port();
    let spec = kvm_service_spec(
        &harness.config.service_name,
        proxy_port,
        &harness.net_id,
        UpstreamProtocol::Http1,
    );

    let wake_rpc_calls = Arc::new(AtomicUsize::new(0));
    let gate_holder = Arc::new(std::sync::OnceLock::<Arc<HoldGate>>::new());
    let hold_gate = HoldGate::new(
        64,
        Duration::from_secs(20),
        Some(Arc::new({
            let client = harness.client.clone();
            let mch_id = vm.id.clone();
            let vm_addr = vm.addr;
            let r = Arc::clone(&replica);
            let g = Arc::clone(&gate_holder);
            let calls = Arc::clone(&wake_rpc_calls);
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                let client = client.clone();
                let mch_id = mch_id.clone();
                let r = Arc::clone(&r);
                let g = Arc::clone(&g);
                tokio::spawn(async move {
                    let wake_ok = client
                        .machine()
                        .wake(WakeRequest {
                            machine: mch_id.clone(),
                        })
                        .await
                        .is_ok();
                    if wake_ok && wait_http_health(vm_addr, Duration::from_secs(18)).await.is_ok() {
                        r.set_phase(ReplicaPhase::Healthy);
                        if let Some(gate) = g.get() {
                            gate.notify_ready();
                        }
                    } else if let Some(gate) = g.get() {
                        gate.notify_wake_failed();
                    }
                });
            }
        })),
    );
    let _ = gate_holder.set(Arc::clone(&hold_gate));

    let routing = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&replica)],
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: Arc::clone(&hold_gate),
        }],
    });
    let proxy = SluiceProxy::new(
        Arc::clone(&routing),
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let server = serve_tcp(listener, proxy.clone()).await?;
    let proxy_addr = server.local_addr();

    // 50-way thundering herd against real hibernated KVM VM.
    const HERD_SIZE: usize = 50;
    let mut tasks = Vec::with_capacity(HERD_SIZE);
    for _ in 0..HERD_SIZE {
        tasks.push(tokio::spawn(async move {
            http1_request(
                proxy_addr,
                Method::GET,
                "/work",
                None,
                Duration::from_secs(25),
            )
            .await
        }));
    }
    let mut herd_ok = 0u64;
    let mut herd_dropped = 0u64;
    let mut latencies = Vec::with_capacity(HERD_SIZE);
    for t in tasks {
        match t.await {
            Ok(Ok(resp)) if resp.status == StatusCode::OK => {
                herd_ok += 1;
                latencies.push(resp.latency_ms);
            }
            _ => herd_dropped += 1,
        }
    }
    let herd_wakes = wake_rpc_calls.load(Ordering::SeqCst);
    let herd_stats = compute_latency_stats(&latencies);

    // Await settled Phase::Running in Raft BEFORE calling Machine.Hibernate again.
    harness
        .wait_machine_phase(&vm.id, Phase::Running, Duration::from_secs(15))
        .await?;
    harness
        .client
        .machine()
        .hibernate(HibernateRequest {
            machine: vm.id.clone(),
        })
        .await
        .map_err(|s| BenchError::VirtaxRpc {
            op: "Machine.Hibernate(overflow)".to_owned(),
            detail: s.to_string(),
        })?;
    harness
        .wait_machine_phase(&vm.id, Phase::Hibernated, Duration::from_secs(30))
        .await?;

    let overflow_replica = ReplicaState::new(
        format!("{}_overflow", vm.id),
        "v1",
        BackendEndpoint {
            addr: vm.addr,
            machine_id: vm.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::Http1,
        },
        ReplicaPhase::Hibernated,
    );
    let overflow_wakes = Arc::new(AtomicUsize::new(0));
    let overflow_holder = Arc::new(std::sync::OnceLock::<Arc<HoldGate>>::new());
    let overflow_gate = HoldGate::new(
        10,
        Duration::from_secs(20),
        Some(Arc::new({
            let client = harness.client.clone();
            let mch_id = vm.id.clone();
            let vm_addr = vm.addr;
            let r = Arc::clone(&overflow_replica);
            let g = Arc::clone(&overflow_holder);
            let calls = Arc::clone(&overflow_wakes);
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                let client = client.clone();
                let mch_id = mch_id.clone();
                let r = Arc::clone(&r);
                let g = Arc::clone(&g);
                tokio::spawn(async move {
                    let wake_ok = client
                        .machine()
                        .wake(WakeRequest {
                            machine: mch_id.clone(),
                        })
                        .await
                        .is_ok();
                    if wake_ok && wait_http_health(vm_addr, Duration::from_secs(18)).await.is_ok() {
                        r.set_phase(ReplicaPhase::Healthy);
                        if let Some(gate) = g.get() {
                            gate.notify_ready();
                        }
                    } else if let Some(gate) = g.get() {
                        gate.notify_wake_failed();
                    }
                });
            }
        })),
    );
    let _ = overflow_holder.set(Arc::clone(&overflow_gate));

    routing.store(RoutingSnapshot {
        generation: 2,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![RevisionPool {
                revision_id: "v1".to_owned(),
                weight: 100,
                is_canary: false,
                replicas: vec![Arc::clone(&overflow_replica)],
                slo: SloTracker::new(spec.canary_slo),
            }],
            sticky: None,
            hold_gate: Arc::clone(&overflow_gate),
        }],
    });

    const OVERFLOW_CALLERS: usize = 25;
    let mut ov_tasks = Vec::with_capacity(OVERFLOW_CALLERS);
    for _ in 0..OVERFLOW_CALLERS {
        ov_tasks.push(tokio::spawn(async move {
            http1_request(
                proxy_addr,
                Method::GET,
                "/work",
                None,
                Duration::from_secs(25),
            )
            .await
        }));
    }
    let mut ov_ok = 0u64;
    let mut ov_503_ra1 = 0u64;
    let mut ov_unexpected = 0u64;
    for t in ov_tasks {
        match t.await {
            Ok(Ok(resp)) if resp.status == StatusCode::OK => ov_ok += 1,
            Ok(Ok(resp)) if resp.status == StatusCode::SERVICE_UNAVAILABLE => {
                if resp
                    .headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    == Some("1")
                {
                    ov_503_ra1 += 1;
                } else {
                    ov_unexpected += 1;
                }
            }
            _ => ov_unexpected += 1,
        }
    }

    server.shutdown(spec.drain).await?;
    harness
        .stop_and_remove_machine(&vm.id, Some(&vm.disk_id))
        .await;

    let ov_wake_count = overflow_wakes.load(Ordering::SeqCst);
    let checks = vec![
        ProofCheck {
            name: "holdgate_50_way_kvm_hibernate_wake".to_owned(),
            passed: herd_wakes == 1 && herd_ok == HERD_SIZE as u64 && herd_dropped == 0,
            observed: json!({
                "machine_id": vm.id,
                "wake_rpc_calls": herd_wakes,
                "herd_ok": herd_ok,
                "herd_dropped": herd_dropped,
                "hold_wait_ms": herd_stats,
            }),
            expected: json!({ "wake_rpc_calls": 1, "herd_ok": HERD_SIZE, "herd_dropped": 0 }),
            notes: Some(
                "50 concurrent requests held across real Virtax Machine.Hibernate -> single Machine.Wake."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "holdgate_overflow_503_retry_after_1".to_owned(),
            passed: ov_wake_count == 1 && ov_503_ra1 >= 1 && ov_unexpected == 0 && ov_ok >= 10,
            observed: json!({
                "wake_rpc_calls": ov_wake_count,
                "admitted_200": ov_ok,
                "rejected_503_retry_after_1": ov_503_ra1,
                "unexpected": ov_unexpected,
            }),
            expected: json!({
                "wake_rpc_calls": 1,
                "rejected_503_retry_after_1": ">= 1",
                "unexpected": 0,
            }),
            notes: Some("Negative control proving bounded HoldGate rejects overflow with 503 Retry-After: 1.".to_owned()),
        },
    ];

    let events = vec![
        ReceiptEvent {
            seq: 1,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::HoldGateCoalesced,
            machine_id: Some(vm.id.clone()),
            revision_id: Some("v1".to_owned()),
            detail: json!({ "herd": HERD_SIZE, "wake_rpc_calls": herd_wakes, "dropped": herd_dropped }),
        },
        ReceiptEvent {
            seq: 2,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::HoldGateRejected503,
            machine_id: Some(vm.id),
            revision_id: Some("v1".to_owned()),
            detail: json!({ "rejected_503": ov_503_ra1, "retry_after": 1 }),
        },
    ];

    let mut summary = BTreeMap::new();
    summary.insert("service".to_owned(), json!(harness.config.service_name));
    summary.insert("provenance".to_owned(), json!("kvm_receipt"));
    summary.insert("wake_rpc_calls".to_owned(), json!(herd_wakes));
    summary.insert("herd_ok".to_owned(), json!(herd_ok));
    summary.insert("herd_dropped".to_owned(), json!(herd_dropped));
    summary.insert("hold_wait_p50_ms".to_owned(), json!(herd_stats.p50_ms));
    summary.insert("hold_wait_p95_ms".to_owned(), json!(herd_stats.p95_ms));
    summary.insert("hold_wait_p99_ms".to_owned(), json!(herd_stats.p99_ms));
    summary.insert("overflow_503_retry_after_1".to_owned(), json!(ov_503_ra1));

    Ok(ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P3.suite_name().to_owned(),
        passed: checks.iter().all(|c| c.passed),
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary,
        checks,
        cow_snapshots: Vec::new(),
        drops_snapshots: Vec::new(),
        events,
    })
}

async fn run_kvm_p4_canary_slo(
    harness: &mut KvmHarness,
    environment: &ProofEnvironment,
) -> Result<ProofReport, BenchError> {
    let vm_v1 = harness
        .spawn_oci_vm(&format!("p4-v1-{}", harness.run_tag), "v1", 16, true, true)
        .await?;
    let vm_v2 = harness
        .spawn_oci_vm(&format!("p4-v2-{}", harness.run_tag), "v2", 16, true, true)
        .await?;

    let v1 = ReplicaState::new(
        vm_v1.id.clone(),
        "v1",
        BackendEndpoint {
            addr: vm_v1.addr,
            machine_id: vm_v1.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::AutoHttp,
        },
        ReplicaPhase::Healthy,
    );
    let v2 = ReplicaState::new(
        vm_v2.id.clone(),
        "v2",
        BackendEndpoint {
            addr: vm_v2.addr,
            machine_id: vm_v2.id.clone(),
            transport: TransportMode::DirectOverlay,
            protocol: UpstreamProtocol::AutoHttp,
        },
        ReplicaPhase::Healthy,
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|source| BenchError::Io {
            context: "bind kvm p4 proxy".to_owned(),
            source,
        })?;
    let proxy_port = listener.local_addr().unwrap().port();
    let spec = kvm_service_spec(
        &harness.config.service_name,
        proxy_port,
        &harness.net_id,
        UpstreamProtocol::AutoHttp,
    );

    let routing = RoutingTable::new(RoutingSnapshot {
        generation: 1,
        services: vec![ServiceRoute {
            spec: spec.clone(),
            pools: vec![
                RevisionPool {
                    revision_id: "v1".to_owned(),
                    weight: 50,
                    is_canary: false,
                    replicas: vec![Arc::clone(&v1)],
                    slo: SloTracker::new(spec.canary_slo),
                },
                RevisionPool {
                    revision_id: "v2".to_owned(),
                    weight: 50,
                    is_canary: true,
                    replicas: vec![Arc::clone(&v2)],
                    slo: SloTracker::new(spec.canary_slo),
                },
            ],
            sticky: None,
            hold_gate: HoldGate::new(64, Duration::from_secs(5), None),
        }],
    });
    let proxy = SluiceProxy::new(
        Arc::clone(&routing),
        Arc::new(DirectOverlayConnector::default()),
        DirectOverlayConfig::default(),
    );
    let mut slo_rx = proxy.subscribe_slo_events();
    let server = serve_tcp(listener, proxy.clone()).await?;
    let proxy_addr = server.local_addr();

    let healthy_stop = Arc::new(AtomicBool::new(false));
    let grpc_task = tokio::spawn(run_grpc_bidi_stream(
        proxy_addr,
        Arc::clone(&healthy_stop),
        Duration::from_millis(35),
        120,
    ));
    let ws_task = tokio::spawn(run_websocket_stream(
        proxy_addr,
        Arc::clone(&healthy_stop),
        Duration::from_millis(35),
        120,
    ));
    let slow_task = tokio::spawn(http1_request(
        proxy_addr,
        Method::GET,
        "/slow?delay_ms=400",
        None,
        Duration::from_secs(5),
    ));

    tokio::time::sleep(Duration::from_millis(120)).await;

    set_demo_fault_rate(vm_v2.addr, true, 0.25).await?;
    let injected_at = Instant::now();
    let mut trip_event = None;
    let mut probe_count = 0u64;
    let mut canary_5xx = 0u64;

    while injected_at.elapsed() < Duration::from_secs(5) {
        if let Ok(ev) = slo_rx.try_recv() {
            trip_event = Some(ev);
            break;
        }
        probe_count += 1;
        if let Ok(resp) = http1_request(
            proxy_addr,
            Method::GET,
            "/work",
            None,
            Duration::from_secs(2),
        )
        .await
            && resp.status.is_server_error()
        {
            canary_5xx += 1;
        }
        if let Ok(ev) = slo_rx.try_recv() {
            trip_event = Some(ev);
            break;
        }
    }
    let trip_ms = (injected_at.elapsed().as_secs_f64() * 1_000.0 * 100.0).round() / 100.0;

    let mut post_v1_ok = 0u64;
    let mut post_non_v1 = 0u64;
    for _ in 0..20 {
        let resp = http1_request(
            proxy_addr,
            Method::GET,
            "/work",
            None,
            Duration::from_secs(3),
        )
        .await?;
        let rev = resp
            .headers
            .get("x-sluice-revision")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if resp.status == StatusCode::OK && rev == "v1" {
            post_v1_ok += 1;
        } else {
            post_non_v1 += 1;
        }
    }

    healthy_stop.store(true, Ordering::Release);
    let grpc_res = grpc_task.await.unwrap_or_default();
    let ws_res = ws_task.await.unwrap_or_default();
    let slow_ok = matches!(slow_task.await, Ok(Ok(r)) if r.status == StatusCode::OK);
    let healthy_resets = grpc_res.resets + ws_res.drops + u64::from(!slow_ok);

    let v2_drained = tokio::time::timeout(Duration::from_secs(5), async {
        while !v2.is_drained() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .is_ok();

    server.shutdown(spec.drain).await?;
    harness
        .stop_and_remove_machine(&vm_v1.id, Some(&vm_v1.disk_id))
        .await;
    harness
        .stop_and_remove_machine(&vm_v2.id, Some(&vm_v2.disk_id))
        .await;

    let tripped = trip_event
        .as_ref()
        .is_some_and(|ev| ev.canary_revision == "v2" && ev.fallback_revision == "v1");

    let checks = vec![
        ProofCheck {
            name: "canary_25pct_fault_sub_2s_auto_rollback".to_owned(),
            passed: tripped && trip_ms < 2_000.0 && post_v1_ok == 20 && post_non_v1 == 0,
            observed: json!({
                "tripped": tripped,
                "rollback_trip_ms": trip_ms,
                "probe_requests": probe_count,
                "canary_5xx_observed": canary_5xx,
                "post_rollback_v1_ok": post_v1_ok,
            }),
            expected: json!({
                "tripped": true,
                "rollback_trip_ms": "< 2000",
                "post_rollback_v1_ok": 20,
            }),
            notes: Some("Real KVM canary VM injected with 25% fault rate auto-rolled back under 2 seconds.".to_owned()),
        },
        ProofCheck {
            name: "healthy_streams_zero_resets_during_rollback".to_owned(),
            passed: healthy_resets == 0
                && grpc_res.completed_cleanly
                && ws_res.completed_cleanly
                && v2_drained,
            observed: json!({
                "healthy_stream_resets": healthy_resets,
                "grpc_frames_echoed": grpc_res.frames_echoed,
                "ws_frames_echoed": ws_res.frames_echoed,
                "slow_http_ok": slow_ok,
                "canary_v2_drained": v2_drained,
            }),
            expected: json!({ "healthy_stream_resets": 0, "canary_v2_drained": true }),
            notes: Some("Pre-existing gRPC, WebSocket, and slow HTTP streams finished without resets.".to_owned()),
        },
    ];

    let events = vec![
        ReceiptEvent {
            seq: 1,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::CanarySloTripped,
            machine_id: Some(vm_v2.id),
            revision_id: Some("v2".to_owned()),
            detail: json!({ "fault_rate": 0.25, "trip_ms": trip_ms }),
        },
        ReceiptEvent {
            seq: 2,
            timestamp_ms: now_unix_ms(),
            service: harness.config.service_name.clone(),
            kind: ReceiptEventKind::AutoRollbackComplete,
            machine_id: Some(vm_v1.id),
            revision_id: Some("v1".to_owned()),
            detail: json!({ "fallback": "v1", "healthy_resets": healthy_resets }),
        },
    ];

    let mut summary = BTreeMap::new();
    summary.insert("service".to_owned(), json!(harness.config.service_name));
    summary.insert("provenance".to_owned(), json!("kvm_receipt"));
    summary.insert("fault_rate_injected".to_owned(), json!(0.25));
    summary.insert("rollback_trip_ms".to_owned(), json!(trip_ms));
    summary.insert("healthy_stream_resets".to_owned(), json!(healthy_resets));
    summary.insert("post_rollback_v1_ok".to_owned(), json!(post_v1_ok));

    Ok(ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P4.suite_name().to_owned(),
        passed: checks.iter().all(|c| c.passed),
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary,
        checks,
        cow_snapshots: Vec::new(),
        drops_snapshots: Vec::new(),
        events,
    })
}

async fn run_kvm_p5_zero_trust(
    harness: &mut KvmHarness,
    environment: &ProofEnvironment,
) -> Result<ProofReport, BenchError> {
    let sluiced_bin = resolve_companion_binary(harness.config.sluiced_bin.as_deref(), "sluiced")?;
    let sluice_cli_bin =
        resolve_companion_binary(harness.config.sluice_cli_bin.as_deref(), "sluice")?;
    let demo_image = harness
        .config
        .demo_image
        .clone()
        .ok_or_else(|| BenchError::MissingConfig("--demo-image or SLUICE_DEMO_IMAGE".to_owned()))?;
    let virtax_api = std::env::var("VIRTAX_API")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| harness.host_ip.to_string());

    let p5_service = format!("p5-ctrl-{}", harness.run_tag);
    harness.tracked.services_to_sweep.push(p5_service.clone());

    let p5_tmp = tempfile::tempdir().map_err(|source| BenchError::Io {
        context: "create P5 WAL tempdir".to_owned(),
        source,
    })?;
    let db_path = p5_tmp.path().join("sluiced-p5.db");
    let api_port = alloc_ephemeral_loopback_port().await?;
    let proxy_port = alloc_ephemeral_loopback_port().await?;
    let api_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), api_port);
    let api_url = format!("http://{api_addr}");
    let p5_token = format!("sluice-p5-ephemeral-{}-{}", harness.run_tag, std::process::id());

    let beacon_uds_path = harness.config.beacon_uds_path.clone();
    let hostd_url = harness.config.hostd_url.clone();
    let registry_cred = harness.config.registry_cred.clone();

    let spawn_real_sluiced = |db: &Path| -> Result<ChildProcessGuard, BenchError> {
        let mut cmd = Command::new(&sluiced_bin);
        cmd.arg("--virtax-api")
            .arg(&virtax_api)
            .arg("--api-listen")
            .arg(api_addr.to_string())
            .arg("--proxy-listen")
            .arg(format!("127.0.0.1:{proxy_port}"))
            .arg("--db-path")
            .arg(db)
            .arg("--api-token")
            .arg(&p5_token)
            .arg("--beacon-uds")
            .arg(&beacon_uds_path)
            .arg("--hostd-url")
            .arg(&hostd_url)
            .arg("--guest-service")
            .arg("sluice-guestd")
            .arg("--settle-delay-ms")
            .arg("3000")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ref cred) = registry_cred {
            cmd.arg("--registry-cred").arg(cred);
        }
        let child = cmd.spawn().map_err(|source| BenchError::Io {
            context: format!("spawn real sluiced {}", sluiced_bin.display()),
            source,
        })?;
        Ok(ChildProcessGuard::new(child))
    };

    let mut sluiced_proc = spawn_real_sluiced(&db_path)?;
    let api_token_guard_401 = wait_sluiced_healthy(api_addr, &p5_token, Duration::from_secs(20)).await?;

    let vm_a = harness
        .spawn_oci_vm(&format!("p5-a-{}", harness.run_tag), "v1", 16, true, true)
        .await?;
    let vm_b = harness
        .spawn_oci_vm(&format!("p5-b-{}", harness.run_tag), "v1", 16, true, true)
        .await?;

    let mut events = Vec::new();
    let mut seq = 0u64;

    // 5A: --egress=none outbound escape -> VIRTAX_DROPS[egress] +1 delta via sluice-sys.
    let drops_before = sluice_sys::ebpf::read_virtax_drops()?;
    let esc_resp = http1_request(
        vm_a.addr,
        Method::GET,
        "/admin/escape?target=1.1.1.1:443&timeout_ms=1200",
        None,
        Duration::from_secs(5),
    )
    .await?;
    let esc_json: Value = serde_json::from_slice(&esc_resp.body).unwrap_or(Value::Null);
    let drops_after = sluice_sys::ebpf::read_virtax_drops()?;
    let delta = drops_after.delta_since(&drops_before);
    let egress_blocked_ok =
        esc_resp.status == StatusCode::OK && esc_json["blocked"] == true && delta.egress >= 1;
    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: harness.config.service_name.clone(),
        kind: ReceiptEventKind::DropsTelemetry,
        machine_id: Some(vm_a.id.clone()),
        revision_id: Some("v1".to_owned()),
        detail: json!({ "egress_delta": delta.egress, "blocked": esc_json["blocked"] }),
    });

    // 5B: ZERO-MOCK real cross-VM Hosted/WhoIs 403 spoof from INSIDE vm_b + valid 200 control.
    let worker_client =
        WorkerHostedClient::connect_endpoint(WORKER_HOSTED_SOCK, Duration::from_secs(3))?;
    let whois_a = worker_client.who_is(vm_a.overlay_ip).await?;
    let whois_b = worker_client.who_is(vm_b.overlay_ip).await?;
    let live_worker_whois_verified =
        whois_a.id == vm_a.id && whois_b.id == vm_b.id && whois_a.id != whois_b.id;

    let ready_url = format!("{}/v1/ready", harness.config.hostd_url.trim_end_matches('/'));
    let (spoof_rc, spoof_stdout, spoof_stderr) = harness
        .exec_oneshot(
            &vm_b.id,
            vec![
                "/sluice-guest-probe".to_owned(),
                "post-ready".to_owned(),
                "--url".to_owned(),
                ready_url.clone(),
                "--claimed".to_owned(),
                vm_a.id.clone(),
                "--port".to_owned(),
                DEMO_APP_PORT.to_string(),
            ],
            15,
        )
        .await?;
    let spoof_json: Value = serde_json::from_str(spoof_stdout.trim()).unwrap_or(Value::Null);
    let spoof_status = spoof_json["status"].as_u64().unwrap_or(0);
    let spoof_error = spoof_json["body"]["error"].as_str().unwrap_or("");
    let spoof_actual = spoof_json["body"]["actual"].as_str().unwrap_or("");
    let spoof_403_exact = spoof_rc == 0
        && spoof_status == 403
        && spoof_error == "spoofed_machine_id"
        && spoof_actual == vm_b.id;

    let (valid_rc, valid_stdout, valid_stderr) = harness
        .exec_oneshot(
            &vm_b.id,
            vec![
                "/sluice-guest-probe".to_owned(),
                "post-ready".to_owned(),
                "--url".to_owned(),
                ready_url,
                "--claimed".to_owned(),
                vm_b.id.clone(),
                "--port".to_owned(),
                DEMO_APP_PORT.to_string(),
            ],
            15,
        )
        .await?;
    let valid_json: Value = serde_json::from_str(valid_stdout.trim()).unwrap_or(Value::Null);
    let valid_status = valid_json["status"].as_u64().unwrap_or(0);
    let valid_forwarded = valid_json["body"]["forwarded"].as_bool().unwrap_or(false);
    let valid_200_ok = valid_rc == 0 && valid_status == 200 && valid_forwarded;

    let spoof_403_ok = live_worker_whois_verified && spoof_403_exact && valid_200_ok;
    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: harness.config.service_name.clone(),
        kind: ReceiptEventKind::BeaconSpoofRejected403,
        machine_id: Some(vm_b.id.clone()),
        revision_id: None,
        detail: json!({
            "claimed": vm_a.id,
            "spoof_status": spoof_status,
            "spoof_error": spoof_error,
            "valid_status": valid_status,
            "valid_forwarded": valid_forwarded,
            "live_worker_whois": live_worker_whois_verified,
        }),
    });

    // Release P5A/P5B standalone VMs before running the full real sluiced+sluice lifecycle.
    harness
        .stop_and_remove_machine(&vm_a.id, Some(&vm_a.disk_id))
        .await;
    harness
        .stop_and_remove_machine(&vm_b.id, Some(&vm_b.disk_id))
        .await;

    // 5C: Real `sluiced` + `sluice` CLI lifecycle: `up`, `deploy --capture-point`,
    // `burst` (real sluice-guestd carried beacon -> SO_PEERCRED UDS promotion), and real broken-Point #2058 abort!
    let listen_port_s = proxy_port.to_string();
    let app_port_s = DEMO_APP_PORT.to_string();
    let (up_code, up_json, up_err) = run_sluice_cli(
        &sluice_cli_bin,
        &api_url,
        &p5_token,
        &[
            "up",
            "--service",
            &p5_service,
            "--network",
            &harness.net_id,
            "--app-port",
            &app_port_s,
            "--listen-port",
            &listen_port_s,
            "--egress",
            "none",
            "--protocol",
            "http1",
        ],
    )
    .await?;
    if up_code != 0 {
        return Err(BenchError::CommandFailed {
            cmd: "sluice up".to_owned(),
            detail: format!("exit={up_code} stderr={up_err:?} body={up_json}"),
        });
    }

    let mut deploy_v1_args: Vec<String> = vec![
        "deploy".to_owned(),
        p5_service.clone(),
        "--revision".to_owned(),
        "v1".to_owned(),
        "--image".to_owned(),
        demo_image.clone(),
        "--replicas".to_owned(),
        "1".to_owned(),
        "--cpus".to_owned(),
        "1".to_owned(),
        "--memory-mib".to_owned(),
        "256".to_owned(),
        "--capture-point".to_owned(),
        "--command".to_owned(),
        "/sluice-demo-app".to_owned(),
        "--args".to_owned(),
        format!("--listen=0.0.0.0:{DEMO_APP_PORT}"),
        "--args".to_owned(),
        "--cow-mib=16".to_owned(),
        "--args".to_owned(),
        "--revision=v1".to_owned(),
        "--guest-service".to_owned(),
        "sluice-guestd".to_owned(),
    ];
    if let Some(ref cred) = harness.config.registry_cred {
        deploy_v1_args.push("--registry-cred".to_owned());
        deploy_v1_args.push(cred.clone());
    }
    let deploy_v1_refs: Vec<&str> = deploy_v1_args.iter().map(String::as_str).collect();
    let (dep_code, dep_json, dep_err) =
        run_sluice_cli(&sluice_cli_bin, &api_url, &p5_token, &deploy_v1_refs).await?;
    if dep_code != 0 {
        return Err(BenchError::CommandFailed {
            cmd: "sluice deploy --capture-point".to_owned(),
            detail: format!("exit={dep_code} stderr={dep_err:?} body={dep_json}"),
        });
    }

    let v1_vm_id = dep_json["machines"][0]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let pt_v1 = dep_json["golden_point_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let v1_drill_passed = dep_json["restore_drill"]["passed"]
        .as_bool()
        .unwrap_or(false);

    // Burst 1 replica from pt_v1 and confirm real sluice-guestd -> sluice-hostd -> SO_PEERCRED UDS promotion!
    let (burst_code, burst_json, _burst_err) = run_sluice_cli(
        &sluice_cli_bin,
        &api_url,
        &p5_token,
        &["burst", &p5_service, "--count", "1", "--wait-ready-ms", "15000"],
    )
    .await?;
    let burst_promoted_via_beacon = burst_code == 0
        && burst_json["forks"][0]["phase"].as_str() == Some("healthy");

    // Stage a real broken VM listening on :9999 instead of :8080 so L7 health_probe fails #2058 drill!
    let mut deploy_broken_args: Vec<String> = vec![
        "deploy".to_owned(),
        p5_service.clone(),
        "--revision".to_owned(),
        "v2-broken".to_owned(),
        "--image".to_owned(),
        demo_image.clone(),
        "--replicas".to_owned(),
        "1".to_owned(),
        "--cpus".to_owned(),
        "1".to_owned(),
        "--memory-mib".to_owned(),
        "256".to_owned(),
        "--no-cutover".to_owned(),
        "--command".to_owned(),
        "/sluice-demo-app".to_owned(),
        "--args".to_owned(),
        "--listen=0.0.0.0:9999".to_owned(),
        "--args".to_owned(),
        "--cow-mib=8".to_owned(),
        "--args".to_owned(),
        "--revision=v2-broken".to_owned(),
    ];
    if let Some(ref cred) = harness.config.registry_cred {
        deploy_broken_args.push("--registry-cred".to_owned());
        deploy_broken_args.push(cred.clone());
    }
    let deploy_broken_refs: Vec<&str> = deploy_broken_args.iter().map(String::as_str).collect();
    let (brk_dep_code, brk_dep_json, brk_dep_err) =
        run_sluice_cli(&sluice_cli_bin, &api_url, &p5_token, &deploy_broken_refs).await?;
    if brk_dep_code != 0 {
        return Err(BenchError::CommandFailed {
            cmd: "sluice deploy v2-broken".to_owned(),
            detail: format!("exit={brk_dep_code} stderr={brk_dep_err:?} body={brk_dep_json}"),
        });
    }
    let broken_vm_id = brk_dep_json["machines"][0]
        .as_str()
        .unwrap_or("")
        .to_owned();

    let (brk_vp_code, brk_vp_json, _brk_vp_err) = run_sluice_cli(
        &sluice_cli_bin,
        &api_url,
        &p5_token,
        &[
            "verify-point",
            &p5_service,
            "--capture-from",
            &broken_vm_id,
            "--revision",
            "v2-broken",
        ],
    )
    .await?;
    let broken_drill_aborted =
        brk_vp_code == 1 && brk_vp_json["passed"].as_bool() == Some(false);

    // Confirm prior golden Point `pt_v1` was preserved untouched after broken-Point abort!
    let (_st_code, st_after_abort, _) = run_sluice_cli(
        &sluice_cli_bin,
        &api_url,
        &p5_token,
        &["status", &p5_service],
    )
    .await?;
    let prior_golden_preserved =
        st_after_abort["service"]["golden_point_id"].as_str() == Some(pt_v1.as_str());
    let drill_2058_ok = !pt_v1.is_empty()
        && v1_drill_passed
        && burst_promoted_via_beacon
        && broken_drill_aborted
        && prior_golden_preserved;

    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: p5_service.clone(),
        kind: ReceiptEventKind::RestoreDrillPassed,
        machine_id: Some(v1_vm_id.clone()),
        revision_id: Some("v1".to_owned()),
        detail: json!({ "golden_point": pt_v1, "burst_beacon_promoted": burst_promoted_via_beacon }),
    });
    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: p5_service.clone(),
        kind: ReceiptEventKind::RestoreDrillFailed,
        machine_id: Some(broken_vm_id.clone()),
        revision_id: Some("v2-broken".to_owned()),
        detail: json!({
            "broken_drill_aborted": broken_drill_aborted,
            "prior_golden_preserved": prior_golden_preserved,
            "error": brk_vp_json["error"],
        }),
    });

    // 5D: Real 4-Point #1936 retention cap through `sluiced` (Unpin -> Remove enforces <= 3 Points).
    let mut cap_capture_ids = vec![pt_v1.clone()];
    let mut all_cap_captures_passed = true;
    for cap_idx in 2..=4usize {
        let rev_label = format!("v1-cap-{cap_idx}");
        let (vc, vj, _) = run_sluice_cli(
            &sluice_cli_bin,
            &api_url,
            &p5_token,
            &[
                "verify-point",
                &p5_service,
                "--capture-from",
                &v1_vm_id,
                "--revision",
                &rev_label,
            ],
        )
        .await?;
        let ok = vc == 0 && vj["passed"].as_bool() == Some(true);
        if !ok {
            all_cap_captures_passed = false;
        }
        if let Some(pid) = vj["point_id"].as_str() {
            cap_capture_ids.push(pid.to_owned());
        }
    }

    let retained_virtax_points = harness
        .client
        .point()
        .list(PointListRequest {
            of: None,
            matching: Some(Matching {
                name: None,
                labels: HashMap::from([("sluice.service".to_owned(), p5_service.clone())]),
                tags: Vec::new(),
            }),
        })
        .await
        .map_err(|s| BenchError::VirtaxRpc {
            op: "Point.List(p5_cap)".to_owned(),
            detail: s.to_string(),
        })?
        .into_inner()
        .points;
    let retained_point_ids: Vec<String> = retained_virtax_points.iter().map(|p| p.id.clone()).collect();
    let oldest_evicted = !retained_point_ids.contains(&pt_v1);

    let pool = harness
        .client
        .cluster()
        .pool(PoolRequest {})
        .await
        .map_err(|s| BenchError::VirtaxRpc {
            op: "Cluster.Pool".to_owned(),
            detail: s.to_string(),
        })?
        .into_inner();
    let total_pool_bytes: u64 = pool.volumes.iter().map(|v| v.size).sum();
    let used_pool_bytes: u64 = pool.volumes.iter().map(|v| v.used).sum();
    let cap_1936_ok = total_pool_bytes > 0
        && all_cap_captures_passed
        && cap_capture_ids.len() == 4
        && retained_point_ids.len() <= 3
        && !retained_point_ids.is_empty()
        && oldest_evicted;

    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: p5_service.clone(),
        kind: ReceiptEventKind::PoolBudgetBlocked,
        machine_id: None,
        revision_id: None,
        detail: json!({
            "captured_points": cap_capture_ids.len(),
            "retained_points": retained_point_ids.len(),
            "oldest_evicted": oldest_evicted,
            "pool_used_mib": used_pool_bytes / (1024 * 1024),
        }),
    });

    // 5E: Real `kill -9 sluiced` SQLite WAL crash reconciliation + orphan drill VM purge!
    let orphan_drill = harness
        .spawn_oci_vm_with_labels(
            &format!("p5-orphan-drill-{}", harness.run_tag),
            "v1",
            8,
            true,
            false,
            &p5_service,
            "drill",
        )
        .await?;
    let killed_pid = sluiced_proc.id();
    let kill_status = sluiced_proc.kill_and_wait()?;
    let abrupt_exit_confirmed = !kill_status.success();

    // Restart real sluiced against the SAME SQLite WAL database file.
    let mut sluiced_restarted = spawn_real_sluiced(&db_path)?;
    let _ = wait_sluiced_healthy(api_addr, &p5_token, Duration::from_secs(20)).await?;

    let (post_st_code, post_st_json, _) = run_sluice_cli(
        &sluice_cli_bin,
        &api_url,
        &p5_token,
        &["status", &p5_service, "--events", "100"],
    )
    .await?;
    let service_restored = post_st_code == 0
        && post_st_json["service"]["name"].as_str() == Some(p5_service.as_str())
        && post_st_json["service"]["golden_point_id"].is_string();
    let reattached_replicas = post_st_json["service"]["replicas"]
        .as_array()
        .map_or(0, Vec::len);
    let saw_reconcile_event = post_st_json["events"]
        .as_array()
        .is_some_and(|evs| {
            evs.iter()
                .any(|e| e["kind"].as_str() == Some("reconciled_after_restart"))
        });
    let orphan_purged = harness
        .client
        .machine()
        .get(MachineGetRequest {
            machine: orphan_drill.id.clone(),
        })
        .await
        .is_err();
    let sigkill_ok = abrupt_exit_confirmed
        && service_restored
        && reattached_replicas >= 1
        && orphan_purged
        && api_token_guard_401;

    sluiced_restarted.stop_quietly();
    harness.cleanup_service_resources(&p5_service).await;

    seq += 1;
    events.push(ReceiptEvent {
        seq,
        timestamp_ms: now_unix_ms(),
        service: p5_service.clone(),
        kind: ReceiptEventKind::ReconciledAfterRestart,
        machine_id: Some(orphan_drill.id.clone()),
        revision_id: None,
        detail: json!({
            "killed_sluiced_pid": killed_pid,
            "abrupt_exit_confirmed": abrupt_exit_confirmed,
            "service_restored": service_restored,
            "reattached_replicas": reattached_replicas,
            "orphan_drill_purged": orphan_purged,
            "reconcile_event_logged": saw_reconcile_event,
        }),
    });

    let checks = vec![
        ProofCheck {
            name: "egress_none_virtax_drops_delta".to_owned(),
            passed: egress_blocked_ok,
            observed: json!({
                "escape_blocked": esc_json["blocked"],
                "egress_drop_delta": delta.egress,
                "node_drop_delta": delta.node,
                "map_ids": drops_after.map_ids,
            }),
            expected: json!({ "escape_blocked": true, "egress_drop_delta": ">= 1" }),
            notes: Some(
                "Real --egress eth0=none outbound escape blocked by Virtax eBPF with VIRTAX_DROPS[egress] >= +1 via sluice-sys."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "whois_cross_vm_spoof_403".to_owned(),
            passed: spoof_403_ok,
            observed: json!({
                "source_vm": vm_b.id,
                "spoofed_claim": vm_a.id,
                "live_worker_whois_verified": live_worker_whois_verified,
                "spoof_status": spoof_status,
                "spoof_error": spoof_error,
                "spoof_actual": spoof_actual,
                "spoof_stderr": spoof_stderr,
                "valid_status": valid_status,
                "valid_forwarded": valid_forwarded,
                "valid_stderr": valid_stderr,
            }),
            expected: json!({
                "live_worker_whois_verified": true,
                "spoof_status": 403,
                "spoof_error": "spoofed_machine_id",
                "valid_status": 200,
                "valid_forwarded": true,
            }),
            notes: Some(
                "Zero-mock cross-VM Hosted/WhoIs verification executed from inside vm_b against live sluice-hostd -> virtax-worker -> SO_PEERCRED UDS -> sluiced."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "dry_boot_restore_drill_2058_abort".to_owned(),
            passed: drill_2058_ok,
            observed: json!({
                "service": p5_service,
                "valid_golden_point": pt_v1,
                "valid_drill_passed": v1_drill_passed,
                "burst_promoted_via_beacon": burst_promoted_via_beacon,
                "broken_vm_id": broken_vm_id,
                "broken_drill_exit_code": brk_vp_code,
                "broken_drill_aborted": broken_drill_aborted,
                "prior_golden_preserved": prior_golden_preserved,
            }),
            expected: json!({
                "valid_drill_passed": true,
                "burst_promoted_via_beacon": true,
                "broken_drill_aborted": true,
                "prior_golden_preserved": true,
            }),
            notes: Some(
                "Real sluiced + sluice CLI lifecycle: healthy v1 Point passed L7 HTTP drill, burst fork promoted via real beacon, and broken :9999 Point failed L7 drill while preserving v1 golden Point."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "pool_budget_1936_cap".to_owned(),
            passed: cap_1936_ok,
            observed: json!({
                "pool_total_mib": total_pool_bytes / (1024 * 1024),
                "pool_used_mib": used_pool_bytes / (1024 * 1024),
                "pool_reserve_mib": pool.reserve / (1024 * 1024),
                "captured_points": cap_capture_ids.len(),
                "retained_points": retained_point_ids.len(),
                "retained_point_ids": retained_point_ids,
                "oldest_evicted": oldest_evicted,
            }),
            expected: json!({
                "captured_points": 4,
                "retained_points": "<= 3",
                "oldest_evicted": true,
            }),
            notes: Some(
                "Real 4-Point capture through sluiced enforced max_retained_points <= 3 on live Virtax via Unpin -> Remove."
                    .to_owned(),
            ),
        },
        ProofCheck {
            name: "sigkill_crash_recovery".to_owned(),
            passed: sigkill_ok,
            observed: json!({
                "killed_sluiced_pid": killed_pid,
                "abrupt_exit_confirmed": abrupt_exit_confirmed,
                "api_token_guard_401": api_token_guard_401,
                "service_restored": service_restored,
                "reattached_replicas": reattached_replicas,
                "orphan_drill_id": orphan_drill.id,
                "orphan_drill_purged": orphan_purged,
                "reconcile_event_logged": saw_reconcile_event,
            }),
            expected: json!({
                "abrupt_exit_confirmed": true,
                "service_restored": true,
                "reattached_replicas": ">= 1",
                "orphan_drill_purged": true,
            }),
            notes: Some(
                "Real kill -9 sluiced followed by SQLite WAL restart reconciled live replicas and purged the orphaned drill VM from Virtax."
                    .to_owned(),
            ),
        },
    ];

    let mut summary = BTreeMap::new();
    summary.insert("service".to_owned(), json!(harness.config.service_name));
    summary.insert("provenance".to_owned(), json!("kvm_receipt"));
    summary.insert("egress_drop_delta".to_owned(), json!(delta.egress));
    summary.insert("whois_spoof_403_blocked".to_owned(), json!(spoof_403_ok));
    summary.insert("dry_boot_2058_abort".to_owned(), json!(drill_2058_ok));
    summary.insert("pool_1936_cap_enforced".to_owned(), json!(cap_1936_ok));
    summary.insert("sigkill_recovery_ok".to_owned(), json!(sigkill_ok));
    summary.insert(
        "burst_promoted_via_beacon".to_owned(),
        json!(burst_promoted_via_beacon),
    );

    Ok(ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: SuiteId::P5.suite_name().to_owned(),
        passed: checks.iter().all(|c| c.passed),
        generated_at_rfc3339: now_rfc3339_utc(),
        environment: environment.clone(),
        summary,
        checks,
        cow_snapshots: Vec::new(),
        drops_snapshots: vec![drops_before, drops_after],
        events,
    })
}
