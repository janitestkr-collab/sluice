#![forbid(unsafe_code)]

//! Operator CLI (`sluice`) for driving `sluiced` and benchmarking hitless cutovers & burst scaling.

pub mod client;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sluice_proto::{
    DrainPolicy, EgressPolicy, MatchRule, ProbeKind, ProbeSpec, ScalePolicy, ServiceSpec,
    SloPolicy, SpecError, TransportMode, UpstreamProtocol,
};
use thiserror::Error;
use tokio::sync::{Mutex, Notify};

use crate::client::{HttpClientError, SluicedHttpClient, send_http_request_with_options};

pub const DEFAULT_SLUICED_API: &str = "http://127.0.0.1:9480";
pub const DEFAULT_MUTATING_TIMEOUT_S: u64 = 180;
pub const DEFAULT_READONLY_TIMEOUT_S: u64 = 30;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("HTTP client error: {0}")]
    Http(#[from] HttpClientError),

    #[error("failed to read spec file {path}: {source}")]
    ReadSpec {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse ServiceSpec: {0}")]
    ParseSpec(String),

    #[error("ServiceSpec validation failed: {0}")]
    InvalidSpec(#[from] SpecError),

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Top-level `sluice` CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "sluice",
    version,
    about = "Zero-downtime L7/gRPC ingress and warm-Point burst CLI for Virtax"
)]
pub struct Cli {
    /// Base URL of the sluiced operator API (http:// or https://).
    #[arg(long, env = "SLUICE_API", default_value = DEFAULT_SLUICED_API, global = true)]
    pub api: String,

    /// Optional Bearer authentication token for sluiced.
    #[arg(long, env = "SLUICE_API_TOKEN", global = true)]
    pub token: Option<String>,

    /// HTTP request timeout in seconds (defaults to 180s for mutating commands, 30s for status/health).
    #[arg(long = "timeout-s", env = "SLUICE_TIMEOUT_S", global = true)]
    pub timeout_s: Option<u64>,

    /// Optional custom PEM CA certificate file for https:// endpoints.
    #[arg(long = "ca-cert", env = "SLUICE_CA_CERT", global = true)]
    pub ca_cert: Option<PathBuf>,

    /// Emit machine-readable JSON output instead of human summary lines.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Verify sluiced cluster health or apply a declarative ServiceSpec (TOML/JSON).
    Up(UpArgs),
    /// Deploy a service revision and optionally capture a verified golden Point.
    Deploy(DeployArgs),
    /// Perform a hitless atomic cutover to a target revision.
    Cutover(CutoverArgs),
    /// Shift weighted traffic to a canary revision guarded by the rolling SLO breaker.
    Canary(CanaryArgs),
    /// Roll back an active canary or revert to a previous revision with full drain fencing.
    Rollback(RollbackArgs),
    /// Drain active streams and hibernate a service for scale-to-zero HoldGate wake.
    Hibernate(HibernateArgs),
    /// Fork warm-Point burst replicas for a service via DiskBank.
    Burst(BurstArgs),
    /// Inspect sluiced cluster health, service pools, replicas, and optional kernel telemetry.
    Status(StatusArgs),
    /// Display a live operator table of services, revisions, in-flight/WS, HoldGate, SLO, and CoW/drops.
    Top(TopArgs),
    /// Dry-run declarative diff comparing a local ServiceSpec (.toml/.json) against the running cluster.
    Diff(DiffArgs),
    /// Show structured recent receipt events for a service (or _cluster).
    Logs(LogsArgs),
    /// Execute a mandatory dry-boot restore drill against a Point.
    VerifyPoint(VerifyPointArgs),
    /// Run a concurrent HTTP benchmark against a service endpoint (optionally during cutover/burst).
    Bench(BenchArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EgressModeArg {
    None,
    All,
}

impl From<EgressModeArg> for EgressPolicy {
    fn from(value: EgressModeArg) -> Self {
        match value {
            EgressModeArg::None => EgressPolicy::None,
            EgressModeArg::All => EgressPolicy::All,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProtocolArg {
    Http1,
    H2cGrpc,
    AutoHttp,
}

impl From<ProtocolArg> for UpstreamProtocol {
    fn from(value: ProtocolArg) -> Self {
        match value {
            ProtocolArg::Http1 => UpstreamProtocol::Http1,
            ProtocolArg::H2cGrpc => UpstreamProtocol::H2cGrpc,
            ProtocolArg::AutoHttp => UpstreamProtocol::AutoHttp,
        }
    }
}

#[derive(Debug, Args)]
pub struct UpArgs {
    /// Path to a declarative ServiceSpec file (.toml or .json).
    #[arg(long, short = 'f')]
    pub spec: Option<PathBuf>,

    /// Register a service inline by name when --spec is omitted.
    #[arg(long)]
    pub service: Option<String>,

    /// Upstream application port for inline service registration.
    #[arg(long, default_value_t = 8080)]
    pub app_port: u16,

    /// Virtax network ID for inline service registration.
    #[arg(long, default_value = "net_default")]
    pub network: String,

    /// Match hostname for inline service registration.
    #[arg(long)]
    pub host: Option<String>,

    /// Match path prefix for inline service registration.
    #[arg(long)]
    pub path_prefix: Option<String>,

    /// Match listen port for inline service registration.
    #[arg(long)]
    pub listen_port: Option<u16>,

    /// Upstream protocol for inline service registration.
    #[arg(long, value_enum, default_value_t = ProtocolArg::AutoHttp)]
    pub protocol: ProtocolArg,

    /// Outbound egress policy for inline service registration (none or all).
    #[arg(long, value_enum, default_value_t = EgressModeArg::None)]
    pub egress: EgressModeArg,
}

#[derive(Debug, Args)]
pub struct DeployArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Target revision identifier (e.g. rev_v1, v2).
    #[arg(long, short = 'r', default_value = "v1")]
    pub revision: String,

    /// Optional OCI image reference to create boot disks from.
    #[arg(long)]
    pub image: Option<String>,

    /// Optional Virtax registry credential ID for private/local OCI pulls.
    #[arg(long = "registry-cred")]
    pub registry_cred: Option<String>,

    /// Optional existing Virtax disk ID to clone.
    #[arg(long)]
    pub disk: Option<String>,

    /// Optional verified Point ID to fork from.
    #[arg(long)]
    pub point: Option<String>,

    /// Number of replicas to provision for this revision.
    #[arg(long)]
    pub replicas: Option<u32>,

    /// Capture, pin, and dry-boot drill a golden Point after starting.
    #[arg(long, default_value_t = false)]
    pub capture_point: bool,

    /// Stage replicas without performing an immediate cutover.
    #[arg(long, default_value_t = false)]
    pub no_cutover: bool,

    /// Optional vCPU count for newly created machines.
    #[arg(long)]
    pub cpus: Option<u32>,

    /// Optional memory size in MiB for newly created machines.
    #[arg(long)]
    pub memory_mib: Option<u64>,

    /// Optional entrypoint command override for FromOci machines (repeatable).
    #[arg(long, allow_hyphen_values = true)]
    pub command: Vec<String>,

    /// Optional workload argument override for FromOci machines (repeatable).
    #[arg(long, allow_hyphen_values = true)]
    pub args: Vec<String>,

    /// Optional Virtax guest service name attached to FromOci machines (e.g. sluice-guestd).
    #[arg(long)]
    pub guest_service: Option<String>,
}

#[derive(Debug, Args)]
pub struct CutoverArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Target revision to cut traffic over to.
    #[arg(long = "to", alias = "revision")]
    pub to_revision: String,

    /// Optional replica count to provision if target revision has no running replicas.
    #[arg(long)]
    pub replicas: Option<u32>,

    /// Optional OCI image reference when provisioning target replicas.
    #[arg(long)]
    pub image: Option<String>,

    /// Optional Virtax registry credential ID for private/local OCI pulls.
    #[arg(long = "registry-cred")]
    pub registry_cred: Option<String>,

    /// Optional existing disk ID when provisioning target replicas.
    #[arg(long)]
    pub disk: Option<String>,

    /// Optional Point ID to fork target replicas from.
    #[arg(long)]
    pub point: Option<String>,

    /// Keep old revision machines running after drain instead of stopping them.
    #[arg(long, default_value_t = false)]
    pub keep_old: bool,

    /// Optional entrypoint command override when provisioning target replicas.
    #[arg(long, allow_hyphen_values = true)]
    pub command: Vec<String>,

    /// Optional workload argument override when provisioning target replicas.
    #[arg(long, allow_hyphen_values = true)]
    pub args: Vec<String>,

    /// Optional Virtax guest service name attached when provisioning target replicas.
    #[arg(long)]
    pub guest_service: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum StickyModeArg {
    Exact,
    Hash,
}

#[derive(Debug, Args)]
pub struct CanaryArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Canary revision identifier.
    #[arg(long, alias = "to")]
    pub revision: String,

    /// Percentage of traffic routed to the canary revision (0..=100).
    #[arg(long)]
    pub weight: u32,

    /// Optional sticky affinity HTTP header name.
    #[arg(long)]
    pub sticky_header: Option<String>,

    /// Sticky affinity matching mode (exact or hash).
    #[arg(long, value_enum, default_value_t = StickyModeArg::Exact)]
    pub sticky_mode: StickyModeArg,

    /// Optional replica count to provision for the canary revision.
    #[arg(long)]
    pub replicas: Option<u32>,

    /// Optional OCI image reference for canary replicas.
    #[arg(long)]
    pub image: Option<String>,

    /// Optional Virtax registry credential ID for private/local OCI pulls.
    #[arg(long = "registry-cred")]
    pub registry_cred: Option<String>,

    /// Optional Point ID for canary replicas.
    #[arg(long)]
    pub point: Option<String>,

    /// Optional entrypoint command override for canary replicas.
    #[arg(long, allow_hyphen_values = true)]
    pub command: Vec<String>,

    /// Optional workload argument override for canary replicas.
    #[arg(long, allow_hyphen_values = true)]
    pub args: Vec<String>,

    /// Optional Virtax guest service name attached to canary replicas.
    #[arg(long)]
    pub guest_service: Option<String>,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Optional fallback revision to restore.
    #[arg(long = "to")]
    pub to_revision: Option<String>,

    /// Optional explicit canary revision to drain and stop.
    #[arg(long)]
    pub canary: Option<String>,
}

#[derive(Debug, Args)]
pub struct HibernateArgs {
    /// Service name to drain and hibernate.
    pub service: String,
}

#[derive(Debug, Args)]
pub struct BurstArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Number of warm-Point burst replicas to fork (defaults to 1).
    #[arg(long, default_value_t = 1)]
    pub count: usize,

    /// Optional timeout in milliseconds to await readiness beacon promotion.
    #[arg(long)]
    pub wait_ready_ms: Option<u64>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Optional service name; omit to display cluster-wide status.
    pub service: Option<String>,

    /// Include live host kernel CoW RAM and VIRTAX_DROPS telemetry snapshots.
    #[arg(long, default_value_t = false)]
    pub telemetry: bool,

    /// Include up to N most recent receipt events.
    #[arg(long)]
    pub events: Option<usize>,
}

#[derive(Debug, Args)]
pub struct TopArgs {
    /// Optional service name filter; omit to show all services.
    pub service: Option<String>,

    /// Continuously refresh the live operator table.
    #[arg(long, short = 'w', default_value_t = false)]
    pub watch: bool,

    /// Refresh interval in milliseconds when --watch is enabled.
    #[arg(long, default_value_t = 1_000)]
    pub interval_ms: u64,

    /// Number of table snapshots to collect (defaults to 1 unless --watch is set).
    #[arg(long, short = 'n')]
    pub iterations: Option<usize>,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Path to a declarative ServiceSpec file (.toml or .json).
    pub spec: PathBuf,

    /// Return exit code 2 when differences are detected (0 when in sync).
    #[arg(long, default_value_t = false)]
    pub exit_code: bool,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Service name registered in sluiced (or _cluster for cluster-wide events).
    pub service: String,

    /// Maximum number of recent receipt events to return.
    #[arg(long, short = 'n', default_value_t = 50)]
    pub limit: usize,

    /// Optional sequence cursor; return events strictly after this seq instead of tailing.
    #[arg(long)]
    pub after: Option<u64>,

    /// Optional event kind filter (e.g. cutover_drained, restore_drill_passed).
    #[arg(long)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffEntry {
    pub path: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

#[derive(Debug, Args)]
pub struct VerifyPointArgs {
    /// Service name registered in sluiced.
    pub service: String,

    /// Optional Point ID to dry-boot drill (defaults to current golden Point).
    #[arg(long)]
    pub point: Option<String>,

    /// Optional machine ID to capture a fresh candidate Point from before drilling.
    #[arg(long)]
    pub capture_from: Option<String>,

    /// Optional revision label associated with the Point drill.
    #[arg(long)]
    pub revision: Option<String>,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Target HTTP endpoint URL to benchmark (e.g. http://127.0.0.1:8080/work).
    #[arg(long)]
    pub url: String,

    /// Total number of HTTP requests to execute.
    #[arg(long, short = 'n', default_value_t = 100)]
    pub requests: usize,

    /// Concurrent worker count.
    #[arg(long, short = 'c', default_value_t = 16)]
    pub concurrency: usize,

    /// HTTP method (GET or POST).
    #[arg(long, default_value = "GET")]
    pub method: String,

    /// Per-request timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    pub timeout_ms: u64,

    /// Optional service name to trigger a mid-benchmark burst or cutover on sluiced.
    #[arg(long)]
    pub service: Option<String>,

    /// Optional burst replica count triggered halfway through the benchmark.
    #[arg(long)]
    pub burst: Option<usize>,

    /// Optional target revision cutover triggered halfway through the benchmark.
    #[arg(long)]
    pub cutover_to: Option<String>,

    /// Optional Bearer token sent on benchmark requests to --url.
    #[arg(long)]
    pub target_token: Option<String>,

    /// Additional HTTP headers sent on benchmark requests (repeatable, "Name: Value").
    #[arg(long = "header")]
    pub headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub url: String,
    pub total_requests: usize,
    pub concurrency: usize,
    pub succeeded_2xx: usize,
    pub status_5xx: usize,
    pub other_status: usize,
    pub transport_errors: usize,
    pub dropped_requests: usize,
    pub duration_ms: u64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_triggered_at_request: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_error: Option<String>,
}

/// Structured command output containing rendered text and process exit code.
#[derive(Debug, Clone)]
pub struct CliOutput {
    pub stdout: String,
    pub exit_code: i32,
}

/// Parses a `ServiceSpec` from either JSON or TOML text and validates all contract invariants.
pub fn parse_service_spec_str(raw: &str, hint_ext: Option<&str>) -> Result<ServiceSpec, CliError> {
    let trimmed = raw.trim();
    let spec: ServiceSpec = if hint_ext == Some("json") || trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|e| CliError::ParseSpec(e.to_string()))?
    } else {
        toml::from_str(trimmed).map_err(|e| CliError::ParseSpec(e.to_string()))?
    };
    spec.validate()?;
    Ok(spec)
}

fn format_output(json_mode: bool, payload: &Value, human: String, exit_code: i32) -> Result<CliOutput, CliError> {
    let stdout = if json_mode {
        serde_json::to_string_pretty(payload)?
    } else {
        human
    };
    Ok(CliOutput { stdout, exit_code })
}

fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Computes the effective CLI HTTP timeout: explicit `--timeout-s`, else `180s` for mutating
/// control-plane commands and `30s` for read-only status/health checks.
pub fn effective_timeout_secs(cli: &Cli) -> Result<u64, CliError> {
    if let Some(secs) = cli.timeout_s {
        if secs == 0 {
            return Err(CliError::InvalidArg(
                "--timeout-s must be >= 1".to_owned(),
            ));
        }
        return Ok(secs);
    }
    let is_readonly = match &cli.command {
        Command::Status(_) | Command::Top(_) | Command::Diff(_) | Command::Logs(_) => true,
        Command::Up(up) => up.spec.is_none() && up.service.is_none(),
        _ => false,
    };
    Ok(if is_readonly {
        DEFAULT_READONLY_TIMEOUT_S
    } else {
        DEFAULT_MUTATING_TIMEOUT_S
    })
}

/// Executes a parsed `Cli` command against `sluiced` (or target URL for `bench`).
pub async fn execute_cli(cli: Cli) -> Result<CliOutput, CliError> {
    let timeout_s = effective_timeout_secs(&cli)?;
    let mut client = SluicedHttpClient::new(&cli.api, cli.token.clone())?
        .with_timeout(Duration::from_secs(timeout_s));
    if let Some(ref ca_path) = cli.ca_cert {
        let pem = std::fs::read(ca_path).map_err(|source| CliError::ReadSpec {
            path: ca_path.display().to_string(),
            source,
        })?;
        client = client.with_ca_cert_pem(pem);
    }
    let json_mode = cli.json;

    match cli.command {
        Command::Up(args) => run_up(&client, args, json_mode).await,
        Command::Deploy(args) => run_deploy(&client, args, json_mode).await,
        Command::Cutover(args) => run_cutover(&client, args, json_mode).await,
        Command::Canary(args) => run_canary(&client, args, json_mode).await,
        Command::Rollback(args) => run_rollback(&client, args, json_mode).await,
        Command::Hibernate(args) => run_hibernate(&client, args, json_mode).await,
        Command::Burst(args) => run_burst(&client, args, json_mode).await,
        Command::Status(args) => run_status(&client, args, json_mode).await,
        Command::Top(args) => run_top(&client, args, json_mode).await,
        Command::Diff(args) => run_diff(&client, args, json_mode).await,
        Command::Logs(args) => run_logs(&client, args, json_mode).await,
        Command::VerifyPoint(args) => run_verify_point(&client, args, json_mode).await,
        Command::Bench(args) => run_bench(&client, args, json_mode).await,
    }
}

async fn run_up(
    client: &SluicedHttpClient,
    args: UpArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if let Some(spec_path) = args.spec {
        let raw = std::fs::read_to_string(&spec_path).map_err(|source| CliError::ReadSpec {
            path: spec_path.display().to_string(),
            source,
        })?;
        let ext = spec_path.extension().and_then(|e| e.to_str());
        let spec = parse_service_spec_str(&raw, ext)?;
        let path = format!("/v1/services/{}", encode_segment(&spec.name));
        let res: Value = client.put_json(&path, &spec).await?;
        let human = format!(
            "up service={} active_revision={} protocol={:?} port={}",
            spec.name,
            res.get("active_revision")
                .and_then(Value::as_str)
                .unwrap_or("v1"),
            spec.protocol,
            spec.app_port
        );
        return format_output(json_mode, &res, human, 0);
    }

    if let Some(svc_name) = args.service {
        let match_rule = match (args.host, args.path_prefix, args.listen_port) {
            (Some(host), Some(prefix), _) => MatchRule::HostAndPath { host, prefix },
            (Some(host), None, _) => MatchRule::Host { host },
            (None, Some(prefix), _) => MatchRule::PathPrefix { prefix },
            (None, None, Some(port)) => MatchRule::ListenPort { port },
            (None, None, None) => MatchRule::ListenPort {
                port: args.app_port,
            },
        };
        let spec = ServiceSpec {
            name: svc_name,
            match_rule,
            protocol: args.protocol.into(),
            app_port: args.app_port,
            network_id: args.network,
            egress_mode: args.egress.into(),
            health_probe: ProbeSpec {
                probe: ProbeKind::Http {
                    path: "/health".to_owned(),
                },
                interval_ms: 1_000,
                timeout_ms: 500,
            },
            drain: DrainPolicy::default(),
            scale: ScalePolicy::default(),
            canary_slo: SloPolicy::default(),
            max_retained_points: 3,
            transport: TransportMode::DirectOverlay,
        };
        spec.validate()?;
        let path = format!("/v1/services/{}", encode_segment(&spec.name));
        let res: Value = client.put_json(&path, &spec).await?;
        let human = format!(
            "up service={} network={} port={}",
            spec.name, spec.network_id, spec.app_port
        );
        return format_output(json_mode, &res, human, 0);
    }

    let health: Value = client.get_json("/v1/health").await?;
    let virtax_ver = health
        .get("virtax_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let count = health
        .get("services")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let human = format!(
        "sluiced ready api={} virtax={} services={count}",
        client.base_url(),
        virtax_ver
    );
    format_output(json_mode, &health, human, 0)
}

async fn run_deploy(
    client: &SluicedHttpClient,
    args: DeployArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let body = json!({
        "revision": args.revision,
        "image": args.image,
        "registry_credential": args.registry_cred,
        "disk_id": args.disk,
        "point_id": args.point,
        "replicas": args.replicas,
        "capture_point": args.capture_point,
        "cutover": !args.no_cutover,
        "cpus": args.cpus,
        "memory_bytes": args.memory_mib.map(|m| m.saturating_mul(1024 * 1024)),
        "command": args.command,
        "args": args.args,
        "guest_service": args.guest_service,
    });
    let path = format!("/v1/services/{}/deploy", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let machines = res
        .get("machines")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let pt = res
        .get("golden_point_id")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let human = format!(
        "deployed service={} revision={} machines={machines} cutover={} golden_point={pt}",
        args.service,
        args.revision,
        !args.no_cutover
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_cutover(
    client: &SluicedHttpClient,
    args: CutoverArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let body = json!({
        "to_revision": args.to_revision,
        "replicas": args.replicas,
        "image": args.image,
        "registry_credential": args.registry_cred,
        "disk_id": args.disk,
        "point_id": args.point,
        "stop_old": !args.keep_old,
        "command": args.command,
        "args": args.args,
        "guest_service": args.guest_service,
    });
    let path = format!("/v1/services/{}/cutover", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let swap_ms = res
        .get("swap_elapsed_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let drained = res
        .get("drained_replicas")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let human = format!(
        "cutover service={} active_revision={} swap_ms={swap_ms} drained_replicas={drained}",
        args.service, args.to_revision
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_canary(
    client: &SluicedHttpClient,
    args: CanaryArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if args.weight > 100 {
        return Err(CliError::InvalidArg(format!(
            "canary --weight must be 0..=100 (got {})",
            args.weight
        )));
    }
    let sticky_mode = match args.sticky_mode {
        StickyModeArg::Exact => "exact",
        StickyModeArg::Hash => "hash",
    };
    let body = json!({
        "revision": args.revision,
        "weight": args.weight,
        "sticky_header": args.sticky_header,
        "sticky_mode": sticky_mode,
        "replicas": args.replicas,
        "image": args.image,
        "registry_credential": args.registry_cred,
        "point_id": args.point,
        "command": args.command,
        "args": args.args,
        "guest_service": args.guest_service,
    });
    let path = format!("/v1/services/{}/canary", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let primary = res
        .get("primary_revision")
        .and_then(Value::as_str)
        .unwrap_or("v1");
    let primary_w = res
        .get("primary_weight")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let human = format!(
        "canary service={} {primary}={primary_w}% {}={}%",
        args.service, args.revision, args.weight
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_rollback(
    client: &SluicedHttpClient,
    args: RollbackArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let body = json!({
        "to_revision": args.to_revision,
        "canary_revision": args.canary,
    });
    let path = format!("/v1/services/{}/rollback", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let active = res
        .get("active_revision")
        .and_then(Value::as_str)
        .unwrap_or("v1");
    let rolled = res
        .get("rolled_back_revision")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let human = format!(
        "rollback service={} active_revision={active} rolled_back={rolled}",
        args.service
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_hibernate(
    client: &SluicedHttpClient,
    args: HibernateArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let path = format!("/v1/services/{}/hibernate", encode_segment(&args.service));
    let res: Value = client.post_json::<Value, Value>(&path, None).await?;
    let count = res
        .get("hibernated_machines")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let human = format!(
        "hibernated service={} machines={count}",
        args.service
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_burst(
    client: &SluicedHttpClient,
    args: BurstArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if args.count == 0 {
        return Err(CliError::InvalidArg(
            "burst --count must be >= 1".to_owned(),
        ));
    }
    let body = json!({
        "count": args.count,
        "wait_ready_ms": args.wait_ready_ms,
    });
    let path = format!("/v1/services/{}/burst", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let forks = res
        .get("forks")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let golden = res
        .get("golden_point_id")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let bank = res
        .get("disk_bank_remaining")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let human = format!(
        "burst service={} golden_point={golden} forks={forks} disk_bank_remaining={bank}",
        args.service
    );
    format_output(json_mode, &res, human, 0)
}

async fn run_status(
    client: &SluicedHttpClient,
    args: StatusArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let mut combined = serde_json::Map::new();
    let mut human = String::new();

    if let Some(ref svc_name) = args.service {
        let path = format!("/v1/services/{}", encode_segment(svc_name));
        let svc: Value = client.get_json(&path).await?;
        format_service_summary_line(&mut human, &svc);
        combined.insert("service".to_owned(), svc);
    } else {
        let health: Value = client.get_json("/v1/health").await?;
        let services_resp: Value = client.get_json("/v1/services").await?;
        let virtax_ver = health
            .get("virtax_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let uptime_ms = health
            .get("uptime_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let _ = writeln!(
            &mut human,
            "sluiced ok=true virtax={virtax_ver} uptime_ms={uptime_ms}"
        );
        if let Some(list) = services_resp.get("services").and_then(Value::as_array) {
            if list.is_empty() {
                human.push_str("services: (none)\n");
            } else {
                for svc in list {
                    format_service_summary_line(&mut human, svc);
                }
            }
        }
        combined.insert("health".to_owned(), health);
        combined.insert(
            "services".to_owned(),
            services_resp
                .get("services")
                .cloned()
                .unwrap_or_else(|| json!([])),
        );
    }

    if args.telemetry {
        match client.get_json::<Value>("/v1/telemetry/cow").await {
            Ok(cow) => {
                let in_mem_mib = cow
                    .get("in_memory_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    / (1024 * 1024);
                let _ = writeln!(&mut human, "telemetry.cow in_memory_mib={in_mem_mib}");
                combined.insert("cow".to_owned(), cow);
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = writeln!(&mut human, "telemetry.cow=unavailable ({msg})");
                combined.insert("cow_error".to_owned(), json!(msg));
            }
        }
        match client.get_json::<Value>("/v1/telemetry/drops").await {
            Ok(drops) => {
                let _ = writeln!(
                    &mut human,
                    "telemetry.drops cpus={}",
                    drops
                        .get("num_possible_cpus")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                );
                combined.insert("drops".to_owned(), drops);
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = writeln!(&mut human, "telemetry.drops=unavailable ({msg})");
                combined.insert("drops_error".to_owned(), json!(msg));
            }
        }
    }

    if let Some(limit) = args.events {
        let mut query = format!("/v1/events?limit={limit}");
        if let Some(ref svc) = args.service {
            let _ = write!(&mut query, "&service={}", encode_segment(svc));
        }
        let ev: Value = client.get_json(&query).await?;
        let count = ev
            .get("events")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let _ = writeln!(&mut human, "events count={count}");
        combined.insert(
            "events".to_owned(),
            ev.get("events").cloned().unwrap_or_else(|| json!([])),
        );
    }

    let payload = Value::Object(combined);
    format_output(json_mode, &payload, human.trim_end().to_owned(), 0)
}

fn format_service_summary_line(out: &mut String, svc: &Value) {
    let name = svc.get("name").and_then(Value::as_str).unwrap_or("?");
    let active = svc
        .get("active_revision")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let canary_w = svc
        .get("canary_weight")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let golden = svc
        .get("golden_point_id")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let bank = svc
        .get("disk_bank_available")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let replicas = svc
        .get("replicas")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let _ = writeln!(
        out,
        "  {name} rev={active} canary={canary_w}% replicas={replicas} golden={golden} disk_bank={bank}"
    );
}

async fn collect_top_snapshot(
    client: &SluicedHttpClient,
    service_filter: Option<&str>,
) -> Result<(Value, String), CliError> {
    let health: Value = client.get_json("/v1/health").await?;
    let raw_services: Vec<Value> = if let Some(svc_name) = service_filter {
        let path = format!("/v1/services/{}", encode_segment(svc_name));
        vec![client.get_json::<Value>(&path).await?]
    } else {
        let resp: Value = client.get_json("/v1/services").await?;
        resp.get("services")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };

    let cow_res = client.get_json::<Value>("/v1/telemetry/cow").await;
    let drops_res = client.get_json::<Value>("/v1/telemetry/drops").await;

    let virtax_ver = health
        .get("virtax_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let uptime_s = health
        .get("uptime_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        / 1_000;

    let cow_summary = match &cow_res {
        Ok(cow) => {
            let bytes = cow
                .get("in_memory_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!("{:.1}MiB", (bytes as f64) / (1024.0 * 1024.0))
        }
        Err(_) => "n/a".to_owned(),
    };

    let drops_summary = match &drops_res {
        Ok(drops) => {
            let slot = |idx: usize| -> u64 {
                drops
                    .get("slots")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.get(idx))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            };
            format!(
                "egress:{},node:{},spoofed:{},evicted:{}",
                slot(9),
                slot(19),
                slot(4),
                slot(21)
            )
        }
        Err(_) => "n/a".to_owned(),
    };

    let mut rows_json = Vec::with_capacity(raw_services.len());
    let mut human = String::new();
    let _ = writeln!(
        &mut human,
        "SLUICE TOP  virtax={virtax_ver}  uptime={uptime_s}s  cow_ram={cow_summary}  drops={drops_summary}"
    );
    let _ = writeln!(
        &mut human,
        "{:<18} {:<16} {:<9} {:>9} {:>4} {:>11} {:>8} {:>7} {:>4}",
        "SERVICE", "REV", "REPLICAS", "IN_FLIGHT", "WS", "HOLD(Q/503)", "SLO_ERR", "P99_MS", "BANK"
    );

    if raw_services.is_empty() {
        human.push_str("(no services registered)\n");
    } else {
        for svc in &raw_services {
            let name = svc.get("name").and_then(Value::as_str).unwrap_or("?");
            let active_rev = svc
                .get("active_revision")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let canary_rev = svc.get("canary_revision").and_then(Value::as_str);
            let canary_w = svc
                .get("canary_weight")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rev_display = match canary_rev {
                Some(c) if canary_w > 0 => format!("{active_rev}(c:{canary_w}%{c})"),
                _ => active_rev.to_owned(),
            };

            let replicas = svc
                .get("replicas")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let total_replicas = replicas.len();
            let mut healthy_replicas = 0usize;
            let mut in_flight = 0u64;
            let mut active_ws = 0u64;
            for rep in replicas {
                if rep.get("phase").and_then(Value::as_str) == Some("healthy") {
                    healthy_replicas += 1;
                }
                in_flight += rep.get("in_flight").and_then(Value::as_u64).unwrap_or(0);
                active_ws += rep.get("active_ws").and_then(Value::as_u64).unwrap_or(0);
            }

            let hg_queued = svc
                .get("hold_gate")
                .and_then(|h| h.get("held_count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hg_503 = svc
                .get("hold_gate")
                .and_then(|h| h.get("overflow_rejections"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let slo_err = svc
                .get("slo")
                .and_then(|s| s.get("error_ratio"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let slo_p99_ms = svc
                .get("slo")
                .and_then(|s| s.get("p99_latency_ms"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let slo_samples = svc
                .get("slo")
                .and_then(|s| s.get("total_samples"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bank = svc
                .get("disk_bank_available")
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let rep_col = format!("{healthy_replicas}/{total_replicas}");
            let hold_col = format!("{hg_queued}/{hg_503}");
            let slo_col = format!("{:.2}%", slo_err * 100.0);
            let p99_col = format!("{slo_p99_ms:.1}");
            let _ = writeln!(
                &mut human,
                "{name:<18} {rev_display:<16} {rep_col:<9} {in_flight:>9} {active_ws:>4} {hold_col:>11} {slo_col:>8} {p99_col:>7} {bank:>4}"
            );

            rows_json.push(json!({
                "service": name,
                "active_revision": active_rev,
                "canary_revision": canary_rev,
                "canary_weight": canary_w,
                "healthy_replicas": healthy_replicas,
                "total_replicas": total_replicas,
                "in_flight": in_flight,
                "active_ws": active_ws,
                "hold_gate_queued": hg_queued,
                "hold_gate_rejected_503": hg_503,
                "slo_error_ratio": slo_err,
                "slo_p99_ms": slo_p99_ms,
                "slo_total_samples": slo_samples,
                "disk_bank_available": bank,
            }));
        }
    }

    let mut snap_obj = serde_json::Map::new();
    snap_obj.insert("health".to_owned(), health);
    snap_obj.insert("services".to_owned(), Value::Array(rows_json));
    match cow_res {
        Ok(cow) => {
            snap_obj.insert("cow".to_owned(), cow);
        }
        Err(err) => {
            snap_obj.insert("cow_error".to_owned(), json!(err.to_string()));
        }
    }
    match drops_res {
        Ok(drops) => {
            snap_obj.insert("drops".to_owned(), drops);
        }
        Err(err) => {
            snap_obj.insert("drops_error".to_owned(), json!(err.to_string()));
        }
    }

    Ok((Value::Object(snap_obj), human.trim_end().to_owned()))
}

async fn run_top(
    client: &SluicedHttpClient,
    args: TopArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if args.interval_ms < 50 {
        return Err(CliError::InvalidArg(
            "top --interval-ms must be >= 50".to_owned(),
        ));
    }
    if args.iterations == Some(0) {
        return Err(CliError::InvalidArg(
            "top --iterations must be >= 1".to_owned(),
        ));
    }

    let interval = Duration::from_millis(args.interval_ms);
    if args.watch && args.iterations.is_none() {
        loop {
            let (payload, human) = collect_top_snapshot(client, args.service.as_deref()).await?;
            if json_mode {
                println!("{}", serde_json::to_string(&payload)?);
            } else {
                println!("{human}\n");
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = tokio::time::sleep(interval) => {}
            }
        }
        return Ok(CliOutput {
            stdout: String::new(),
            exit_code: 0,
        });
    }

    let count = args.iterations.unwrap_or(1);
    if count == 1 {
        let (payload, human) = collect_top_snapshot(client, args.service.as_deref()).await?;
        return format_output(json_mode, &payload, human, 0);
    }

    let mut payloads = Vec::with_capacity(count);
    let mut frames = Vec::with_capacity(count);
    for idx in 0..count {
        let (payload, human) = collect_top_snapshot(client, args.service.as_deref()).await?;
        payloads.push(payload);
        frames.push(human);
        if idx + 1 < count {
            tokio::time::sleep(interval).await;
        }
    }
    let combined = json!({ "snapshots": payloads });
    format_output(json_mode, &combined, frames.join("\n\n"), 0)
}

fn compute_json_diff(prefix: &str, before: &Value, after: &Value, out: &mut Vec<DiffEntry>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(b_map), Value::Object(a_map)) => {
            let mut keys: Vec<&String> = b_map.keys().chain(a_map.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                match (b_map.get(key), a_map.get(key)) {
                    (Some(bv), Some(av)) => compute_json_diff(&path, bv, av, out),
                    (Some(bv), None) => out.push(DiffEntry {
                        path,
                        kind: "removed".to_owned(),
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, Some(av)) => out.push(DiffEntry {
                        path,
                        kind: "added".to_owned(),
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                "<root>".to_owned()
            } else {
                prefix.to_owned()
            };
            out.push(DiffEntry {
                path,
                kind: "changed".to_owned(),
                before: Some(before.clone()),
                after: Some(after.clone()),
            });
        }
    }
}

fn flatten_added_entries(prefix: &str, value: &Value, out: &mut Vec<DiffEntry>) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                if let Some(child) = map.get(key) {
                    flatten_added_entries(&path, child, out);
                }
            }
        }
        _ => out.push(DiffEntry {
            path: prefix.to_owned(),
            kind: "added".to_owned(),
            before: None,
            after: Some(value.clone()),
        }),
    }
}

async fn run_diff(
    client: &SluicedHttpClient,
    args: DiffArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let raw = std::fs::read_to_string(&args.spec).map_err(|source| CliError::ReadSpec {
        path: args.spec.display().to_string(),
        source,
    })?;
    let ext = args.spec.extension().and_then(|e| e.to_str());
    let desired = parse_service_spec_str(&raw, ext)?;
    let desired_val = serde_json::to_value(&desired)?;

    let path = format!("/v1/services/{}", encode_segment(&desired.name));
    let (action, changes) = match client.get_json::<Value>(&path).await {
        Ok(running) => {
            let running_spec = running.get("spec").cloned().unwrap_or(Value::Null);
            let mut entries = Vec::new();
            compute_json_diff("", &running_spec, &desired_val, &mut entries);
            let act = if entries.is_empty() {
                "unchanged"
            } else {
                "update"
            };
            (act, entries)
        }
        Err(HttpClientError::ApiStatus { status: 404, .. }) => {
            let mut entries = Vec::new();
            flatten_added_entries("", &desired_val, &mut entries);
            ("create", entries)
        }
        Err(err) => return Err(CliError::Http(err)),
    };

    let has_changes = !changes.is_empty();
    let payload = json!({
        "service": desired.name,
        "action": action,
        "has_changes": has_changes,
        "changes": changes,
    });

    let mut human = String::new();
    if !has_changes {
        let _ = write!(
            &mut human,
            "diff service={}: no changes (in sync with running cluster)",
            desired.name
        );
    } else {
        let _ = writeln!(
            &mut human,
            "diff service={} (action={action}, changes={}):",
            desired.name,
            changes.len()
        );
        for entry in &changes {
            match entry.kind.as_str() {
                "added" => {
                    let after = entry.after.as_ref().map_or_else(|| "null".to_owned(), Value::to_string);
                    let _ = writeln!(&mut human, "  + {}: {after}", entry.path);
                }
                "removed" => {
                    let before = entry.before.as_ref().map_or_else(|| "null".to_owned(), Value::to_string);
                    let _ = writeln!(&mut human, "  - {}: {before}", entry.path);
                }
                _ => {
                    let before = entry.before.as_ref().map_or_else(|| "null".to_owned(), Value::to_string);
                    let after = entry.after.as_ref().map_or_else(|| "null".to_owned(), Value::to_string);
                    let _ = writeln!(&mut human, "  ~ {}: {before} -> {after}", entry.path);
                }
            }
        }
    }

    let exit_code = if args.exit_code && has_changes { 2 } else { 0 };
    format_output(json_mode, &payload, human.trim_end().to_owned(), exit_code)
}

fn format_unix_ms_rfc3339(ts_ms: u64) -> String {
    let secs = (ts_ms / 1_000) as i64;
    let ms = ts_ms % 1_000;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

async fn run_logs(
    client: &SluicedHttpClient,
    args: LogsArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if args.limit == 0 {
        return Err(CliError::InvalidArg(
            "logs --limit must be >= 1".to_owned(),
        ));
    }
    let mut query = format!(
        "/v1/events?service={}&limit={}",
        encode_segment(&args.service),
        args.limit
    );
    if let Some(ref kind_filter) = args.kind {
        let want = kind_filter.trim();
        if !want.is_empty() {
            let _ = write!(&mut query, "&kind={}", encode_segment(want));
        }
    }
    if let Some(after_seq) = args.after {
        let _ = write!(&mut query, "&after={after_seq}");
    } else {
        query.push_str("&tail=true");
    }

    let resp: Value = client.get_json(&query).await?;
    let mut events = resp
        .get("events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if let Some(ref kind_filter) = args.kind {
        let want = kind_filter.trim();
        if !want.is_empty() {
            events.retain(|ev| {
                ev.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case(want))
            });
        }
    }

    let payload = json!({
        "service": args.service,
        "count": events.len(),
        "events": events,
    });

    let mut human = String::new();
    if events.is_empty() {
        let _ = write!(&mut human, "logs service={}: (no events)", args.service);
    } else {
        for ev in &events {
            let seq = ev.get("seq").and_then(Value::as_u64).unwrap_or(0);
            let ts = ev.get("timestamp_ms").and_then(Value::as_u64).unwrap_or(0);
            let kind = ev.get("kind").and_then(Value::as_str).unwrap_or("unknown");
            let svc = ev
                .get("service")
                .and_then(Value::as_str)
                .unwrap_or(&args.service);
            let rev = ev
                .get("revision_id")
                .and_then(Value::as_str)
                .map(|r| format!(" rev={r}"))
                .unwrap_or_default();
            let mch = ev
                .get("machine_id")
                .and_then(Value::as_str)
                .map(|m| format!(" mch={m}"))
                .unwrap_or_default();
            let detail = ev
                .get("detail")
                .map(Value::to_string)
                .unwrap_or_else(|| "{}".to_owned());
            let _ = writeln!(
                &mut human,
                "#{seq:<4} {}  {kind:<24} {svc}{rev}{mch}  {detail}",
                format_unix_ms_rfc3339(ts)
            );
        }
    }

    format_output(json_mode, &payload, human.trim_end().to_owned(), 0)
}

async fn run_verify_point(
    client: &SluicedHttpClient,
    args: VerifyPointArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    let body = json!({
        "point_id": args.point,
        "capture_from_machine": args.capture_from,
        "revision": args.revision,
    });
    let path = format!("/v1/services/{}/verify-point", encode_segment(&args.service));
    let res: Value = client.post_json(&path, Some(&body)).await?;
    let passed = res.get("passed").and_then(Value::as_bool).unwrap_or(false);
    let point_id = res
        .get("point_id")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let elapsed_ms = res
        .get("elapsed_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let err_note = res.get("error").and_then(Value::as_str).unwrap_or("");
    let human = if passed {
        format!(
            "verify-point PASS service={} point={point_id} elapsed_ms={elapsed_ms}",
            args.service
        )
    } else {
        format!(
            "verify-point FAIL service={} point={point_id} elapsed_ms={elapsed_ms} error={err_note}",
            args.service
        )
    };
    let exit_code = if passed { 0 } else { 1 };
    format_output(json_mode, &res, human, exit_code)
}

async fn run_bench(
    client: &SluicedHttpClient,
    args: BenchArgs,
    json_mode: bool,
) -> Result<CliOutput, CliError> {
    if args.requests == 0 || args.concurrency == 0 {
        return Err(CliError::InvalidArg(
            "--requests and --concurrency must be >= 1".to_owned(),
        ));
    }
    let method: Method = args
        .method
        .to_ascii_uppercase()
        .parse()
        .map_err(|e| CliError::InvalidArg(format!("invalid HTTP method: {e}")))?;

    let mut extra_headers = Vec::with_capacity(args.headers.len());
    for raw in &args.headers {
        let Some((name, val)) = raw.split_once(':') else {
            return Err(CliError::InvalidArg(format!(
                "invalid --header {raw:?}: expected 'Name: Value'"
            )));
        };
        extra_headers.push((name.trim().to_owned(), val.trim().to_owned()));
    }
    let extra_headers = Arc::new(extra_headers);
    let target_token = Arc::new(
        args.target_token
            .clone()
            .filter(|t| !t.trim().is_empty()),
    );
    let ca_cert_pem = Arc::new(client.ca_cert_pem().map(ToOwned::to_owned));

    let total = args.requests;
    let concurrency = args.concurrency.min(total);
    let timeout = Duration::from_millis(args.timeout_ms.max(100));
    let url = Arc::new(args.url.clone());

    let next_idx = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let halfway_target = (total / 2).max(1);
    let halfway_triggered = Arc::new(AtomicBool::new(false));
    let halfway_triggered_at = Arc::new(AtomicUsize::new(0));
    let halfway_notify = Arc::new(Notify::new());

    let ok_2xx = Arc::new(AtomicUsize::new(0));
    let err_5xx = Arc::new(AtomicUsize::new(0));
    let other_status = Arc::new(AtomicUsize::new(0));
    let transport_errors = Arc::new(AtomicUsize::new(0));
    let latencies_us = Arc::new(Mutex::new(Vec::<u64>::with_capacity(total)));

    let started = Instant::now();

    // Optional mid-benchmark control-plane action (burst or cutover) triggered halfway through.
    let action_handle = if let Some(ref svc) = args.service {
        if let Some(burst_n) = args.burst {
            let c = client.clone();
            let path = format!("/v1/services/{}/burst", encode_segment(svc));
            let notify = Arc::clone(&halfway_notify);
            Some(tokio::spawn(async move {
                notify.notified().await;
                c.post_json::<Value, Value>(&path, Some(&json!({ "count": burst_n })))
                    .await
                    .map_err(|e| e.to_string())
            }))
        } else if let Some(ref rev) = args.cutover_to {
            let c = client.clone();
            let path = format!("/v1/services/{}/cutover", encode_segment(svc));
            let body = json!({ "to_revision": rev });
            let notify = Arc::clone(&halfway_notify);
            Some(tokio::spawn(async move {
                notify.notified().await;
                c.post_json::<Value, Value>(&path, Some(&body))
                    .await
                    .map_err(|e| e.to_string())
            }))
        } else {
            None
        }
    } else {
        None
    };

    let mut workers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let next_idx = Arc::clone(&next_idx);
        let completed = Arc::clone(&completed);
        let halfway_triggered = Arc::clone(&halfway_triggered);
        let halfway_triggered_at = Arc::clone(&halfway_triggered_at);
        let halfway_notify = Arc::clone(&halfway_notify);
        let ok_2xx = Arc::clone(&ok_2xx);
        let err_5xx = Arc::clone(&err_5xx);
        let other_status = Arc::clone(&other_status);
        let transport_errors = Arc::clone(&transport_errors);
        let latencies_us = Arc::clone(&latencies_us);
        let url = Arc::clone(&url);
        let method = method.clone();
        let target_token = Arc::clone(&target_token);
        let extra_headers = Arc::clone(&extra_headers);
        let ca_cert_pem = Arc::clone(&ca_cert_pem);

        workers.push(tokio::spawn(async move {
            let mut local_latencies = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let req_start = Instant::now();
                match send_http_request_with_options(
                    method.clone(),
                    &url,
                    target_token.as_deref(),
                    &extra_headers,
                    None,
                    timeout,
                    ca_cert_pem.as_deref(),
                )
                .await
                {
                    Ok(resp) => {
                        local_latencies.push(req_start.elapsed().as_micros() as u64);
                        if resp.status.is_success() {
                            ok_2xx.fetch_add(1, Ordering::Relaxed);
                        } else if resp.status.is_server_error() {
                            err_5xx.fetch_add(1, Ordering::Relaxed);
                        } else {
                            other_status.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        transport_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let done = completed.fetch_add(1, Ordering::AcqRel) + 1;
                if done >= halfway_target && !halfway_triggered.swap(true, Ordering::AcqRel) {
                    halfway_triggered_at.store(done, Ordering::Release);
                    halfway_notify.notify_one();
                }
            }
            latencies_us.lock().await.extend(local_latencies);
        }));
    }

    for worker in workers {
        let _ = worker.await;
    }
    if action_handle.is_some() && !halfway_triggered.swap(true, Ordering::AcqRel) {
        halfway_triggered_at.store(completed.load(Ordering::Acquire), Ordering::Release);
        halfway_notify.notify_one();
    }

    let mut action_result = None;
    let mut action_error = None;
    let mut action_triggered_at_request = None;
    if let Some(h) = action_handle {
        action_triggered_at_request = Some(halfway_triggered_at.load(Ordering::Acquire));
        match h.await {
            Ok(Ok(val)) => action_result = Some(val),
            Ok(Err(err)) => action_error = Some(err),
            Err(join_err) => action_error = Some(format!("bench action task panicked: {join_err}")),
        }
    }

    let elapsed = started.elapsed();
    let duration_ms = elapsed.as_millis().max(1) as u64;
    let rps = (total as f64) / elapsed.as_secs_f64().max(1e-6);

    let mut samples = latencies_us.lock().await.clone();
    samples.sort_unstable();

    let pct = |p: f64| -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let rank = ((samples.len() as f64) * p).ceil().max(1.0) as usize;
        let idx = rank.saturating_sub(1).min(samples.len() - 1);
        (samples[idx] as f64) / 1_000.0
    };

    let succ = ok_2xx.load(Ordering::Relaxed);
    let s5xx = err_5xx.load(Ordering::Relaxed);
    let other = other_status.load(Ordering::Relaxed);
    let terr = transport_errors.load(Ordering::Relaxed);
    let dropped = s5xx + terr;

    let report = BenchReport {
        url: args.url,
        total_requests: total,
        concurrency,
        succeeded_2xx: succ,
        status_5xx: s5xx,
        other_status: other,
        transport_errors: terr,
        dropped_requests: dropped,
        duration_ms,
        rps,
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        max_ms: samples.last().copied().unwrap_or(0) as f64 / 1_000.0,
        action_triggered_at_request,
        action_result,
        action_error: action_error.clone(),
    };

    let payload = serde_json::to_value(&report)?;
    let mut human = format!(
        "bench total={total} ok_2xx={succ} err_5xx={s5xx} transport_err={terr} dropped={dropped} rps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        report.rps, report.p50_ms, report.p95_ms, report.p99_ms
    );
    if let Some(ref err) = action_error {
        let _ = write!(&mut human, " action_error={err:?}");
    }
    let exit_code = if dropped == 0 && action_error.is_none() {
        0
    } else {
        1
    };
    format_output(json_mode, &payload, human, exit_code)
}

/// Parses process arguments via `clap` and runs the CLI.
pub async fn run_from_env() -> i32 {
    let cli = Cli::parse();
    match execute_cli(cli).await {
        Ok(out) => {
            if !out.stdout.is_empty() {
                println!("{}", out.stdout);
            }
            out.exit_code
        }
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    }
}
