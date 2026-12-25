#![forbid(unsafe_code)]

//! Operator CLI (`sluice`) for driving `sluiced` and benchmarking hitless cutovers & burst scaling.

pub mod client;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use tokio::sync::Mutex;

use crate::client::{HttpClientError, SluicedHttpClient, send_http_request};

pub const DEFAULT_SLUICED_API: &str = "http://127.0.0.1:9480";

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
    /// Base URL of the sluiced operator API.
    #[arg(long, env = "SLUICE_API", default_value = DEFAULT_SLUICED_API, global = true)]
    pub api: String,

    /// Optional Bearer authentication token for sluiced.
    #[arg(long, env = "SLUICE_API_TOKEN", global = true)]
    pub token: Option<String>,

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
    /// Inspect sluiced cluster health, service pools, replicas, and optional kernel telemetry.
    Status(StatusArgs),
    /// Execute a mandatory dry-boot restore drill against a Point.
    VerifyPoint(VerifyPointArgs),
    /// Run a concurrent HTTP benchmark against a service endpoint (optionally during cutover/burst).
    Bench(BenchArgs),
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

    /// Optional existing disk ID when provisioning target replicas.
    #[arg(long)]
    pub disk: Option<String>,

    /// Optional Point ID to fork target replicas from.
    #[arg(long)]
    pub point: Option<String>,

    /// Keep old revision machines running after drain instead of stopping them.
    #[arg(long, default_value_t = false)]
    pub keep_old: bool,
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

    /// Optional Point ID for canary replicas.
    #[arg(long)]
    pub point: Option<String>,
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
    pub action_result: Option<Value>,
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

/// Executes a parsed `Cli` command against `sluiced` (or target URL for `bench`).
pub async fn execute_cli(cli: Cli) -> Result<CliOutput, CliError> {
    let client = SluicedHttpClient::new(&cli.api, cli.token.clone())?;
    let json_mode = cli.json;

    match cli.command {
        Command::Up(args) => run_up(&client, args, json_mode).await,
        Command::Deploy(args) => run_deploy(&client, args, json_mode).await,
        Command::Cutover(args) => run_cutover(&client, args, json_mode).await,
        Command::Canary(args) => run_canary(&client, args, json_mode).await,
        Command::Rollback(args) => run_rollback(&client, args, json_mode).await,
        Command::Hibernate(args) => run_hibernate(&client, args, json_mode).await,
        Command::Status(args) => run_status(&client, args, json_mode).await,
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
            egress_mode: EgressPolicy::None,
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
        "disk_id": args.disk,
        "point_id": args.point,
        "replicas": args.replicas,
        "capture_point": args.capture_point,
        "cutover": !args.no_cutover,
        "cpus": args.cpus,
        "memory_bytes": args.memory_mib.map(|m| m.saturating_mul(1024 * 1024)),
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
        "disk_id": args.disk,
        "point_id": args.point,
        "stop_old": !args.keep_old,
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
        "point_id": args.point,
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
        if let Ok(cow) = client.get_json::<Value>("/v1/telemetry/cow").await {
            let in_mem_mib = cow
                .get("in_memory_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                / (1024 * 1024);
            let _ = writeln!(&mut human, "telemetry.cow in_memory_mib={in_mem_mib}");
            combined.insert("cow".to_owned(), cow);
        }
        if let Ok(drops) = client.get_json::<Value>("/v1/telemetry/drops").await {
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

    let total = args.requests;
    let concurrency = args.concurrency.min(total);
    let timeout = Duration::from_millis(args.timeout_ms.max(100));
    let url = Arc::new(args.url.clone());

    let next_idx = Arc::new(AtomicUsize::new(0));
    let ok_2xx = Arc::new(AtomicUsize::new(0));
    let err_5xx = Arc::new(AtomicUsize::new(0));
    let other_status = Arc::new(AtomicUsize::new(0));
    let transport_errors = Arc::new(AtomicUsize::new(0));
    let latencies_us = Arc::new(Mutex::new(Vec::<u64>::with_capacity(total)));

    let started = Instant::now();

    // Optional mid-benchmark control-plane action (burst or cutover).
    let action_handle = if let Some(ref svc) = args.service {
        if let Some(burst_n) = args.burst {
            let c = client.clone();
            let path = format!("/v1/services/{}/burst", encode_segment(svc));
            Some(tokio::spawn(async move {
                c.post_json::<Value, Value>(&path, Some(&json!({ "count": burst_n })))
                    .await
                    .ok()
            }))
        } else if let Some(ref rev) = args.cutover_to {
            let c = client.clone();
            let path = format!("/v1/services/{}/cutover", encode_segment(svc));
            let body = json!({ "to_revision": rev });
            Some(tokio::spawn(async move {
                c.post_json::<Value, Value>(&path, Some(&body)).await.ok()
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
        let ok_2xx = Arc::clone(&ok_2xx);
        let err_5xx = Arc::clone(&err_5xx);
        let other_status = Arc::clone(&other_status);
        let transport_errors = Arc::clone(&transport_errors);
        let latencies_us = Arc::clone(&latencies_us);
        let url = Arc::clone(&url);
        let method = method.clone();

        workers.push(tokio::spawn(async move {
            let mut local_latencies = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let req_start = Instant::now();
                match send_http_request(method.clone(), &url, None, None, timeout).await {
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
            }
            latencies_us.lock().await.extend(local_latencies);
        }));
    }

    for worker in workers {
        let _ = worker.await;
    }

    let action_result = match action_handle {
        Some(h) => h.await.ok().flatten(),
        None => None,
    };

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
        action_result,
    };

    let payload = serde_json::to_value(&report)?;
    let human = format!(
        "bench total={total} ok_2xx={succ} err_5xx={s5xx} transport_err={terr} dropped={dropped} rps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        report.rps, report.p50_ms, report.p95_ms, report.p99_ms
    );
    let exit_code = if dropped == 0 { 0 } else { 1 };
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
