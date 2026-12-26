#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use sluice_ctrl::{
    DEFAULT_API_LISTEN_ADDR, GrpcVirtaxBackend, HostKernelTelemetryProvider,
    InMemoryTelemetryProvider, InMemoryVirtaxBackend, L7HealthDrillProbe, Orchestrator,
    OrchestratorConfig, RunningPhaseDrillProbe, StateStore, TelemetryProvider,
    VirtaxControlBackend, start_api_server_with_origins,
};
use sluice_proto::{Api, AuthProof, DrainPolicy, VirtaxClient};
use sluice_proxy::{DirectOverlayConfig, serve_tcp};
use sluice_sys::beacon::HmacBeaconAuth;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "sluiced",
    version,
    about = "Sluice L7/gRPC ingress proxy and warm-Point control plane daemon for Virtax"
)]
struct SluicedArgs {
    /// HTTP REST + SSE operator API listen address.
    #[arg(long, env = "SLUICE_API_LISTEN", default_value = DEFAULT_API_LISTEN_ADDR)]
    api_listen: SocketAddr,

    /// Optional L7/gRPC/WebSocket data-plane proxy listen address.
    #[arg(long, env = "SLUICE_PROXY_LISTEN")]
    proxy_listen: Option<SocketAddr>,

    /// SQLite WAL database path for crash-safe control-plane state.
    #[arg(long, env = "SLUICE_DB_PATH", default_value = "/var/lib/sluice/sluiced.db")]
    db_path: PathBuf,

    /// Portless Virtax control plane hostname/IP (uses :7400) or https:// DNS endpoint.
    #[arg(long, env = "VIRTAX_API")]
    virtax_api: Option<String>,

    /// Bearer API key for the Virtax control plane.
    #[arg(long, env = "VIRTAX_API_KEY")]
    virtax_api_key: Option<String>,

    /// Run with an in-memory Virtax backend (for local development without a cluster).
    #[arg(long, default_value_t = false)]
    in_memory: bool,

    /// Optional Unix domain socket path for SO_PEERCRED readiness beacons (Linux).
    #[arg(long, env = "SLUICE_BEACON_UDS")]
    beacon_uds: Option<PathBuf>,

    /// Allowed peer UIDs for the SO_PEERCRED beacon UDS listener (repeatable).
    #[arg(long = "beacon-uid")]
    beacon_uids: Vec<u32>,

    /// Allowed peer usernames for dynamic SO_PEERCRED UID resolution (repeatable, defaults to virtax-sluice-hostd).
    #[arg(long = "beacon-user")]
    beacon_users: Vec<String>,

    /// Optional loopback TCP address for HMAC-SHA256 readiness beacons.
    #[arg(long, env = "SLUICE_BEACON_LOOPBACK")]
    beacon_loopback: Option<SocketAddr>,

    /// Shared secret for HMAC-SHA256 loopback readiness beacons.
    #[arg(long, env = "SLUICE_BEACON_SECRET")]
    beacon_secret: Option<String>,

    /// Bearer token required by REST and SSE API clients (required unless --allow-unauthenticated is set).
    #[arg(long, env = "SLUICE_API_TOKEN")]
    api_token: Option<String>,

    /// Explicitly allow unauthenticated REST/SSE API access (intended for isolated local development only).
    #[arg(long, default_value_t = false)]
    allow_unauthenticated: bool,

    /// Additional CORS origin URLs allowed beyond loopback origins (repeatable).
    #[arg(long = "cors-origin")]
    cors_origins: Vec<String>,

    /// Default Virtax registry credential ID for private/local OCI image pulls.
    #[arg(long = "registry-cred", env = "SLUICE_REGISTRY_CRED")]
    registry_cred: Option<String>,

    /// Default Virtax guest service name attached to FromOci VMs (defaults to sluice-guestd when beacon mode is active).
    #[arg(long = "guest-service", env = "SLUICE_GUEST_SERVICE")]
    guest_service: Option<String>,

    /// Host service base URL passed to sluice-guestd for readiness beacons (default http://10.64.255.205:7490).
    #[arg(long = "hostd-url", env = "SLUICE_HOSTD_URL", default_value = "http://10.64.255.205:7490")]
    hostd_url: String,

    /// Optional host source IP bound on DirectOverlay upstream dials (e.g. virtax-net0 gateway).
    #[arg(long, env = "SLUICE_OVERLAY_SOURCE_IP")]
    overlay_source_ip: Option<IpAddr>,

    /// Post-boot settle delay in milliseconds before capturing a golden Point (default 3000ms).
    #[arg(long, env = "SLUICE_SETTLE_DELAY_MS", default_value_t = 3_000)]
    settle_delay_ms: u64,

    /// Maximum usable pool utilization ratio allowed for new Point captures (default 0.75).
    #[arg(long, env = "SLUICE_POOL_BUDGET_LIMIT", default_value_t = 0.75)]
    pool_budget_limit: f64,

    /// Automatically promote VMs to Healthy on Running phase without waiting for a beacon.
    #[arg(long, default_value_t = false)]
    auto_promote_without_beacon: bool,

    /// Optional OTLP/HTTP JSON collector base URL (e.g. http://127.0.0.1:4318) for v1/traces export.
    #[arg(long = "otlp-endpoint", env = "OTEL_EXPORTER_OTLP_ENDPOINT")]
    otlp_endpoint: Option<String>,
}

fn validate_startup_security(args: &SluicedArgs) -> Result<Option<String>, String> {
    if args.allow_unauthenticated && !args.api_listen.ip().is_loopback() {
        return Err(format!(
            "refusing --allow-unauthenticated on non-loopback --api-listen ({}): unauthenticated operator API is restricted to loopback addresses (127.0.0.0/8 or ::1)",
            args.api_listen
        ));
    }

    let api_token = args
        .api_token
        .clone()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    if api_token.is_none() && !args.allow_unauthenticated {
        return Err(
            "refusing to start unauthenticated operator API: set --api-token / SLUICE_API_TOKEN or pass --allow-unauthenticated explicitly for local development".to_owned(),
        );
    }

    if let Some(loopback_addr) = args.beacon_loopback {
        if !loopback_addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback --beacon-loopback ({loopback_addr}): HMAC loopback beacon listener must bind a loopback address (127.0.0.0/8 or ::1)"
            ));
        }
        if args.beacon_secret.as_deref().is_none_or(str::is_empty) {
            return Err(
                "--beacon-secret / SLUICE_BEACON_SECRET is required when --beacon-loopback is set"
                    .to_owned(),
            );
        }
    }

    Ok(api_token)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = SluicedArgs::parse();
    let api_token = validate_startup_security(&args)?;

    let store = if args.db_path.as_os_str() == ":memory:" {
        Arc::new(StateStore::open_in_memory()?)
    } else {
        Arc::new(StateStore::open(&args.db_path)?)
    };

    let (backend, telemetry): (Arc<dyn VirtaxControlBackend>, Arc<dyn TelemetryProvider>) =
        if args.in_memory {
            (
                Arc::new(InMemoryVirtaxBackend::new()),
                Arc::new(InMemoryTelemetryProvider::default()),
            )
        } else {
            let raw_api = args.virtax_api.as_deref().ok_or(
                "missing --virtax-api / VIRTAX_API (pass --in-memory for standalone local mode)",
            )?;
            let api: Api = raw_api.trim().parse()?;
            let proof = match args.virtax_api_key.as_deref() {
                Some(key) if !key.trim().is_empty() => Some(key.trim().parse::<AuthProof>()?),
                _ => None,
            };
            let client = VirtaxClient::connect(&api, proof).await?;
            (
                Arc::new(GrpcVirtaxBackend::new(client)),
                Arc::new(HostKernelTelemetryProvider),
            )
        };

    let overlay_config = DirectOverlayConfig {
        source_ip: args.overlay_source_ip,
        ..DirectOverlayConfig::default()
    };

    let default_guest_service = args
        .guest_service
        .clone()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (!args.in_memory && !args.auto_promote_without_beacon)
                .then(|| "sluice-guestd".to_owned())
        });

    let drill_probe: Arc<dyn sluice_ctrl::DrillReadinessProbe> = if args.in_memory {
        Arc::new(RunningPhaseDrillProbe)
    } else {
        Arc::new(L7HealthDrillProbe::default())
    };

    let config = OrchestratorConfig {
        settle_delay: Duration::from_millis(args.settle_delay_ms),
        pool_budget_limit: args.pool_budget_limit,
        overlay_config,
        fallback_to_tunnel: true,
        auto_promote_on_running: args.auto_promote_without_beacon || args.in_memory,
        drill_probe,
        default_registry_credential: args
            .registry_cred
            .clone()
            .filter(|c| !c.trim().is_empty()),
        default_guest_service,
        hostd_url: Some(args.hostd_url.clone()),
        otlp_endpoint: args
            .otlp_endpoint
            .clone()
            .map(|e| e.trim().to_owned())
            .filter(|e| !e.is_empty()),
        ..OrchestratorConfig::default()
    };

    let orchestrator = Orchestrator::new(backend, store, telemetry, config);

    let reconcile = orchestrator.reconcile_after_restart().await?;
    tracing::info!(
        restored_services = reconcile.restored_services,
        reattached_replicas = reconcile.reattached_replicas,
        removed_orphan_machines = reconcile.removed_orphan_machines.len(),
        removed_orphan_points = reconcile.removed_orphan_points.len(),
        removed_orphan_disks = reconcile.removed_orphan_disks.len(),
        "completed startup reconciliation"
    );

    if let Err(err) = orchestrator.start_cluster_event_watcher().await {
        tracing::warn!(%err, "failed to subscribe to Virtax Cluster.Events stream");
    }

    #[cfg(target_os = "linux")]
    if let Some(uds_path) = args.beacon_uds {
        let base_uids = if args.beacon_uids.is_empty() {
            vec![0]
        } else {
            args.beacon_uids.clone()
        };
        let usernames = if args.beacon_users.is_empty() && args.beacon_uids.is_empty() {
            vec!["virtax-sluice-hostd".to_owned()]
        } else {
            args.beacon_users.clone()
        };
        let policy = sluice_sys::beacon::PeerUidPolicy::from_uids(base_uids)
            .with_usernames(usernames);
        let bound = orchestrator
            .start_uds_beacon_listener(uds_path, policy)
            .await?;
        tracing::info!(path = %bound.display(), "SO_PEERCRED UDS beacon listener active");
    }

    #[cfg(not(target_os = "linux"))]
    if let Some(uds_path) = args.beacon_uds {
        let _ = (&args.beacon_uids, &args.beacon_users);
        tracing::warn!(
            path = %uds_path.display(),
            "SO_PEERCRED UDS beacon listener is Linux-only; use --beacon-loopback on this OS"
        );
    }

    if let Some(loopback_addr) = args.beacon_loopback {
        if !loopback_addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback --beacon-loopback ({loopback_addr}): HMAC loopback beacon listener must bind a loopback address"
            )
            .into());
        }
        let secret = args.beacon_secret.as_deref().ok_or(
            "--beacon-secret / SLUICE_BEACON_SECRET is required when --beacon-loopback is set",
        )?;
        let auth = HmacBeaconAuth::new(secret.as_bytes().to_vec())?;
        let bound = orchestrator
            .start_loopback_beacon_listener(loopback_addr, auth)
            .await?;
        tracing::info!(%bound, "HMAC loopback beacon listener active");
    }

    let proxy_handle = if let Some(proxy_addr) = args.proxy_listen {
        let listener = TcpListener::bind(proxy_addr).await?;
        let handle = serve_tcp(listener, orchestrator.proxy().clone()).await?;
        tracing::info!(addr = %handle.local_addr(), "Sluice L7/gRPC/WS proxy listening");
        Some(handle)
    } else {
        None
    };

    let api_server = start_api_server_with_origins(
        args.api_listen,
        Arc::clone(&orchestrator),
        api_token,
        args.cors_origins,
    )
    .await?;
    tracing::info!(addr = %api_server.local_addr(), "sluiced operator REST + SSE API listening");

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down sluiced");

    api_server.shutdown();
    if let Some(handle) = proxy_handle {
        let _ = handle.shutdown(DrainPolicy::default()).await;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(argv: &[&str]) -> SluicedArgs {
        SluicedArgs::try_parse_from(argv).expect("valid CLI args")
    }

    #[test]
    fn allow_unauthenticated_is_rejected_on_non_loopback_api_listen() {
        for addr in ["0.0.0.0:9480", "[::]:9480", "192.168.1.10:9480"] {
            let args = parse_args(&[
                "sluiced",
                "--in-memory",
                "--allow-unauthenticated",
                "--api-listen",
                addr,
            ]);
            let err = validate_startup_security(&args)
                .expect_err("non-loopback --allow-unauthenticated must fail");
            assert!(
                err.contains("non-loopback") && err.contains("--allow-unauthenticated"),
                "unexpected error for {addr}: {err}"
            );
        }

        // Loopback --allow-unauthenticated passes.
        for addr in ["127.0.0.1:9480", "[::1]:9480"] {
            let args = parse_args(&[
                "sluiced",
                "--in-memory",
                "--allow-unauthenticated",
                "--api-listen",
                addr,
            ]);
            assert_eq!(validate_startup_security(&args), Ok(None));
        }

        // Authenticated non-loopback API bind passes.
        let authed = parse_args(&[
            "sluiced",
            "--in-memory",
            "--api-token",
            "strong-operator-token",
            "--api-listen",
            "0.0.0.0:9480",
        ]);
        assert_eq!(
            validate_startup_security(&authed),
            Ok(Some("strong-operator-token".to_owned()))
        );
    }

    #[test]
    fn non_loopback_beacon_loopback_bind_is_rejected() {
        for addr in ["0.0.0.0:9481", "[::]:9481", "10.0.0.5:9481"] {
            let args = parse_args(&[
                "sluiced",
                "--in-memory",
                "--api-token",
                "strong-operator-token",
                "--beacon-loopback",
                addr,
                "--beacon-secret",
                "0123456789abcdef0123456789abcdef",
            ]);
            let err = validate_startup_security(&args)
                .expect_err("non-loopback --beacon-loopback must fail");
            assert!(
                err.contains("non-loopback") && err.contains("--beacon-loopback"),
                "unexpected error for {addr}: {err}"
            );
        }

        for addr in ["127.0.0.1:9481", "[::1]:9481"] {
            let args = parse_args(&[
                "sluiced",
                "--in-memory",
                "--api-token",
                "strong-operator-token",
                "--beacon-loopback",
                addr,
                "--beacon-secret",
                "0123456789abcdef0123456789abcdef",
            ]);
            assert!(validate_startup_security(&args).is_ok());
        }
    }
}
