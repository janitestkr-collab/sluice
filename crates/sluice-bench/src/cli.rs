#![forbid(unsafe_code)]

use std::path::PathBuf;

use crate::error::BenchError;

pub const DEFAULT_OUT_DIR: &str = "results";
pub const DEFAULT_SERVICE_NAME: &str = "payments-grpc";
pub const DEFAULT_PORT_RANGE: &str = "ports";
pub const DEFAULT_HOSTD_URL: &str = "http://10.64.255.205:7490";
pub const DEFAULT_VIRTAX_VERSION: &str = "0.1.20";
pub const DEFAULT_CUTOVERS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchMode {
    Kvm,
    LocalSelftest,
}

impl BenchMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::LocalSelftest => "local-selftest",
        }
    }

    pub const fn provenance_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm_receipt",
            Self::LocalSelftest => "local_selftest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuiteId {
    P1,
    P2,
    P3,
    P4,
    P5,
}

impl SuiteId {
    pub const ALL: [Self; 5] = [Self::P1, Self::P2, Self::P3, Self::P4, Self::P5];

    pub const fn id(self) -> &'static str {
        match self {
            Self::P1 => "p1",
            Self::P2 => "p2",
            Self::P3 => "p3",
            Self::P4 => "p4",
            Self::P5 => "p5",
        }
    }

    pub const fn suite_name(self) -> &'static str {
        match self {
            Self::P1 => "P1-cutover",
            Self::P2 => "P2-burst-cow",
            Self::P3 => "P3-holdgate",
            Self::P4 => "P4-canary-slo",
            Self::P5 => "P5-zero-trust-guards",
        }
    }

    pub const fn filename(self) -> &'static str {
        match self {
            Self::P1 => "proof-p1.json",
            Self::P2 => "proof-p2.json",
            Self::P3 => "proof-p3.json",
            Self::P4 => "proof-p4.json",
            Self::P5 => "proof-p5.json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BenchError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "p1" | "cutover" | "p1-cutover" => Ok(Self::P1),
            "p2" | "burst" | "burst-cow" | "p2-burst-cow" => Ok(Self::P2),
            "p3" | "holdgate" | "p3-holdgate" => Ok(Self::P3),
            "p4" | "canary" | "canary-slo" | "p4-canary-slo" => Ok(Self::P4),
            "p5" | "zero-trust" | "zero-trust-guards" | "p5-zero-trust-guards" => Ok(Self::P5),
            other => Err(BenchError::InvalidCliArg {
                flag: "--suites".to_owned(),
                detail: format!("unknown suite {other:?} (expected p1..p5 or all)"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchConfig {
    pub mode: BenchMode,
    pub out_dir: PathBuf,
    pub suites: Vec<SuiteId>,
    pub service_name: String,
    pub cutovers: usize,
    pub demo_image: Option<String>,
    pub registry_cred: Option<String>,
    pub host_addr: Option<String>,
    pub port_range: String,
    pub hostd_url: String,
    pub sluiced_bin: Option<PathBuf>,
    pub sluice_cli_bin: Option<PathBuf>,
    pub beacon_uds_path: PathBuf,
    pub commit_sha: Option<String>,
    pub gha_run_id: Option<String>,
    pub virtax_version: String,
    pub keep_resources: bool,
    pub sigkill_worker_checkpoint: Option<PathBuf>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            mode: BenchMode::LocalSelftest,
            out_dir: PathBuf::from(DEFAULT_OUT_DIR),
            suites: SuiteId::ALL.to_vec(),
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            cutovers: DEFAULT_CUTOVERS,
            demo_image: std::env::var("SLUICE_DEMO_IMAGE")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            registry_cred: std::env::var("SLUICE_REGISTRY_CRED")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            host_addr: std::env::var("SLUICE_HOST_ADDR")
                .or_else(|_| std::env::var("VIRTAX_API"))
                .ok()
                .filter(|v| !v.trim().is_empty()),
            port_range: DEFAULT_PORT_RANGE.to_owned(),
            hostd_url: std::env::var("SLUICE_HOSTD_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_HOSTD_URL.to_owned()),
            sluiced_bin: std::env::var("SLUICE_SLUICED_BIN")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from),
            sluice_cli_bin: std::env::var("SLUICE_CLI_BIN")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from),
            beacon_uds_path: std::env::var("SLUICE_BEACON_UDS")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/sluice/beacons.sock")),
            commit_sha: std::env::var("GITHUB_SHA")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            gha_run_id: std::env::var("GITHUB_RUN_ID")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            virtax_version: DEFAULT_VIRTAX_VERSION.to_owned(),
            keep_resources: false,
            sigkill_worker_checkpoint: None,
        }
    }
}

fn next_flag_value<'a>(
    raw: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, BenchError> {
    *idx += 1;
    raw.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| BenchError::InvalidCliArg {
            flag: flag.to_owned(),
            detail: "missing value".to_owned(),
        })
}

fn parse_mode(val: &str) -> Result<BenchMode, BenchError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "kvm" => Ok(BenchMode::Kvm),
        "local-selftest" | "local_selftest" | "selftest" => Ok(BenchMode::LocalSelftest),
        other => Err(BenchError::InvalidCliArg {
            flag: "--mode".to_owned(),
            detail: format!("expected 'kvm' or 'local-selftest', got {other:?}"),
        }),
    }
}

fn parse_suites(val: &str) -> Result<Vec<SuiteId>, BenchError> {
    let trimmed = val.trim();
    if trimmed.eq_ignore_ascii_case("all") || trimmed.eq_ignore_ascii_case("p1-p5") {
        return Ok(SuiteId::ALL.to_vec());
    }
    let mut out = Vec::new();
    for token in trimmed.split(',') {
        if token.trim().is_empty() {
            continue;
        }
        let id = SuiteId::parse(token)?;
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.is_empty() {
        return Err(BenchError::InvalidCliArg {
            flag: "--suites".to_owned(),
            detail: "at least one suite must be selected".to_owned(),
        });
    }
    out.sort();
    Ok(out)
}

fn parse_cutovers(val: &str) -> Result<usize, BenchError> {
    let n: usize = val.parse().map_err(|e| BenchError::InvalidCliArg {
        flag: "--cutovers".to_owned(),
        detail: format!("{e}"),
    })?;
    if n == 0 {
        return Err(BenchError::InvalidCliArg {
            flag: "--cutovers".to_owned(),
            detail: "must be >= 1".to_owned(),
        });
    }
    Ok(n)
}

pub fn parse_cli_args<I, S>(args: I) -> Result<BenchConfig, BenchError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().skip(1).map(Into::into).collect();
    let mut cfg = BenchConfig::default();

    let mut idx = 0;
    while idx < raw.len() {
        let arg = &raw[idx];
        if let Some(val) = arg.strip_prefix("--mode=") {
            cfg.mode = parse_mode(val)?;
        } else if arg == "--mode" {
            let val = next_flag_value(&raw, &mut idx, "--mode")?;
            cfg.mode = parse_mode(val)?;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            cfg.out_dir = PathBuf::from(val);
        } else if arg == "--out" {
            let val = next_flag_value(&raw, &mut idx, "--out")?;
            cfg.out_dir = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--suites=") {
            cfg.suites = parse_suites(val)?;
        } else if arg == "--suites" {
            let val = next_flag_value(&raw, &mut idx, "--suites")?;
            cfg.suites = parse_suites(val)?;
        } else if let Some(val) = arg.strip_prefix("--service=") {
            cfg.service_name = val.to_owned();
        } else if arg == "--service" {
            let val = next_flag_value(&raw, &mut idx, "--service")?;
            cfg.service_name = val.to_owned();
        } else if let Some(val) = arg.strip_prefix("--cutovers=") {
            cfg.cutovers = parse_cutovers(val)?;
        } else if arg == "--cutovers" {
            let val = next_flag_value(&raw, &mut idx, "--cutovers")?;
            cfg.cutovers = parse_cutovers(val)?;
        } else if let Some(val) = arg.strip_prefix("--demo-image=") {
            cfg.demo_image = Some(val.to_owned());
        } else if arg == "--demo-image" {
            let val = next_flag_value(&raw, &mut idx, "--demo-image")?;
            cfg.demo_image = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--registry-cred=") {
            cfg.registry_cred = Some(val.to_owned());
        } else if arg == "--registry-cred" {
            let val = next_flag_value(&raw, &mut idx, "--registry-cred")?;
            cfg.registry_cred = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--host-addr=") {
            cfg.host_addr = Some(val.to_owned());
        } else if arg == "--host-addr" {
            let val = next_flag_value(&raw, &mut idx, "--host-addr")?;
            cfg.host_addr = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--port-range=") {
            cfg.port_range = val.to_owned();
        } else if arg == "--port-range" {
            let val = next_flag_value(&raw, &mut idx, "--port-range")?;
            cfg.port_range = val.to_owned();
        } else if let Some(val) = arg.strip_prefix("--hostd-url=") {
            cfg.hostd_url = val.to_owned();
        } else if arg == "--hostd-url" {
            let val = next_flag_value(&raw, &mut idx, "--hostd-url")?;
            cfg.hostd_url = val.to_owned();
        } else if let Some(val) = arg.strip_prefix("--sluiced-bin=") {
            cfg.sluiced_bin = Some(PathBuf::from(val));
        } else if arg == "--sluiced-bin" {
            let val = next_flag_value(&raw, &mut idx, "--sluiced-bin")?;
            cfg.sluiced_bin = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--sluice-cli-bin=") {
            cfg.sluice_cli_bin = Some(PathBuf::from(val));
        } else if arg == "--sluice-cli-bin" {
            let val = next_flag_value(&raw, &mut idx, "--sluice-cli-bin")?;
            cfg.sluice_cli_bin = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--commit-sha=") {
            cfg.commit_sha = Some(val.to_owned());
        } else if arg == "--commit-sha" {
            let val = next_flag_value(&raw, &mut idx, "--commit-sha")?;
            cfg.commit_sha = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--gha-run-id=") {
            cfg.gha_run_id = Some(val.to_owned());
        } else if arg == "--gha-run-id" {
            let val = next_flag_value(&raw, &mut idx, "--gha-run-id")?;
            cfg.gha_run_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--virtax-version=") {
            cfg.virtax_version = val.to_owned();
        } else if arg == "--virtax-version" {
            let val = next_flag_value(&raw, &mut idx, "--virtax-version")?;
            cfg.virtax_version = val.to_owned();
        } else if arg == "--keep-resources" {
            cfg.keep_resources = true;
        } else if let Some(val) = arg.strip_prefix("--internal-sigkill-worker=") {
            cfg.sigkill_worker_checkpoint = Some(PathBuf::from(val));
        } else if arg == "--internal-sigkill-worker" {
            let val = next_flag_value(&raw, &mut idx, "--internal-sigkill-worker")?;
            cfg.sigkill_worker_checkpoint = Some(PathBuf::from(val));
        } else if arg == "--help" || arg == "-h" {
            return Err(BenchError::InvalidCliArg {
                flag: "--help".to_owned(),
                detail: usage_text().to_owned(),
            });
        } else {
            return Err(BenchError::InvalidCliArg {
                flag: arg.clone(),
                detail: "unknown flag".to_owned(),
            });
        }
        idx += 1;
    }

    Ok(cfg)
}

pub const fn usage_text() -> &'static str {
    "usage: sluice-bench --mode <kvm|local-selftest> [--out results] [--suites all|p1,p2,p3,p4,p5] [--service payments-grpc] [--cutovers 50] [--demo-image <ref>] [--registry-cred <id>] [--host-addr <ip>] [--port-range ports] [--hostd-url http://10.64.255.205:7490] [--commit-sha <sha>] [--gha-run-id <id>] [--virtax-version 0.1.20] [--keep-resources]"
}
