use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use sluice_proto::types::{
    DROP_REASON_EGRESS, DROP_REASON_EVICTED, DROP_REASON_NODE, DROP_REASON_SPOOFED,
    drop_reason_name,
};
use sluice_proto::{CowSnapshot, DropsSnapshot};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio_rustls::TlsConnector;

const CUTOVER_DURATION_BUCKETS_S: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
const DRILL_DURATION_BUCKETS_S: [f64; 10] = [
    0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Default capacity of the bounded non-blocking OTLP span queue.
pub const DEFAULT_OTLP_QUEUE_CAPACITY: usize = 1024;
/// Default flush interval for batching OTLP/HTTP JSON trace exports.
pub const DEFAULT_OTLP_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// Default HTTP timeout for each OTLP/HTTP JSON export POST.
pub const DEFAULT_OTLP_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum spans grouped into a single OTLP/HTTP JSON `v1/traces` POST.
pub const DEFAULT_OTLP_MAX_BATCH_SIZE: usize = 32;

/// Maximum response body size buffered from an OTLP collector HTTP response.
const MAX_OTLP_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// Strips embedded userinfo (`user:pass@`), query strings (`?...`), and fragments (`#...`)
/// from an OTLP endpoint URL before writing it to logs or error messages.
pub fn redact_url_for_log(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or("");
    if let Some(scheme_end) = without_query.find("://") {
        let scheme_prefix = &without_query[..scheme_end + 3];
        let rest = &without_query[scheme_end + 3..];
        let (authority, path) = match rest.find('/') {
            Some(slash_idx) => (&rest[..slash_idx], &rest[slash_idx..]),
            None => (rest, ""),
        };
        let clean_authority = match authority.rfind('@') {
            Some(at_idx) => &authority[at_idx + 1..],
            None => authority,
        };
        format!("{scheme_prefix}{clean_authority}{path}")
    } else {
        let (head, tail) = match without_query.find('/') {
            Some(slash_idx) => (&without_query[..slash_idx], &without_query[slash_idx..]),
            None => (without_query, ""),
        };
        let clean_head = match head.rfind('@') {
            Some(at_idx) => &head[at_idx + 1..],
            None => head,
        };
        format!("{clean_head}{tail}")
    }
}

fn write_counter_header(out: &mut String, base: &str, help: &str, openmetrics: bool) {
    if openmetrics {
        let _ = writeln!(out, "# HELP {base} {help}");
        let _ = writeln!(out, "# TYPE {base} counter");
    } else {
        let _ = writeln!(out, "# HELP {base}_total {help}");
        let _ = writeln!(out, "# TYPE {base}_total counter");
    }
}

const CORE_DROP_SLOTS: [usize; 4] = [
    DROP_REASON_EGRESS,
    DROP_REASON_NODE,
    DROP_REASON_SPOOFED,
    DROP_REASON_EVICTED,
];

#[derive(Debug, Clone)]
struct Histogram {
    bounds: &'static [f64],
    bucket_counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            bucket_counts: vec![0; bounds.len()],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, value: f64) {
        let v = if value.is_finite() && value >= 0.0 {
            value
        } else {
            0.0
        };
        for (idx, &bound) in self.bounds.iter().enumerate() {
            if v <= bound {
                self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
            }
        }
        self.sum += v;
        self.count = self.count.saturating_add(1);
    }

    fn render_prometheus(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} histogram");
        for (&bound, &cnt) in self.bounds.iter().zip(self.bucket_counts.iter()) {
            let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {cnt}");
        }
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", self.count);
        let _ = writeln!(out, "{name}_sum {:.6}", self.sum);
        let _ = writeln!(out, "{name}_count {}", self.count);
    }
}

/// Live replica gauge inputs sampled during `/metrics` rendering.
#[derive(Debug, Clone)]
pub struct ReplicaMetricsInput {
    pub service: String,
    pub replica: String,
    pub revision: String,
    pub in_flight: usize,
    pub active_ws: usize,
}

/// Live per-service gauge/counter inputs sampled during `/metrics` rendering.
#[derive(Debug, Clone)]
pub struct ServiceMetricsInput {
    pub service: String,
    pub hold_gate_queued: usize,
    pub hold_gate_rejected_503: u64,
    pub points_retained: usize,
    pub disk_bank_available: usize,
}

/// Live per-pool SLO metrics sampled from the active `RoutingTable`.
#[derive(Debug, Clone)]
pub struct SloPoolMetricsInput {
    pub service: String,
    pub revision: String,
    pub error_ratio: f64,
    pub p99_latency_ms: f64,
}

/// Full live snapshot passed into `MetricsRegistry::render_prometheus`.
#[derive(Debug, Clone, Default)]
pub struct MetricsRenderInput {
    pub replicas: Vec<ReplicaMetricsInput>,
    pub services: Vec<ServiceMetricsInput>,
    pub slo_pools: Vec<SloPoolMetricsInput>,
    pub cow: Option<CowSnapshot>,
    pub drops: Option<DropsSnapshot>,
}

/// Thread-safe Prometheus/OpenMetrics metrics registry for `sluiced`.
#[derive(Debug)]
pub struct MetricsRegistry {
    cutovers_total: AtomicU64,
    cutover_dropped_streams_total: AtomicU64,
    slo_rollbacks_by_service: Mutex<BTreeMap<String, u64>>,
    burst_forks_by_service: Mutex<BTreeMap<String, u64>>,
    restore_drills: Mutex<BTreeMap<(String, &'static str), u64>>,
    cutover_duration_s: Mutex<Histogram>,
    restore_drill_duration_s: Mutex<Histogram>,
    otlp_exported_spans_total: AtomicU64,
    otlp_dropped_spans_total: AtomicU64,
    otlp_export_errors_total: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            cutovers_total: AtomicU64::new(0),
            cutover_dropped_streams_total: AtomicU64::new(0),
            slo_rollbacks_by_service: Mutex::new(BTreeMap::new()),
            burst_forks_by_service: Mutex::new(BTreeMap::new()),
            restore_drills: Mutex::new(BTreeMap::new()),
            cutover_duration_s: Mutex::new(Histogram::new(&CUTOVER_DURATION_BUCKETS_S)),
            restore_drill_duration_s: Mutex::new(Histogram::new(&DRILL_DURATION_BUCKETS_S)),
            otlp_exported_spans_total: AtomicU64::new(0),
            otlp_dropped_spans_total: AtomicU64::new(0),
            otlp_export_errors_total: AtomicU64::new(0),
        }
    }

    pub fn ensure_service(&self, service: &str) {
        self.slo_rollbacks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(service.to_owned())
            .or_insert(0);
        self.burst_forks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(service.to_owned())
            .or_insert(0);
    }

    pub fn record_cutover(&self, duration: Duration, dropped_streams: u64) {
        self.cutovers_total.fetch_add(1, Ordering::Relaxed);
        if dropped_streams > 0 {
            self.cutover_dropped_streams_total
                .fetch_add(dropped_streams, Ordering::Relaxed);
        }
        self.cutover_duration_s
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(duration.as_secs_f64());
    }

    pub fn record_slo_rollback(&self, service: &str) {
        let mut map = self
            .slo_rollbacks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *map.entry(service.to_owned()).or_insert(0) += 1;
    }

    pub fn record_burst_forks(&self, service: &str, count: u64) {
        let mut map = self
            .burst_forks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *map.entry(service.to_owned()).or_insert(0) += count;
    }

    pub fn record_restore_drill(&self, service: &str, passed: bool, duration: Duration) {
        let outcome = if passed { "passed" } else { "failed" };
        let mut map = self
            .restore_drills
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *map.entry((service.to_owned(), outcome)).or_insert(0) += 1;
        drop(map);
        self.restore_drill_duration_s
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(duration.as_secs_f64());
    }

    pub fn record_otlp_exported(&self, count: u64) {
        self.otlp_exported_spans_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_otlp_dropped(&self, count: u64) {
        self.otlp_dropped_spans_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_otlp_error(&self) {
        self.otlp_export_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn cutovers_total(&self) -> u64 {
        self.cutovers_total.load(Ordering::Relaxed)
    }

    pub fn cutover_dropped_streams_total(&self) -> u64 {
        self.cutover_dropped_streams_total.load(Ordering::Relaxed)
    }

    pub fn otlp_exported_spans_total(&self) -> u64 {
        self.otlp_exported_spans_total.load(Ordering::Relaxed)
    }

    pub fn otlp_dropped_spans_total(&self) -> u64 {
        self.otlp_dropped_spans_total.load(Ordering::Relaxed)
    }

    pub fn otlp_export_errors_total(&self) -> u64 {
        self.otlp_export_errors_total.load(Ordering::Relaxed)
    }

    /// Renders all Sluice counters, gauges, and histograms in Prometheus/OpenMetrics text format.
    pub fn render_prometheus(&self, input: &MetricsRenderInput, openmetrics: bool) -> String {
        let mut out = String::with_capacity(4096);

        // 1. Cutover counters & duration histogram.
        write_counter_header(
            &mut out,
            "sluice_cutovers",
            "Total completed rolling service cutovers.",
            openmetrics,
        );
        let _ = writeln!(out, "sluice_cutovers_total {}", self.cutovers_total());

        write_counter_header(
            &mut out,
            "sluice_cutover_dropped_streams",
            "Total active streams or WebSockets dropped during cutover drains.",
            openmetrics,
        );
        let _ = writeln!(
            out,
            "sluice_cutover_dropped_streams_total {}",
            self.cutover_dropped_streams_total()
        );

        self.cutover_duration_s
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .render_prometheus(
                &mut out,
                "sluice_cutover_duration_seconds",
                "Observed duration of rolling service cutovers in seconds.",
            );

        // 2. Per-replica live stream & WebSocket gauges.
        out.push_str(
            "# HELP sluice_in_flight_requests Current active in-flight HTTP and gRPC requests per replica.\n",
        );
        out.push_str("# TYPE sluice_in_flight_requests gauge\n");
        for rep in &input.replicas {
            let _ = writeln!(
                out,
                "sluice_in_flight_requests{{service=\"{}\",replica=\"{}\",revision=\"{}\"}} {}",
                escape_label_value(&rep.service),
                escape_label_value(&rep.replica),
                escape_label_value(&rep.revision),
                rep.in_flight
            );
        }

        out.push_str("# HELP sluice_active_ws Current active upgraded WebSocket connections per replica.\n");
        out.push_str("# TYPE sluice_active_ws gauge\n");
        for rep in &input.replicas {
            let _ = writeln!(
                out,
                "sluice_active_ws{{service=\"{}\",replica=\"{}\"}} {}",
                escape_label_value(&rep.service),
                escape_label_value(&rep.replica),
                rep.active_ws
            );
        }

        // 3. Per-service HoldGate gauges & 503 overflow counters.
        out.push_str("# HELP sluice_hold_gate_queued Current requests queued in HoldGate awaiting wake or burst.\n");
        out.push_str("# TYPE sluice_hold_gate_queued gauge\n");
        for svc in &input.services {
            let _ = writeln!(
                out,
                "sluice_hold_gate_queued{{service=\"{}\"}} {}",
                escape_label_value(&svc.service),
                svc.hold_gate_queued
            );
        }

        write_counter_header(
            &mut out,
            "sluice_hold_gate_rejected_503",
            "Total HoldGate overflow requests rejected with HTTP 503.",
            openmetrics,
        );
        for svc in &input.services {
            let _ = writeln!(
                out,
                "sluice_hold_gate_rejected_503_total{{service=\"{}\"}} {}",
                escape_label_value(&svc.service),
                svc.hold_gate_rejected_503
            );
        }

        // 4. Per-service SLO auto-rollbacks, live error ratio, and p99 latency.
        let mut slo_rollbacks = self
            .slo_rollbacks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for svc in &input.services {
            slo_rollbacks.entry(svc.service.clone()).or_insert(0);
        }
        write_counter_header(
            &mut out,
            "sluice_slo_rollbacks",
            "Total automatic SLO circuit-breaker rollbacks per service.",
            openmetrics,
        );
        for (svc, count) in &slo_rollbacks {
            let _ = writeln!(
                out,
                "sluice_slo_rollbacks_total{{service=\"{}\"}} {count}",
                escape_label_value(svc)
            );
        }

        out.push_str("# HELP sluice_slo_error_ratio Rolling 10-second SLO error ratio per service and revision.\n");
        out.push_str("# TYPE sluice_slo_error_ratio gauge\n");
        for pool in &input.slo_pools {
            let _ = writeln!(
                out,
                "sluice_slo_error_ratio{{service=\"{}\",revision=\"{}\"}} {:.6}",
                escape_label_value(&pool.service),
                escape_label_value(&pool.revision),
                pool.error_ratio
            );
        }

        out.push_str("# HELP sluice_slo_p99_latency_ms Rolling 10-second p99 latency in milliseconds per service and revision.\n");
        out.push_str("# TYPE sluice_slo_p99_latency_ms gauge\n");
        for pool in &input.slo_pools {
            let _ = writeln!(
                out,
                "sluice_slo_p99_latency_ms{{service=\"{}\",revision=\"{}\"}} {:.3}",
                escape_label_value(&pool.service),
                escape_label_value(&pool.revision),
                pool.p99_latency_ms
            );
        }

        // 5. Burst forks, retained Points, DiskBank availability, and restore drills.
        let mut burst_forks = self
            .burst_forks_by_service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for svc in &input.services {
            burst_forks.entry(svc.service.clone()).or_insert(0);
        }
        write_counter_header(
            &mut out,
            "sluice_burst_forks",
            "Total warm-Point CoW burst replicas forked per service.",
            openmetrics,
        );
        for (svc, count) in &burst_forks {
            let _ = writeln!(
                out,
                "sluice_burst_forks_total{{service=\"{}\"}} {count}",
                escape_label_value(svc)
            );
        }

        out.push_str("# HELP sluice_points_retained Current retained Virtax Points per service.\n");
        out.push_str("# TYPE sluice_points_retained gauge\n");
        for svc in &input.services {
            let _ = writeln!(
                out,
                "sluice_points_retained{{service=\"{}\"}} {}",
                escape_label_value(&svc.service),
                svc.points_retained
            );
        }

        out.push_str("# HELP sluice_disk_bank_available Pre-copied DiskBank scratch disks ready for warm forks.\n");
        out.push_str("# TYPE sluice_disk_bank_available gauge\n");
        for svc in &input.services {
            let _ = writeln!(
                out,
                "sluice_disk_bank_available{{service=\"{}\"}} {}",
                escape_label_value(&svc.service),
                svc.disk_bank_available
            );
        }

        let drills = self
            .restore_drills
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        write_counter_header(
            &mut out,
            "sluice_restore_drills",
            "Total dry-boot restore drills executed by outcome.",
            openmetrics,
        );
        for ((svc, outcome), count) in &drills {
            let _ = writeln!(
                out,
                "sluice_restore_drills_total{{service=\"{}\",outcome=\"{outcome}\"}} {count}",
                escape_label_value(svc)
            );
        }
        self.restore_drill_duration_s
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .render_prometheus(
                &mut out,
                "sluice_restore_drill_duration_seconds",
                "Observed duration of dry-boot restore drills in seconds.",
            );

        // 6. Virtax host kernel CoW RAM & eBPF VIRTAX_DROPS telemetry.
        let cow_bytes = input.cow.as_ref().map_or(0, |c| c.in_memory_bytes);
        out.push_str("# HELP sluice_cow_in_memory_bytes Virtax host kernel Held.in_memory CoW resident bytes.\n");
        out.push_str("# TYPE sluice_cow_in_memory_bytes gauge\n");
        let _ = writeln!(out, "sluice_cow_in_memory_bytes {cow_bytes}");

        let mut drops_by_reason: BTreeMap<String, u64> = BTreeMap::new();
        for &slot in &CORE_DROP_SLOTS {
            drops_by_reason.insert(drop_reason_name(slot).to_owned(), 0);
        }
        if let Some(ref drops) = input.drops {
            for (idx, &val) in drops.slots.iter().enumerate() {
                if val > 0 || CORE_DROP_SLOTS.contains(&idx) {
                    let name = drop_reason_name(idx).to_owned();
                    let entry = drops_by_reason.entry(name).or_insert(0);
                    *entry = (*entry).max(val);
                }
            }
            for (reason, &val) in &drops.by_reason {
                let entry = drops_by_reason.entry(reason.clone()).or_insert(0);
                *entry = (*entry).max(val);
            }
        }
        write_counter_header(
            &mut out,
            "sluice_virtax_drops",
            "Virtax eBPF VIRTAX_DROPS packet counter by canonical reason.",
            openmetrics,
        );
        for (reason, count) in &drops_by_reason {
            let _ = writeln!(
                out,
                "sluice_virtax_drops_total{{reason=\"{}\"}} {count}",
                escape_label_value(reason)
            );
        }

        // 7. OTLP exporter queue health counters.
        write_counter_header(
            &mut out,
            "sluice_otlp_exported_spans",
            "Total OTLP spans exported via HTTP JSON.",
            openmetrics,
        );
        let _ = writeln!(
            out,
            "sluice_otlp_exported_spans_total {}",
            self.otlp_exported_spans_total()
        );

        write_counter_header(
            &mut out,
            "sluice_otlp_dropped_spans",
            "Total OTLP spans dropped due to bounded queue saturation.",
            openmetrics,
        );
        let _ = writeln!(
            out,
            "sluice_otlp_dropped_spans_total {}",
            self.otlp_dropped_spans_total()
        );

        write_counter_header(
            &mut out,
            "sluice_otlp_export_errors",
            "Total OTLP HTTP export batch failures.",
            openmetrics,
        );
        let _ = writeln!(
            out,
            "sluice_otlp_export_errors_total {}",
            self.otlp_export_errors_total()
        );

        if openmetrics {
            out.push_str("# EOF\n");
        }
        out
    }

    /// Builds an OTLP/HTTP JSON `ExportMetricsServiceRequest` (`v1/metrics`) payload matching
    /// Prometheus/Grafana OTLP ingestion pipelines.
    pub fn build_otlp_metrics_payload(&self, input: &MetricsRenderInput) -> Value {
        let now_ns = now_unix_nanos().to_string();
        let mut metrics = Vec::new();

        metrics.push(json!({
            "name": "sluice_cutovers_total",
            "description": "Total completed rolling service cutovers.",
            "sum": {
                "aggregationTemporality": 2,
                "isMonotonic": true,
                "dataPoints": [{
                    "timeUnixNano": now_ns,
                    "asInt": self.cutovers_total().to_string()
                }]
            }
        }));
        metrics.push(json!({
            "name": "sluice_cutover_dropped_streams_total",
            "description": "Total active streams or WebSockets dropped during cutover drains.",
            "sum": {
                "aggregationTemporality": 2,
                "isMonotonic": true,
                "dataPoints": [{
                    "timeUnixNano": now_ns,
                    "asInt": self.cutover_dropped_streams_total().to_string()
                }]
            }
        }));
        metrics.push(json!({
            "name": "sluice_cow_in_memory_bytes",
            "description": "Virtax host kernel Held.in_memory CoW resident bytes.",
            "gauge": {
                "dataPoints": [{
                    "timeUnixNano": now_ns,
                    "asInt": input.cow.as_ref().map_or(0, |c| c.in_memory_bytes).to_string()
                }]
            }
        }));

        if !input.services.is_empty() {
            let queued_pts: Vec<Value> = input
                .services
                .iter()
                .map(|s| {
                    json!({
                        "timeUnixNano": now_ns,
                        "asInt": s.hold_gate_queued.to_string(),
                        "attributes": [{ "key": "service", "value": { "stringValue": s.service } }]
                    })
                })
                .collect();
            metrics.push(json!({
                "name": "sluice_hold_gate_queued",
                "gauge": { "dataPoints": queued_pts }
            }));

            let retained_pts: Vec<Value> = input
                .services
                .iter()
                .map(|s| {
                    json!({
                        "timeUnixNano": now_ns,
                        "asInt": s.points_retained.to_string(),
                        "attributes": [{ "key": "service", "value": { "stringValue": s.service } }]
                    })
                })
                .collect();
            metrics.push(json!({
                "name": "sluice_points_retained",
                "gauge": { "dataPoints": retained_pts }
            }));
        }

        json!({
            "resourceMetrics": [{
                "resource": otlp_resource_json(),
                "scopeMetrics": [{
                    "scope": {
                        "name": "sluice.ctrl",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "metrics": metrics
                }]
            }]
        })
    }
}

fn escape_label_value(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Typed attribute value serialized per OTLP/HTTP JSON `AnyValue`.
#[derive(Debug, Clone)]
pub enum OtlpAttrValue {
    String(String),
    Int(i64),
    Double(f64),
    Bool(bool),
}

impl OtlpAttrValue {
    fn to_json(&self) -> Value {
        match self {
            Self::String(s) => json!({ "stringValue": s }),
            Self::Int(i) => json!({ "intValue": i.to_string() }),
            Self::Double(d) => json!({ "doubleValue": d }),
            Self::Bool(b) => json!({ "boolValue": b }),
        }
    }
}

/// OTLP Span `Status` (`1` = OK, `2` = ERROR).
#[derive(Debug, Clone)]
pub enum OtlpSpanStatus {
    Ok,
    Error(String),
}

/// Single control-plane span queued for non-blocking OTLP/HTTP JSON (`v1/traces`) export.
#[derive(Debug, Clone)]
pub struct OtlpSpan {
    pub trace_id: String,
    pub span_id: String,
    pub name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub attributes: Vec<(String, OtlpAttrValue)>,
    pub status: OtlpSpanStatus,
}

impl OtlpSpan {
    pub fn finished(
        name: impl Into<String>,
        start_time_unix_nano: u64,
        end_time_unix_nano: u64,
        attributes: Vec<(String, OtlpAttrValue)>,
        status: OtlpSpanStatus,
    ) -> Self {
        let end_ns = end_time_unix_nano.max(start_time_unix_nano);
        Self {
            trace_id: generate_trace_id_hex(),
            span_id: generate_span_id_hex(),
            name: name.into(),
            start_time_unix_nano,
            end_time_unix_nano: end_ns,
            attributes,
            status,
        }
    }

    fn to_json(&self) -> Value {
        let attrs: Vec<Value> = self
            .attributes
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": v.to_json() }))
            .collect();
        let status = match &self.status {
            OtlpSpanStatus::Ok => json!({ "code": 1 }),
            OtlpSpanStatus::Error(msg) => json!({ "code": 2, "message": msg }),
        };
        json!({
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": 1,
            "startTimeUnixNano": self.start_time_unix_nano.to_string(),
            "endTimeUnixNano": self.end_time_unix_nano.to_string(),
            "attributes": attrs,
            "status": status,
        })
    }
}

/// Configuration for the opt-in non-blocking OTLP/HTTP JSON exporter.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    pub endpoint: String,
    pub queue_capacity: usize,
    pub max_batch_size: usize,
    pub flush_interval: Duration,
    pub http_timeout: Duration,
}

impl OtlpConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            queue_capacity: DEFAULT_OTLP_QUEUE_CAPACITY,
            max_batch_size: DEFAULT_OTLP_MAX_BATCH_SIZE,
            flush_interval: DEFAULT_OTLP_FLUSH_INTERVAL,
            http_timeout: DEFAULT_OTLP_HTTP_TIMEOUT,
        }
    }

    fn resolve_signal_url(&self, target_suffix: &str, alternate_suffix: &str) -> String {
        let trimmed = self.endpoint.trim();
        let without_fragment = trimmed
            .split_once('#')
            .map_or(trimmed, |(before, _)| before);
        let (raw_base, query) = match without_fragment.split_once('?') {
            Some((base, q)) => (base, Some(q)),
            None => (without_fragment, None),
        };
        let base = raw_base.trim_end_matches('/');
        let path_url = if base.ends_with(target_suffix) {
            base.to_owned()
        } else if let Some(prefix) = base.strip_suffix(alternate_suffix) {
            format!("{prefix}{target_suffix}")
        } else {
            format!("{base}{target_suffix}")
        };
        match query {
            Some(q) if !q.is_empty() => format!("{path_url}?{q}"),
            _ => path_url,
        }
    }

    pub fn traces_url(&self) -> String {
        self.resolve_signal_url("/v1/traces", "/v1/metrics")
    }

    pub fn metrics_url(&self) -> String {
        self.resolve_signal_url("/v1/metrics", "/v1/traces")
    }
}

enum ExporterMsg {
    Span(OtlpSpan),
    Flush(oneshot::Sender<()>),
}

/// Bounded, non-blocking OTLP/HTTP JSON (`v1/traces`) exporter that never stalls control-plane paths.
pub struct OtlpExporter {
    traces_url: String,
    metrics_url: String,
    http_timeout: Duration,
    tls_connector: Result<Option<TlsConnector>, String>,
    tx: mpsc::Sender<ExporterMsg>,
    metrics: Arc<MetricsRegistry>,
    worker: AbortHandle,
}

impl std::fmt::Debug for OtlpExporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpExporter")
            .field("traces_url", &redact_url_for_log(&self.traces_url))
            .field("metrics_url", &redact_url_for_log(&self.metrics_url))
            .field("http_timeout", &self.http_timeout)
            .finish_non_exhaustive()
    }
}

impl Drop for OtlpExporter {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn validate_otlp_endpoint(url: &str) -> Result<bool, String> {
    let safe_url = redact_url_for_log(url);
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("invalid OTLP URL {safe_url:?}: {e}"))?;
    let is_tls = match uri.scheme_str().unwrap_or("http") {
        "http" => false,
        "https" => true,
        other => return Err(format!("unsupported OTLP URL scheme {other:?}")),
    };
    if uri.host().is_none() {
        return Err(format!("missing host in OTLP URL {safe_url:?}"));
    }
    Ok(is_tls)
}

impl OtlpExporter {
    pub fn start(config: OtlpConfig, metrics: Arc<MetricsRegistry>) -> Arc<Self> {
        let traces_url = config.traces_url();
        let metrics_url = config.metrics_url();
        let queue_capacity = config.queue_capacity.max(1);
        let max_batch_size = config.max_batch_size.max(1);
        let flush_interval = config.flush_interval.max(Duration::from_millis(5));
        let http_timeout = config.http_timeout.max(Duration::from_millis(100));

        let needs_tls = match validate_otlp_endpoint(&traces_url) {
            Ok(is_tls) => is_tls,
            Err(err) => {
                tracing::warn!(
                    url = %redact_url_for_log(&traces_url),
                    %err,
                    "invalid OTLP endpoint configured"
                );
                false
            }
        } || validate_otlp_endpoint(&metrics_url).unwrap_or(false);

        let tls_connector = if needs_tls {
            match build_tls_connector() {
                Ok(connector) => Ok(Some(connector)),
                Err(err) => {
                    tracing::warn!(
                        url = %redact_url_for_log(&traces_url),
                        %err,
                        "failed to initialize cached TLS connector for OTLP endpoint"
                    );
                    Err(err)
                }
            }
        } else {
            Ok(None)
        };

        let (tx, rx) = mpsc::channel(queue_capacity);
        let worker_url = traces_url.clone();
        let worker_metrics = Arc::clone(&metrics);
        let worker_tls = tls_connector.clone();
        let worker = tokio::spawn(run_otlp_worker(
            rx,
            worker_url,
            max_batch_size,
            flush_interval,
            http_timeout,
            worker_tls,
            worker_metrics,
        ))
        .abort_handle();

        Arc::new(Self {
            traces_url,
            metrics_url,
            http_timeout,
            tls_connector,
            tx,
            metrics,
            worker,
        })
    }

    pub fn traces_url(&self) -> &str {
        &self.traces_url
    }

    pub fn metrics_url(&self) -> &str {
        &self.metrics_url
    }

    /// Enqueues a span via `try_send` so hot paths never block; drops and counts on queue saturation.
    pub fn emit_span(&self, span: OtlpSpan) -> bool {
        match self.tx.try_send(ExporterMsg::Span(span)) {
            Ok(()) => true,
            Err(_) => {
                self.metrics.record_otlp_dropped(1);
                false
            }
        }
    }

    /// Requests the background worker to flush all currently queued spans to the OTLP collector.
    pub async fn flush(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        if self.tx.send(ExporterMsg::Flush(done_tx)).await.is_ok() {
            let _ = done_rx.await;
        }
    }

    /// Posts a single OTLP/HTTP JSON `v1/metrics` payload to the configured collector.
    pub async fn export_metrics_snapshot(
        &self,
        input: &MetricsRenderInput,
    ) -> Result<(), String> {
        let payload = self.metrics.build_otlp_metrics_payload(input);
        post_otlp_json(
            &self.metrics_url,
            &payload,
            self.http_timeout,
            self.tls_connector.as_ref().map(Option::as_ref).map_err(String::as_str),
        )
        .await
    }
}

async fn run_otlp_worker(
    mut rx: mpsc::Receiver<ExporterMsg>,
    traces_url: String,
    max_batch_size: usize,
    flush_interval: Duration,
    http_timeout: Duration,
    tls_connector: Result<Option<TlsConnector>, String>,
    metrics: Arc<MetricsRegistry>,
) {
    let mut batch: Vec<OtlpSpan> = Vec::with_capacity(max_batch_size);

    loop {
        if batch.is_empty() {
            match rx.recv().await {
                Some(ExporterMsg::Span(span)) => batch.push(span),
                Some(ExporterMsg::Flush(reply)) => {
                    let _ = reply.send(());
                    continue;
                }
                None => break,
            }
        }

        let deadline = tokio::time::Instant::now() + flush_interval;
        let mut flush_reply: Option<oneshot::Sender<()>> = None;

        while batch.len() < max_batch_size {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(ExporterMsg::Span(span))) => batch.push(span),
                Ok(Some(ExporterMsg::Flush(reply))) => {
                    flush_reply = Some(reply);
                    break;
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }

        if !batch.is_empty() {
            let count = batch.len() as u64;
            let payload = build_otlp_traces_payload(&batch);
            batch.clear();
            let tls_ref = tls_connector
                .as_ref()
                .map(Option::as_ref)
                .map_err(String::as_str);
            match post_otlp_json(&traces_url, &payload, http_timeout, tls_ref).await {
                Ok(()) => metrics.record_otlp_exported(count),
                Err(err) => {
                    metrics.record_otlp_error();
                    let safe_url = redact_url_for_log(&traces_url);
                    tracing::warn!(url = %safe_url, %err, "OTLP trace export failed");
                }
            }
        }

        if let Some(reply) = flush_reply {
            let _ = reply.send(());
        }
    }
}

fn otlp_resource_json() -> Value {
    json!({
        "attributes": [
            { "key": "service.name", "value": { "stringValue": "sluiced" } },
            { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } },
            { "key": "telemetry.sdk.name", "value": { "stringValue": "sluice-otlp" } },
            { "key": "telemetry.sdk.language", "value": { "stringValue": "rust" } }
        ]
    })
}

/// Serializes spans into a spec-compliant OTLP/HTTP JSON `ExportTraceServiceRequest`.
pub fn build_otlp_traces_payload(spans: &[OtlpSpan]) -> Value {
    let encoded_spans: Vec<Value> = spans.iter().map(OtlpSpan::to_json).collect();
    json!({
        "resourceSpans": [{
            "resource": otlp_resource_json(),
            "scopeSpans": [{
                "scope": {
                    "name": "sluice.ctrl",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": encoded_spans
            }]
        }]
    })
}

pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) | 1
}

fn generate_trace_id_hex() -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_unix_nanos();
    let pid = u64::from(std::process::id());
    let hi = mix64(ts ^ (seq << 17) ^ (pid << 33));
    let lo = mix64(hi ^ seq.wrapping_mul(0x517C_C1B7_2722_0A95));
    format!("{hi:016x}{lo:016x}")
}

fn generate_span_id_hex() -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_unix_nanos();
    let id = mix64(ts.wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
    format!("{id:016x}")
}

async fn send_http1_post<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<(), String>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("http1 handshake failed: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("http1 send failed: {e}"))?;
    let status = resp.status();
    let _ = Limited::new(resp.into_body(), MAX_OTLP_RESPONSE_BODY_BYTES)
        .collect()
        .await;
    conn_task.abort();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("OTLP collector returned HTTP {}", status.as_u16()))
    }
}

fn build_tls_connector() -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err("no system root certificates available for https:// OTLP endpoint".to_owned());
    }
    let provider = if let Some(installed) = rustls::crypto::CryptoProvider::get_default() {
        Arc::clone(installed)
    } else {
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn post_otlp_json(
    url: &str,
    payload: &Value,
    timeout: Duration,
    tls_connector: Result<Option<&TlsConnector>, &str>,
) -> Result<(), String> {
    let safe_url = redact_url_for_log(url);
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("invalid OTLP URL {safe_url:?}: {e}"))?;
    let is_tls = match uri.scheme_str().unwrap_or("http") {
        "http" => false,
        "https" => true,
        other => return Err(format!("unsupported OTLP URL scheme {other:?}")),
    };
    let host = uri
        .host()
        .ok_or_else(|| format!("missing host in OTLP URL {safe_url:?}"))?;
    let port = uri.port_u16().unwrap_or(if is_tls { 443 } else { 80 });
    let host_unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let connect_addr = if host_unbracketed.contains(':') {
        format!("[{host_unbracketed}]:{port}")
    } else {
        format!("{host_unbracketed}:{port}")
    };
    let host_header = match uri.port_u16() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/v1/traces".to_owned());

    let cached_connector = if is_tls {
        match tls_connector {
            Ok(Some(connector)) => Some(connector.clone()),
            Ok(None) => {
                return Err(
                    "cached TLS connector unavailable for https:// OTLP endpoint".to_owned(),
                );
            }
            Err(err) => return Err(err.to_owned()),
        }
    } else {
        None
    };

    let body = serde_json::to_vec(payload).map_err(|e| format!("serialize OTLP JSON: {e}"))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(&path_and_query)
        .header(HOST, &host_header)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("build OTLP request: {e}"))?;

    let host_owned = host_unbracketed.to_owned();
    let fut = async move {
        let stream = TcpStream::connect(&connect_addr)
            .await
            .map_err(|e| format!("connect OTLP {connect_addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        if let Some(connector) = cached_connector {
            let server_name = if let Ok(ip) = host_owned.parse::<IpAddr>() {
                ServerName::IpAddress(ip.into())
            } else {
                ServerName::try_from(host_owned)
                    .map_err(|e| format!("invalid OTLP TLS server name: {e}"))?
            };
            let tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| format!("OTLP TLS handshake failed: {e}"))?;
            send_http1_post(tls_stream, req).await
        } else {
            send_http1_post(stream, req).await
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| {
            format!(
                "OTLP export to {safe_url} timed out after {}ms",
                timeout.as_millis()
            )
        })?
}
