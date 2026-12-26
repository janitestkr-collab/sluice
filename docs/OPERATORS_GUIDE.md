# Sluice Operator's Guide (Day-1 & Day-2 Production Runbook)

This runbook covers Day-1 daemon deployment (`sluiced`), Day-2 operations across all 13 `sluice` CLI commands and `/v1/cutover-batch`, Prometheus/OpenMetrics + Grafana + OTLP observability, and mechanical recovery procedures for stock `boxd-sh/virtax` `v0.1.20` failure modes.

For ready-to-apply manifests, see [`examples/`](../examples/README.md). For trust boundaries and security invariants, see [`docs/SECURITY_THREAT_MODEL.md`](SECURITY_THREAT_MODEL.md).

---

## 1. Day-1 Deployment & `sluiced` Configuration

### 1.1 `sluiced` Flags & Environment Variables

All flags below are parsed by `crates/sluice-ctrl/src/main.rs` (plus `SLUICE_BEACON_GROUP` in `crates/sluice-sys/src/beacon.rs`):

| Flag | Environment Variable | Default | Production Guidance |
|---|---|---|---|
| `--api-listen <ADDR>` | `SLUICE_API_LISTEN` | `127.0.0.1:9480` | Bind loopback or private management interface; non-loopback **requires** `--api-token`. |
| `--proxy-listen <ADDR>` | `SLUICE_PROXY_LISTEN` | *(disabled)* | L7/gRPC/WebSocket data-plane listener (e.g. `0.0.0.0:8080`). |
| `--db-path <PATH>` | `SLUICE_DB_PATH` | `/var/lib/sluice/sluiced.db` | Persistent SQLite WAL (`journal_mode=WAL`, `synchronous=FULL`). Use `:memory:` for ephemeral dev only. |
| `--virtax-api <HOST>` | `VIRTAX_API` | *(required unless `--in-memory`)* | Portless Virtax control plane host/IP (connects on `:7400`) or `https://` DNS endpoint. |
| `--virtax-api-key <KEY>` | `VIRTAX_API_KEY` | *(none)* | Bearer API key for stock Virtax `v0.1.20` control plane. |
| `--in-memory` | — | `false` | Local standalone simulation backend (zero KVM/Virtax dependencies). |
| `--api-token <TOKEN>` | `SLUICE_API_TOKEN` | *(required)* | Operator Bearer token for REST, SSE, and `/metrics` (SHA-256 + constant-time verified). |
| `--allow-unauthenticated` | — | `false` | Isolated local dev only; startup **fails closed** if combined with a non-loopback `--api-listen`. |
| `--cors-origin <URL>` | — | *(loopback only)* | Repeatable extra CORS origins for remote Operator Workbench deployments. |
| `--beacon-uds <PATH>` | `SLUICE_BEACON_UDS` | *(none)* | Linux `SO_PEERCRED` Unix domain socket (recommended: `/run/sluice/beacons.sock`, mode `0o660`). |
| `--beacon-uid <UID>` | — | `[0]` when omitted | Repeatable numeric peer UIDs permitted on `--beacon-uds`. |
| `--beacon-user <USER>` | — | `virtax-sluice-hostd` *(when both `--beacon-user` and `--beacon-uid` are omitted)* | Repeatable peer usernames dynamically resolved via `getpwnam_r` (`5s` cooldown). |
| *(env only)* | `SLUICE_BEACON_GROUP` | *(auto single peer GID)* | Group name assigned (`chown`) to the `0o660` `--beacon-uds` socket. **Always set this when `sluiced` may start before `virtax-worker` creates `virtax-sluice-hostd` or when multiple beacon users share the socket.** |
| `--beacon-loopback <ADDR>` | `SLUICE_BEACON_LOOPBACK` | *(none)* | Fallback HMAC-SHA256 TCP beacon listener; **must** be loopback (`127.0.0.0/8` or `::1`). |
| `--beacon-secret <SECRET>` | `SLUICE_BEACON_SECRET` | *(none)* | Shared secret (`>= 32` bytes) required when `--beacon-loopback` is set. |
| `--registry-cred <ID>` | `SLUICE_REGISTRY_CRED` | *(none)* | Default Virtax registry credential ID for private/local OCI pulls. |
| `--guest-service <NAME>` | `SLUICE_GUEST_SERVICE` | `sluice-guestd` *(live mode)* | Default Virtax guest service attached to `FromOci` VMs. |
| `--hostd-url <URL>` | `SLUICE_HOSTD_URL` | `http://10.64.255.205:7490` | Host service endpoint passed to `sluice-guestd` for readiness beacons. |
| `--overlay-source-ip <IP>` | `SLUICE_OVERLAY_SOURCE_IP` | *(OS routing)* | Optional host source IP (e.g. `virtax-net0` gateway) bound on `DirectOverlay` upstream dials. |
| `--settle-delay-ms <MS>` | `SLUICE_SETTLE_DELAY_MS` | `3000` | Post-boot settle delay before Point capture (mitigates Virtax `#2008` early capture races). |
| `--pool-budget-limit <F64>` | `SLUICE_POOL_BUDGET_LIMIT` | `0.75` | Max usable storage-pool ratio allowed for new Point captures and `DiskBank` copies (mitigates `#1936`). |
| `--auto-promote-without-beacon` | — | `false` | Promote VMs to `Healthy` immediately on `Phase::Running` (for workloads without `sluice-guestd`). |
| `--otlp-endpoint <URL>` | `OTEL_EXPORTER_OTLP_ENDPOINT` | *(disabled)* | Non-blocking OTLP/HTTP JSON collector base URL (e.g. `http://127.0.0.1:4318`) for runtime `v1/traces` span export (Prometheus `/metrics` serves pull metrics; `OtlpExporter::export_metrics_snapshot` is an opt-in library `v1/metrics` push API). |

### 1.2 Day-1 Production Startup (systemd & Beacon UDS Permissions)

1. Pre-create a dedicated beacon group and ensure the `sluice-hostd` service account belongs to it so the `0o660` UDS socket is immediately reachable regardless of unit start order:

```bash
sudo groupadd --system sluice-beacon || true
sudo install -d -o root -g sluice-beacon -m 0755 /run/sluice /var/lib/sluice
# If virtax-sluice-hostd already exists on the worker host:
sudo usermod -aG sluice-beacon virtax-sluice-hostd || true
```

2. Store secrets in a root-only `0600` environment file (`/etc/sluice/sluiced.env`):

```bash
# /etc/sluice/sluiced.env (chmod 0600, owned by root:root)
VIRTAX_API=127.0.0.1
VIRTAX_API_KEY=<virtax-control-plane-key>
SLUICE_API_TOKEN=<32-byte-random-operator-token>
SLUICE_BEACON_GROUP=sluice-beacon
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
```

3. Start `sluiced`:

```bash
sluiced \
  --api-listen 127.0.0.1:9480 \
  --proxy-listen 0.0.0.0:8080 \
  --db-path /var/lib/sluice/sluiced.db \
  --beacon-uds /run/sluice/beacons.sock \
  --beacon-user virtax-sluice-hostd \
  --settle-delay-ms 3000 \
  --pool-budget-limit 0.75 \
  --otlp-endpoint "${OTEL_EXPORTER_OTLP_ENDPOINT}"
```

4. Verify Day-1 health and kernel telemetry:

```bash
export SLUICE_API="http://127.0.0.1:9480"
export SLUICE_API_TOKEN="<operator-token>"

sluice up
sluice status --telemetry --events 10
```

> **Local development mode (no Virtax cluster):** Run `sluiced --in-memory --allow-unauthenticated --db-path :memory: --api-listen 127.0.0.1:9480 --proxy-listen 127.0.0.1:8080`. `--allow-unauthenticated` is refused on any non-loopback `--api-listen`.

---

## 2. Day-2 Operations: Complete 13-Command `sluice` CLI Reference

### 2.1 Global Flags & Timeouts

Every `sluice` subcommand accepts:

- `--api <URL>` (`SLUICE_API`, default `http://127.0.0.1:9480`)
- `--token <TOKEN>` (`SLUICE_API_TOKEN`, sent as `Authorization: Bearer <token>`)
- `--timeout-s <SECS>` (`SLUICE_TIMEOUT_S`, defaults to `180s` for mutating commands and `30s` for read-only `status`/`top`/`diff`/`logs`/health `up`)
- `--ca-cert <PEM>` (`SLUICE_CA_CERT`, custom CA bundle for `https://` endpoints)
- `--json` (machine-readable JSON output for automation and CI)

### 2.2 All 13 CLI Subcommands

| # | Command | Purpose | Key Flags | Example |
|---|---|---|---|---|
| 1 | `up` | Verify cluster health or apply a declarative `ServiceSpec` (TOML/JSON) | `-f/--spec <PATH>`, `--service <NAME>`, `--app-port`, `--network`, `--host`, `--path-prefix`, `--listen-port`, `--protocol`, `--egress` | `sluice up -f examples/payments-grpc.toml` |
| 2 | `deploy` | Provision a revision, optionally cut over and capture/pin/drill a golden Point | `-r/--revision`, `--image`, `--registry-cred`, `--disk`, `--point`, `--replicas`, `--capture-point`, `--no-cutover`, `--cpus`, `--memory-mib`, `--command`, `--args`, `--guest-service` | `sluice deploy payments-grpc -r v1 --image 127.0.0.1:5000/payments:v1 --replicas 2 --capture-point` |
| 3 | `cutover` | Atomic hitless `ArcSwap` traffic switch with full drain fencing | `--to <REV>`, `--replicas`, `--image`, `--registry-cred`, `--disk`, `--point`, `--keep-old`, `--command`, `--args`, `--guest-service` | `sluice cutover nginx-blue-green --to green --image nginx:alpine --replicas 2 --keep-old` |
| 4 | `canary` | Weighted canary rollout guarded by the 10s rolling SLO auto-rollback breaker | `--revision <REV>`, `--weight <0..=100>`, `--sticky-header`, `--sticky-mode exact\|hash`, `--replicas`, `--image`, `--point` | `sluice canary payments-grpc --revision v2 --weight 20 --sticky-header X-Canary --sticky-mode hash` |
| 5 | `rollback` | Immediately shift traffic back to stable and cleanly drain retired streams | `--to <REV>`, `--canary <REV>` | `sluice rollback payments-grpc --to v1` |
| 6 | `hibernate` | Drain all active HTTP/gRPC/WS streams, then `Machine.Hibernate` for scale-to-zero | `<SERVICE>` | `sluice hibernate zero-egress-api` |
| 7 | `burst` | Fork warm-Point CoW burst replicas via `DiskBank` (non-blocking background refill) | `--count <N>`, `--wait-ready-ms <MS>` | `sluice burst payments-grpc --count 2 --wait-ready-ms 5000` |
| 8 | `verify-point` | Execute a mandatory L7/TCP dry-boot restore drill (`0` pass, `1` fail) | `--point <ID>`, `--capture-from <MCH>`, `--revision <REV>` | `sluice verify-point payments-grpc` |
| 9 | `status` | Inspect cluster health, service pools, replicas, and optional kernel telemetry | `[SERVICE]`, `--telemetry`, `--events <N>` | `sluice status payments-grpc --telemetry --events 20` |
| 10 | `top` | Live operator table: revisions, replicas, in-flight/WS, HoldGate, SLO, CoW & drops | `[SERVICE]`, `-w/--watch`, `--interval-ms <MS>`, `-n/--iterations <N>` | `sluice top --watch --interval-ms 1000` |
| 11 | `diff` | Dry-run declarative drift check against running `ServiceSpec` (`0` in sync, `2` drift) | `<SPEC_PATH>`, `--exit-code` | `sluice diff examples/payments-grpc.toml --exit-code` |
| 12 | `logs` | Tail or cursor-page structured SQLite WAL receipt events (`<SERVICE>` or `_cluster`) | `-n/--limit <N>`, `--after <SEQ>`, `--kind <EVENT_KIND>` | `sluice logs payments-grpc --limit 50 --kind cutover_drained` |
| 13 | `bench` | Concurrent HTTP load generator with optional mid-run `--cutover-to` or `--burst` | `--url`, `-n/--requests`, `-c/--concurrency`, `--method`, `--timeout-ms`, `--service`, `--burst`, `--cutover-to`, `--target-token`, `--header` | `sluice bench --url http://127.0.0.1:8080/health -n 500 -c 16 --service nginx-blue-green --cutover-to green` |

### 2.3 Multi-Service Concurrent Batch Cutover (`/v1/cutover-batch`)

To roll multiple services concurrently with bounded parallelism (`max_concurrency` `1..=32`, default `4`; up to `64` unique services per request; max `4` concurrent batch requests before `429 Retry-After: 1`):

```bash
curl -fsS -X POST "${SLUICE_API}/v1/cutover-batch" \
  -H "Authorization: Bearer ${SLUICE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary @examples/batch-cutover.json
```

Each service cutover executes with isolated drain fencing; the response reports `total_services`, `succeeded`, `failed`, `peak_concurrency`, `total_dropped_streams`, and per-service `results[]`.

---

## 3. Observability: Prometheus `/metrics`, Grafana & OTLP

### 3.1 Prometheus / OpenMetrics Endpoint (`/metrics`)

`sluiced` serves Prometheus text exposition (`text/plain; version=0.0.4`) by default and OpenMetrics (`application/openmetrics-text; version=1.0.0`, ending with `# EOF`) when requested via `Accept: application/openmetrics-text`. Concurrent scrapes are bounded by an 8-permit semaphore (`429 Retry-After: 1` on saturation).

```bash
# Prometheus 0.0.4 text format
curl -fsS -H "Authorization: Bearer ${SLUICE_API_TOKEN}" http://127.0.0.1:9480/metrics

# OpenMetrics 1.0.0 text format
curl -fsS -H "Authorization: Bearer ${SLUICE_API_TOKEN}" \
  -H "Accept: application/openmetrics-text; version=1.0.0" \
  http://127.0.0.1:9480/metrics
```

**Complete Exported Metric Catalog (`crates/sluice-ctrl/src/metrics.rs`):**

| Metric | Type | Labels | Operational Meaning / Alert Signal |
|---|---|---|---|
| `sluice_cutovers_total` | Counter | — | Cumulative completed rolling cutovers |
| `sluice_cutover_dropped_streams_total` | Counter | — | **Page if `> 0`:** active HTTP/gRPC/WS streams dropped during drain |
| `sluice_cutover_duration_seconds` | Histogram | `le` | End-to-end rolling cutover latency (`1ms`–`10s` buckets) |
| `sluice_in_flight_requests` | Gauge | `service`, `replica`, `revision` | Live active HTTP/gRPC streams per replica |
| `sluice_active_ws` | Gauge | `service`, `replica` | Live upgraded WebSocket tunnels per replica |
| `sluice_hold_gate_queued` | Gauge | `service` | Requests waiting in `HoldGate` for cold wake/burst |
| `sluice_hold_gate_rejected_503_total` | Counter | `service` | Overflow requests rejected with `503 Retry-After: 1` |
| `sluice_slo_rollbacks_total` | Counter | `service` | Automatic canary rollbacks triggered by 10s SLO breaker |
| `sluice_slo_error_ratio` | Gauge | `service`, `revision` | Live rolling 10s 5xx/gRPC error ratio (`0.0`–`1.0`) |
| `sluice_slo_p99_latency_ms` | Gauge | `service`, `revision` | Live rolling 10s p99 latency in milliseconds |
| `sluice_burst_forks_total` | Counter | `service` | Cumulative warm-Point CoW burst replicas forked |
| `sluice_points_retained` | Gauge | `service` | Retained Virtax Points per service (hard cap `<= 3`) |
| `sluice_disk_bank_available` | Gauge | `service` | Ready pre-copied scratch disks in `DiskBank` |
| `sluice_restore_drills_total` | Counter | `service`, `outcome` | Dry-boot restore drills (`outcome="passed"\|"failed"`) |
| `sluice_restore_drill_duration_seconds` | Histogram | `le` | Dry-boot restore drill duration (`10ms`–`30s` buckets) |
| `sluice_cow_in_memory_bytes` | Gauge | — | Host `/dev/virtax-control` ABI v2 `Held.in_memory` resident bytes |
| `sluice_virtax_drops_total` | Counter | `reason` | Host eBPF `VIRTAX_DROPS` counter (`egress`, `node`, `spoofed`, `opened-by-a-node-evicted`, etc.) |
| `sluice_otlp_exported_spans_total` | Counter | — | OTLP spans successfully delivered via `v1/traces` |
| `sluice_otlp_dropped_spans_total` | Counter | — | Spans dropped when the bounded `1024`-span queue fills |
| `sluice_otlp_export_errors_total` | Counter | — | Failed OTLP collector HTTP export batches |

**Sample `prometheus.yml` scrape job:**

```yaml
scrape_configs:
  - job_name: sluiced
    scrape_interval: 10s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/sluice/prometheus-token
    static_configs:
      - targets: ['127.0.0.1:9480']
```

### 3.2 Importing the Grafana Dashboard (`docs/grafana-sluice-dashboard.json`)

The bundled dashboard (`docs/grafana-sluice-dashboard.json`, UID `sluice-virtax-overview`) provides **10 panels** covering all core metrics with `$datasource` and multi-select `$service` template variables:

- **Grafana UI import:** Open **Dashboards -> Import -> Upload dashboard JSON file**, select `docs/grafana-sluice-dashboard.json`, bind `$datasource` to your Prometheus datasource, and save.
- **File provisioning (GitOps):** Copy `docs/grafana-sluice-dashboard.json` into `/etc/grafana/provisioning/dashboards/sluice/` and point a dashboard provider at that directory.

### 3.3 Non-Blocking OTLP/HTTP JSON Export & Live SSE Stream

- **OTLP `v1/traces` export:** Pass `--otlp-endpoint http://127.0.0.1:4318` (or `OTEL_EXPORTER_OTLP_ENDPOINT`). At runtime `sluiced`'s `OtlpExporter` worker exports `v1/traces` spans, batching up to `32` spans every `100ms` over a bounded `1024`-span `try_send` channel (`3s` HTTP timeout) so a slow or down collector **never** stalls cutovers, drains, or burst forks. Runtime metrics are served via Prometheus `/metrics` (Section 3.1), while `OtlpExporter::export_metrics_snapshot` provides an opt-in Rust library API for programmatic `v1/metrics` snapshots. Endpoint credentials and query parameters are stripped by `redact_url_for_log` before logging.
- **Live event stream (`/v1/stream`):** Subscribe to real-time JSON receipt events with lossless replay via `Last-Event-ID` or `?after=<seq>` (capped at `64` concurrent SSE clients):

```bash
curl -N -H "Authorization: Bearer ${SLUICE_API_TOKEN}" \
  "http://127.0.0.1:9480/v1/stream?after=0"
```

---

## 4. Mechanical Recovery Procedures

### 4.1 Storage Pool Budget Exhausted — Virtax `#1936` (`PoolBudgetBlocked`, HTTP `409`)

**Mechanism:** `PoolBudgetGuard::check_capture_budget` (`crates/sluice-ctrl/src/points.rs:567-596`) queries `Cluster.Pool` before every golden Point capture and every `DiskBank` copy. When `used_bytes / (total_bytes - reserve_bytes) > 0.75` (configurable via `--pool-budget-limit`), Sluice blocks new layers with HTTP `409 Conflict` and emits a `pool_budget_blocked` receipt event so the host pool cannot wedge.

**Recovery Procedure:**
1. Inspect the exact pool utilization and recent guard events:
   ```bash
   sluice logs <service> --kind pool_budget_blocked --limit 10
   sluice status <service> --telemetry
   vx cluster pool --json
   ```
2. Check retained Points (`<= 3` per service) and unused disks on Virtax:
   ```bash
   vx point list
   vx disk list --unused
   ```
3. **Never remove a pinned Point directly**—always unpin before removal (`PoolBudgetGuard` enforces `Unpin -> Remove` automatically during retention GC):
   ```bash
   vx point unpin <stale-point-id>
   vx point remove <stale-point-id>
   vx disk remove <orphan-disk-id>
   ```
4. If headroom remains tight, lower `scale.disk_bank_size` or `max_retained_points` (e.g. `3 -> 2`) in the service TOML, verify with `sluice diff <spec.toml>`, apply with `sluice up -f <spec.toml>`, or expand the Virtax storage pool before retrying `sluice deploy --capture-point`.

### 4.2 Broken Golden Point / Dry-Boot Restore Drill Failure — Virtax `#2058` & `#2008` (`RestoreDrillFailed`, HTTP `422`)

**Mechanism:** `PointManager::capture_and_promote_golden` (`crates/sluice-ctrl/src/points.rs:1520-1650`) waits `--settle-delay-ms` (default `3000ms`, mitigating `#2008` premature post-boot capture), awaits `Point.Ready`, pins the candidate, and boots a throwaway `FromPoint` drill VM verified by `L7HealthDrillProbe` (HTTP `2xx`, standard `grpc.health.v1.Health/Check` `SERVING`, or TCP connect). If the drill fails (`#2058` corrupted/unbootable snapshot or failing health probe), Sluice **automatically aborts promotion, unpins and deletes the broken candidate Point and scratch disk, keeps the prior golden Point untouched**, emits `restore_drill_failed`, and returns HTTP `422 Unprocessable Entity`.

**Recovery Procedure:**
1. Read the drill failure reason (probe timeout, HTTP/gRPC status, or guest exit):
   ```bash
   sluice logs <service> --kind restore_drill_failed --limit 5
   ```
2. Confirm the previous golden Point is still active and healthy:
   ```bash
   sluice status <service>
   sluice verify-point <service>
   ```
3. Verify the workload passes its configured `health_probe` on a live replica and check whether guest initialization needs a longer settle window (`--settle-delay-ms 5000`) before capture.
4. For workloads relying on `virtax-init` guest services across `FromPoint` forks on stock `v0.1.20`, check [`docs/UPSTREAM_BUG_REPORT.md`](UPSTREAM_BUG_REPORT.md) for the upstream `Keeper.machine` caveat (`sluice-guestd` and `sluice-hostd` handle authoritative `Hosted/WhoIs` verification automatically).
5. Re-run `sluice verify-point <service> --capture-from <healthy-machine-id> --revision <rev>` once the application or probe configuration is fixed.

### 4.3 Live Memory Shrink Refused — Virtax `#2027` (`LiveMemoryShrinkForbidden`, HTTP `400`)

**Mechanism:** `PointManager::resize_machine_guarded` (`crates/sluice-ctrl/src/points.rs:1949-1977`) inspects the machine's current Virtax phase and shape and rejects any request where `phase ∈ {Running, Paused}` and `requested_memory_bytes < current_memory_bytes` with HTTP `400 Bad Request`, preventing guest OOM/kernel panics on live memory shrink. (Separately, guest file writes via `PointManager::write_guest_file` are automatically chunked to `256 KiB` to satisfy Virtax `#2059`.)

**Recovery Procedure (Zero-Downtime Right-Sizing):**
1. Do **not** shrink memory in place on a `Running` or `Paused` VM.
2. Deploy a new revision with the target smaller `--memory-mib` and execute a hitless cutover:
   ```bash
   sluice deploy <service> --revision v2-rightsized --image <image> --memory-mib 256 --replicas 2 --no-cutover
   sluice cutover <service> --to v2-rightsized
   ```
3. Alternatively, for a single non-serving VM, drain traffic off it (`sluice cutover` / `sluice hibernate`), wait until Virtax reports settled `Phase::Stopped`, resize while stopped, and restart.

### 4.4 `SIGKILL` / Control-Plane Crash & SQLite WAL Replay (`reconcile_after_restart`)

**Mechanism:** `StateStore` (`crates/sluice-ctrl/src/store.rs:94-101`) persists every service spec, active/canary revision, replica, golden Point, `DiskBank` entry, and receipt event in SQLite with `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;`. During cutovers, `Orchestrator` commits the new `active_revision` to SQLite WAL **before** stopping replaced old VMs (the WAL-before-stop durability invariant `CTR-3` defined in [`crates/sluice-model/src/model.rs`](../crates/sluice-model/src/model.rs)), guaranteeing a crash mid-cutover never strands traffic on deleted replicas.

When `sluiced` restarts after `SIGKILL`, `Orchestrator::reconcile_after_restart` (`crates/sluice-ctrl/src/orchestrator.rs:1294-1630`) automatically runs five mechanical recovery stages before opening the API listener:

1. **WAL replay:** Reloads all persisted services, canary weights, sticky policies, golden Points, and `DiskBank` queues from SQLite WAL.
2. **Replica reconciliation:** Matches stored replicas against live Virtax `sluice.managed=true` machines—reattaching `Running` and `Hibernated` VMs, pruning deleted rows, and marking mid-drain/faulted/throwaway `drill` VMs for cleanup.
3. **Orphan-adoption safety:** Adopts any live `Running`/`Hibernated` Sluice-labeled VM whose SQLite insert did not commit before the crash so zero live production VMs become unaccounted.
4. **Settled orphan teardown:** Executes `stop_and_remove_machine_settled` (waiting for settled `Phase::Stopped` before `Machine.Remove`) on leftover `drill`, `Draining`, `Quiesced`, `Faulted`, or unknown-service VMs and deletes their disks.
5. **Point/DiskBank GC & atomic route rebuild:** Purges stale `DiskBank` entries, removes unpinned/failed candidate Points, enforces `max_retained_points <= 3`, sweeps unreferenced Sluice-labeled disks, rebuilds the lock-free `ArcSwap<RoutingSnapshot>`, and emits a `_cluster` `reconciled_after_restart` receipt event.

**Operator Verification After Crash Recovery:**

```bash
# 1. Inspect the automatic reconciliation receipt emitted at startup
sluice logs _cluster --kind reconciled_after_restart --limit 5

# 2. Verify active revisions, healthy replica counts, and DiskBank parity
sluice top
sluice status --telemetry

# 3. Optional offline SQLite integrity check (safe in WAL mode)
sqlite3 /var/lib/sluice/sluiced.db "PRAGMA journal_mode; PRAGMA integrity_check;"
```

### 4.5 Beacon `SO_PEERCRED` / `403` Spoof & Zero-Egress Drop Triage

- **`EACCES` connecting to `/run/sluice/beacons.sock`:** Confirm `stat -c '%a %U:%G' /run/sluice/beacons.sock` reports `660` with a group containing `virtax-sluice-hostd`. Set `SLUICE_BEACON_GROUP=sluice-beacon` in `/etc/sluice/sluiced.env` and restart `sluiced`.
- **Unexpected `403` spoofed readiness beacon rejections:** Inspect the `sluice-hostd` host service logs (`/var/lib/virtax/services/host/sluice-hostd/log`, e.g. `rejected spoofed readiness beacon` or `Hosted/WhoIs rejected caller`). `sluice-hostd` rejects any guest whose `claimed_machine` disagrees with `virtax.cluster.Hosted/WhoIs(peer_ip)` locally with HTTP `403` without forwarding rejected beacons to `sluiced` (when inspecting `ProofReport` receipts from benchmark/proof runs, the serialized event kind is `beacon_spoof_rejected403`). Investigate guest compromise or check [`docs/UPSTREAM_BUG_REPORT.md`](UPSTREAM_BUG_REPORT.md) if running custom guest services across `FromPoint` forks.
- **Unexpected outbound blocks (`VIRTAX_DROPS[9]` / `egress`):** Run `sluice status <service> --telemetry` or inspect `sluice_virtax_drops_total{reason="egress"}`. Confirm required internal dependencies are explicitly declared under `[egress_mode]` `mode = "rules"` (`[[egress_mode.rules]]`) with exact CIDR, protocol, and port range (see [`examples/zero-egress-api.toml`](../examples/zero-egress-api.toml)).
