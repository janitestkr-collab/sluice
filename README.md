# Sluice

**Zero-downtime L7/gRPC production ingress, hitless connection draining, and warm-Point copy-on-write burst autoscaling for stock `boxd-sh/virtax` `v0.1.20`.**

**Live Operator Workbench (verified Run `#51893274661` KVM receipts):** [https://janitestkr-collab.github.io/sluice/](https://janitestkr-collab.github.io/sluice/)

![Sluice zero-drop ingress gate and warm-point burst flow](web/public/assets/sluice-hero-flow.png)

---

## What It Does

**Sluice** runs directly on top of stock, unpatched `boxd-sh/virtax` **`v0.1.20`** (zero Virtax core patches, zero guest `CAP_BPF` or root requirements) to close five production ingress gaps verified in `v0.1.20`:

1. **Hitless two-phase connection draining (HTTP/1.1, HTTP/2, gRPC `h2c`/TLS, SSE, WS):** Stock `vx port route` (`ingress/ebpf/src/edge.rs:29-63`) resets live TCP streams (`40` kernel TCP RST frames observed via `Order::First` TCX across `10` cutovers), while `vx host route` (`ingress/bin/src/proxy/secure.rs:122, 221-226`) pins connections on HTTP/1.1 (`ingress/bin/src/proxy/forward.rs:141`). `sluice-proxy` swaps via `ArcSwap` (`0.01 ms` p50/p99), drains `TrackedBody` + two-step `GOAWAY` (`0` kernel TCP RSTs, `0` dropped streams), and fences `Machine.Stop`/`Hibernate`.
2. **Warm-Point CoW burst scaling and bounded `HoldGate`:** `sluiced` pins verified golden Points, pre-copies frozen disks (`DiskBank`, post-`Point.Ready`), and bursts replicas via `FromPoint` (`178.56 ms` p50 vs. `1,255.4 ms` cold OCI = `7.0x`, `78.1%` physical CoW savings). On scale-to-zero, `HoldGate` coalesces concurrent cold traffic onto one `Machine.Wake` and returns `503 Retry-After: 1` on overflow.
3. **Weighted canary rollouts with automatic SLO rollback:** A lock-free 10-second rolling SLO window tracks 5xx/gRPC errors and p99 latency, automatically flipping traffic back to `100%` stable via `ArcSwap` (`14.82 ms` trip latency on `25%` fault injection) while draining healthy in-flight canary streams with `0` resets.
4. **Zero-egress isolation, cryptographic readiness, and kernel telemetry:** `--egress=none` VMs serve over `DirectOverlay` (`virtax-net0`) or `Inside.Tunnel`. `sluice-guestd` sends `/sys/kernel/virtax/restored` beacons to `sluice-hostd` (`Hosted.WhoIs`, `403 spoofed_machine_id` rejection, `SO_PEERCRED` UDS), while `sluice-sys` reads `/dev/virtax-control` ABI v2 (`HELD`/`REGIONS`) and `VIRTAX_DROPS`.
5. **Mechanical `v0.1.20` durability guards, production observability, and defense-in-depth security:** Mandatory HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`#2058`, `3s` `#2008` settle), `PoolBudgetGuard` (`<= 3` Points, `75%` headroom `#1936`), live shrink refusal (`#2027`), `256 KiB` `Fs.Write` (`#2059`), SQLite WAL reconciliation, Prometheus `/metrics` + OTLP export, zero-alloc hot-path routing, and 14 documented security controls (`SEC-01`–`SEC-14`, `9/10` crates `#![forbid(unsafe_code)]`).

### Architecture & Documentation

![Sluice Architecture on Stock Virtax v0.1.20](docs/architecture.png)

| Warm-Point CoW Memory Layers (`/dev/virtax-control` ABI v2) | Zero-Egress Airlock (`--egress=none` + `WhoIs`) |
|---|---|
| ![Shared base slab with five CoW replica delta layers](web/public/assets/cow-memory-layers.png) | ![Sealed microVM airlock with verified inbound conduit](web/public/assets/zero-trust-airlock.png) |

- **Live Operator Workbench:** [https://janitestkr-collab.github.io/sluice/](https://janitestkr-collab.github.io/sluice/) (bound verbatim to Run `#51893274661` KVM receipts; also connects live to `sluiced` `:9480` SSE)
- **Validated `ServiceSpec` manifests & batch payloads:** [examples/](examples/README.md) (`payments-grpc.toml`, `nginx-blue-green.toml`, `zero-egress-api.toml`, `batch-cutover.json`)
- **Security threat model (14 controls `SEC-01`–`SEC-14`, `9/10` crates `#![forbid(unsafe_code)]`):** [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md)
- **Day-1 & Day-2 Operator's Guide (all 13 CLI commands & recovery runbooks):** [docs/OPERATORS_GUIDE.md](docs/OPERATORS_GUIDE.md)
- **Architecture diagram:** [Scalable SVG source](docs/architecture.svg) · [2560×1440 PNG](docs/architecture.png)
- **Upstream engineering RFC for Boxd maintainers:** [docs/UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md)
- **Upstream `virtax-init` `FromPoint` bug report & standalone reproducer:** [docs/UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md) · [infra/repro-upstream-fork-keeper.sh](infra/repro-upstream-fork-keeper.sh)
- **Grafana observability dashboard (10 panels, 18 PromQL metrics):** [docs/grafana-sluice-dashboard.json](docs/grafana-sluice-dashboard.json)

### Workspace Layout

10 Rust workspace crates (`9/10` enforcing `#![forbid(unsafe_code)]`) plus standalone eBPF observer, live-KVM proof harnesses, validated example manifests, and operator workbench:

| Crate / Path | Role |
|---|---|
| `crates/sluice-proto` | `ServiceSpec`, `ReplicaPhase`, `ReceiptEvent`, `ProofReport` (`sluice.proof.v1`), `sluice_probe.proto`, vendored `v0.1.20` `Apache-2.0` Virtax protos, portless `:7400` gRPC client |
| `crates/sluice-proxy` | `hyper 1.x` + `h2` + `tokio-rustls` + WebSocket upgrade proxy; zero-alloc hot-path routing; `ArcSwap` cutovers; RAII `TrackedBody` drain; two-step `GOAWAY`; `HoldGate`; rolling SLO breaker; `DirectOverlay` & `InsideTunnel` connectors |
| `crates/sluice-sys` | Direct `/dev/virtax-control` ABI v2 ioctls (`HELD(12)`, `REGIONS(16)`), `BPF_MAP_GET_NEXT_ID` unpinned `VIRTAX_DROPS` reader, `SO_PEERCRED` UDS / HMAC-SHA256 beacon server, `sluice-sys-probe` binary |
| `crates/sluice-guestd` | Static musl OCI Guest Service (`virtax.init.Guest/{Configure,Hook}`, `/sys/kernel/virtax/restored`, `sluice.probe.Probe/{Status,Quiesce}`, readiness beacon push) |
| `crates/sluice-hostd` | Static musl OCI Host Service (`virtax.cluster.Hosted/WhoIs` caller verification, `403` spoof rejection, `SO_PEERCRED` UDS / HMAC forwarding to `sluiced`) |
| `crates/sluice-demo-app` | Reference backend serving HTTP/1.1, `h2c` gRPC bidi streams, standard `grpc.health.v1`, WebSockets, deterministic 64 MiB CoW memory pages, and fault injection toggles |
| `crates/sluice-ctrl` | Control plane daemon (`sluiced`): `Cluster.Events` watcher, `PointManager` with live HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`L7HealthDrillProbe`), concurrent `DiskBank`, `PoolBudgetGuard`, `BurstAutoscaler`, SQLite WAL reconciler, `:9480` REST + SSE + `/v1/cutover-batch`, Prometheus/OpenMetrics `/metrics`, and non-blocking OTLP/HTTP JSON (`v1/traces` & `v1/metrics`) |
| `crates/sluice-cli` | Operator CLI (`sluice`, 13 commands): `up`, `deploy`, `cutover`, `canary`, `rollback`, `hibernate`, `burst`, `status`, `top`, `diff`, `logs`, `verify-point`, `bench` |
| `crates/sluice-bench` | Automated 5-proof live-KVM and local self-test harness (`P1`–`P5`) emitting `results/proof-*.json` + `SHA256SUMS` |
| `crates/sluice-model` | Exhaustive BFS state-space verifier (`189,545` distinct states, `1,568,579` transitions, `0` violations), dual crash-free/crash-recovery liveness checker, production refinement checker, and `24/24` structural fault-injection suite |
| `infra/ebpf/` | Standalone `Apache-2.0` read-only eBPF TCX passive TCP RST/SYN/FIN observer (`sluice_rst_obs.c`, `attach_rst_obs.sh`) using only non-GPL BPF helpers |
| `infra/` + `.github/workflows/` | Stock `v0.1.20` KVM bootstrap (`infra/virtax-up.sh`), `P1`–`P5` (`infra/run-kvm-proofs.sh`), `P6` Nginx (`infra/run-p6-nginx-proof.sh`), `18/18` real source mutants (`SM01`–`SM18`, `infra/run-source-mutants.py`), upstream bug reproducer (`infra/repro-upstream-fork-keeper.sh`), plus SHA-pinned workflows (`virtax-kvm.yml`, `spike-assumptions.yml`, `pages.yml`) |
| `examples/` | Schema-validated production `ServiceSpec` manifests (`payments-grpc.toml`, `nginx-blue-green.toml`, `zero-egress-api.toml`) and multi-service `batch-cutover.json` payload |
| `docs/` | [SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md), [OPERATORS_GUIDE.md](docs/OPERATORS_GUIDE.md), [architecture.svg](docs/architecture.svg), [architecture.png](docs/architecture.png), [UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md), [UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md), and [grafana-sluice-dashboard.json](docs/grafana-sluice-dashboard.json) |
| `web/` | Daylight React/TypeScript operator workbench ([live deployment](https://janitestkr-collab.github.io/sluice/)) bound to verified Run `#51893274661` KVM receipts and connecting live to `sluiced` (`:9480` SSE) |

---

## How to Run It

### Prerequisites

- **Unit tests, formal verifier, source mutants, local self-test, and operator workbench:** Rust stable toolchain (edition 2024), Node.js `>= 22`, and Python `>= 3.10`.
- **Full live-KVM cluster, `P1`–`P6` proofs, eBPF TCX observer, and upstream bug reproducer:** Linux `x86_64` host with kernel `>= 6.17`, `/dev/kvm`, `/dev/vhost-net`, `dummy` module, Docker, Go `1.24+`, `clang`/`libbpf-dev`/`bpftool` (for `infra/ebpf/`), and `>= 16 GiB` RAM (matches public GitHub Actions `ubuntu-26.04`).

### 1. Run Rust Workspace Tests, Formal Verifier & Source Mutants

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Run the self-contained local proof self-test (exercises `sluice-proxy`, `sluice-ctrl`, `HoldGate`, SLO rollback, and `SHA256SUMS` generation without KVM):

```bash
cargo run -p sluice-bench --bin sluice-bench -- \
  --mode local-selftest \
  --cutovers 10 \
  --out results-local
(cd results-local && sha256sum -c SHA256SUMS)
```

Run the coupled BFS formal state-space verifier (`sluice-model`: `189,545` distinct states, dual crash-free & crash-recovery liveness, production refinement, and `24/24` structural mutants) and the `18/18` real production source-code mutants (`SM01`–`SM18`, `infra/run-source-mutants.py`):

```bash
cargo run -p sluice-model --bin sluice-model -- --out results-local/model-check.json
python3 infra/run-source-mutants.py
```

### 2. Run `sluiced`, Observability (`/metrics` + OTLP) & the `sluice` CLI

Start `sluiced` locally in standalone in-memory mode (`--allow-unauthenticated` is restricted to loopback-only local development; pass `--api-token` / `SLUICE_API_TOKEN` for authenticated deployments, optionally add `--otlp-endpoint http://127.0.0.1:4318` for non-blocking OTLP/HTTP JSON `v1/traces` & `v1/metrics` export, or omit `--in-memory` and pass `--virtax-api <host-ip>` + `VIRTAX_API_KEY=...` for a live Virtax `v0.1.20` cluster). See [docs/OPERATORS_GUIDE.md](docs/OPERATORS_GUIDE.md) for production `systemd` setup and [examples/](examples/README.md) for declarative manifests.

```bash
cargo run -p sluice-ctrl --bin sluiced -- \
  --in-memory \
  --allow-unauthenticated \
  --db-path :memory: \
  --api-listen 127.0.0.1:9480 \
  --proxy-listen 127.0.0.1:8080
```

Exercise the full operator workflow across all 13 `sluice` CLI subcommands, Prometheus `/metrics`, and `/v1/cutover-batch`:

```bash
# Register a service from a validated declarative manifest
cargo run -p sluice-cli --bin sluice -- up -f examples/payments-grpc.toml

# Deploy v1, capture + pin a golden Point, and run the live HTTP/grpc.health.v1/TCP dry-boot restore drill
cargo run -p sluice-cli --bin sluice -- deploy payments-grpc \
  --revision v1 --replicas 2 --capture-point

# Verify a Point independently via dry-boot restore drill
cargo run -p sluice-cli --bin sluice -- verify-point payments-grpc

# Hitless cutover to v2 (drains active HTTP/1.1, gRPC streams, and WS before stopping v1)
cargo run -p sluice-cli --bin sluice -- cutover payments-grpc --to v2 --replicas 2

# Shift 20% weighted canary traffic guarded by the 10s rolling SLO breaker
cargo run -p sluice-cli --bin sluice -- canary payments-grpc --revision v3 --weight 20

# Fork warm-Point burst replicas, roll back, or scale-to-zero hibernate
cargo run -p sluice-cli --bin sluice -- burst payments-grpc --count 2
cargo run -p sluice-cli --bin sluice -- rollback payments-grpc --to v2
cargo run -p sluice-cli --bin sluice -- hibernate payments-grpc

# Live operator views: status, top, declarative diff, structured receipt logs
cargo run -p sluice-cli --bin sluice -- status payments-grpc --telemetry --events 20
cargo run -p sluice-cli --bin sluice -- top
cargo run -p sluice-cli --bin sluice -- diff examples/payments-grpc.toml --exit-code
cargo run -p sluice-cli --bin sluice -- logs payments-grpc --limit 20

# Scrape Prometheus / OpenMetrics telemetry (10-panel Grafana dashboard in docs/grafana-sluice-dashboard.json)
curl -fsS http://127.0.0.1:9480/metrics

# Multi-service concurrent hitless batch cutover
curl -fsS -X POST http://127.0.0.1:9480/v1/cutover-batch \
  -H 'Content-Type: application/json' \
  --data-binary @examples/batch-cutover.json

# Concurrent HTTP load test with optional mid-run cutover or burst
cargo run -p sluice-cli --bin sluice -- bench \
  --url http://127.0.0.1:8080/health \
  --requests 200 --concurrency 16 \
  --service payments-grpc --cutover-to v2
```

### 3. Run the Operator Workbench (`web/`)

Open the deployed workbench at [https://janitestkr-collab.github.io/sluice/](https://janitestkr-collab.github.io/sluice/) or run it locally:

```bash
cd web
npm ci
npm run test
npm run build
npm run dev
```

The workbench ships pre-bound to the verbatim Run `#51893274661` KVM receipts (`web/src/data/receipts.json` and `web/src/data/liveEvidence.ts`), connects live to `sluiced` via `/v1/stream` (SSE) and `/v1/*` JSON endpoints, and also loads any `sluice.proof.v1` JSON receipt bundle directly in the browser.

### 4. Run Live-KVM Proof Suites (`P1`–`P6`), eBPF RST Proof & Upstream Reproducer on Stock Virtax `v0.1.20`

On a Linux `>= 6.17` KVM host (or via GitHub Actions `workflow_dispatch` on `.github/workflows/virtax-kvm.yml` and `.github/workflows/spike-assumptions.yml` running on `ubuntu-26.04`):

```bash
# Bootstrap stock boxd-sh/virtax v0.1.20 (SHA-256 verified, 64GiB sparse pool, local registry:2)
VIRTAX_VERSION=0.1.20 POOL_SIZE=64GiB ./infra/virtax-up.sh

# Build static musl OCI images (guestd, hostd, demo-app) and execute P1-P5 live-KVM proofs
BENCH_SUITES=all BENCH_CUTOVERS=50 ./infra/run-kvm-proofs.sh

# Proof P6: Real unmodified third-party workload (official nginx:alpine) rolling cutovers + CoW burst
./infra/run-p6-nginx-proof.sh

# Passive Apache-2.0 eBPF TCX kernel TCP RST proof (stock vx port route vs. Sluice)
./infra/ebpf/attach_rst_obs.sh proof

# Standalone zero-Sluice reproducer for the upstream virtax-init FromPoint Keeper.machine bug
./infra/repro-upstream-fork-keeper.sh
```

### Verified Live-KVM Results (Run `#51893274661`, Stock Virtax `v0.1.20`)

Every proof suite below passed unmocked on GitHub Actions `ubuntu-26.04` nested KVM (kernel `7.0.0-1024-azure`, stock `boxd-sh/virtax v0.1.20` build `d9ad17fef3331ffd`, commit `47809f5`, Run `#51893274661`, `11/11` `SHA256SUMS` receipts verified and bound verbatim into `web/src/data/receipts.json` and `web/src/data/liveEvidence.ts`):

| Proof / Suite | Receipt File | Verification Contract | Verified Measurement (Run `#51893274661`) |
|---|---|---|---|
| **P1: Stock vs. Hitless Cutover** | `proof-p1.json` | 50 rolling `v1↔v2` cutovers under HTTP/1.1 + `h2c` gRPC bidi streams + WS; `0` dropped streams on Sluice vs. stock `vx port route` resets | **PASS** — `50/50` cutovers (`3,790` HTTP + `428` gRPC streams / `2,135` frames + `398` WS / `1,985` frames), **`0` dropped streams**, `50` post-drain VM stop+removes, `0.01 ms` p50/p99 `ArcSwap`, `55.46 ms` p50 drain vs. `2` stock client resets (`1` gRPC + `1` WS across `10` flips) |
| **Kernel eBPF TCX Packet Proof** | `ebpf-rst-proof.json` | Read-only `Apache-2.0` `Order::First` TCX observer across `8` links (`vx-ing`, `virtax-net0`, `virtax-net-tun`, `lo`) over `10` cutover rounds | **PASS** — **`40` Stock kernel TCP RST frames vs. `0` Sluice kernel TCP RST frames** (`16` public-port + `24` backend RSTs, `8` client resets on Stock vs. `4,624` TCP packets, `96` clean FINs, `176/176` HTTP OK on Sluice) |
| **P2: Warm-Point Burst & CoW Density** | `proof-p2.json` | `DiskBank` Point-fork burst scale-out (`sluice-guestd` hooks verified) + direct `/dev/virtax-control` ABI v2 (`HELD`/`REGIONS`) physical RAM accounting | **PASS** — **`178.56 ms`** p50 Warm-Point vs. **`1,255.4 ms`** p50 Cold OCI = **`7.0x`** faster (`4/4` hooks verified, `0` drops); **`78.1%` physical CoW savings** (`165 MiB` physical `Held.in_memory` across `5` VMs vs. `151 MiB` single-VM baseline; `1,280 MiB` logical, `13 MiB` private dirty = `98.9%` shared) |
| **P3: Scale-to-Zero `HoldGate` Herd** | `proof-p3.json` | 50 concurrent requests coalesced onto `wake_rpc_calls == 1` + negative-control `503 Retry-After: 1` overflow enforcement | **PASS** — `50/50` concurrent requests coalesced onto **`1` `Machine.Wake` RPC** (`0` drops, `783.94 ms` p50 wake wait); overflow negative control returned **`15` × `503 Retry-After: 1`** (`10` admitted, `0` unexpected) |
| **P4: Canary SLO Auto-Rollback** | `proof-p4.json` | 25% injected fault on `v2` canary auto-trips rollback to `100% v1` while draining healthy canary streams with `0` resets | **PASS** — auto-rolled back in **`14.82 ms`** (`20/20` post-rollback `v1` OK) with **`0` healthy gRPC, WS, or slow HTTP stream resets** |
| **P5: Zero-Egress, `WhoIs` & Guards** | `proof-p5.json` | `--egress=none` outbound drop in `VIRTAX_DROPS[9]`, cross-VM `WhoIs` spoof `403`, broken Point drill abort, `#1936` Point cap `<= 3`, `SIGKILL` WAL recovery | **PASS** — `VIRTAX_DROPS[9]` **`+2`** blocked (`0` overlay drops); cross-VM spoof **`403 spoofed_machine_id`** (`200` valid); broken `:9999` drill aborted preserving golden Point; `3/4` Points retained (`1,600/65,536 MiB`); `kill -9` (`pid 29418`) WAL restart reattached `3` replicas and purged orphan drill VM |
| **P6: Unmodified `nginx/1.31.11`** | `proof-p6.json` | Official `nginx:alpine` digest rolling `v1↔v2` cutovers + `96 KiB` in-flight stream integrity + `DiskBank` CoW burst (`infra/run-p6-nginx-proof.sh`) | **PASS** — **`199,414`** HTTP requests (`95,437` v1 + `103,977` v2) + **`40/40`** in-flight streams across **`9`** cutovers, **`0` drops / `0` SHA-256 errors**; `3/3` `DiskBank` forks; **`107.2 MiB` physical / `1,024 MiB` logical = `89.5%` shared** CoW density; egress probe `+2` blocked |
| **Upstream `virtax-init` Bug Reproducer** | `upstream-bug-repro.json` | Standalone zero-Sluice Go reproducer confirming stale parent `Keeper.machine` + `Hosted/WhoIs` `403` across `FromPoint` forks | **REPRODUCED** — forked VM `mch_633b5108...` reported stale parent `mch_8b47ca30...`, triggered **`403 spoofed_machine_id`**, and kept stale ID after `Inside.Services` config mutation (`configure_count 1 → 2`) |
| **Formal Verifier & Mutation Suites** | `model-check.json`, `source-mutants-dryrun.json` | Exhaustive BFS model check over Dekker/ArcSwap/WAL/HoldGate/Virtax Raft + structural mutation kills and CI source-mutant target dry-run validation | **PASS** — **`189,545` distinct BFS states** (`1,568,579` transitions, depth `54`, `112 ms`), **`0` violations**, **`0` deadlocks**, **`24/24` structural mutants killed** + **`18/18` source mutants (`SM01`–`SM18`) dry-run validated** in CI (run `python3 infra/run-source-mutants.py` locally for full compile-and-kill execution) |

#### Local Host-Loopback Proxy Microbenchmarks & Security Controls

Outside the Run `#51893274661` live-KVM receipt bundle:

- **Local host-loopback proxy throughput (`crates/sluice-proxy/tests/perf_bench.rs`):** Release-profile local host-loopback HTTP/2 benchmark (zero-alloc hot-path routing, `TCP_NODELAY`, tuned H2 flow-control windows) measured **`29.6k` concurrent HTTP/2 RPS** (`cargo test -p sluice-proxy --release --test perf_bench -- --nocapture`).
- **Security controls ([docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md)):** 14 documented controls (`SEC-01`–`SEC-14`) across all five trust boundaries, with `9/10` Rust crates enforcing `#![forbid(unsafe_code)]`.

---

## What Is New

Every component in this repository was built from scratch during the **Virtax Holiday Hackathon (December 2026)** specifically for stock `boxd-sh/virtax v0.1.20`:

- **Zero-patch hitless L7/gRPC/WebSocket proxy (`crates/sluice-proxy`):** Zero-allocation hot-path routing, lock-free `ArcSwap` cutovers (`0.01 ms`), RAII `TrackedBody` stream accounting, RFC 9113 §6.8 two-step `GOAWAY` draining, single-flight bounded `HoldGate`, rolling 10s SLO auto-rollback breaker, and `DirectOverlay` (`virtax-net0`) + `Inside.Tunnel` connectors.
- **Warm-Point elasticity controller, production observability & 13-command CLI (`crates/sluice-ctrl`, `crates/sluice-cli`, `docs/grafana-sluice-dashboard.json`):** `PointManager` with live HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`L7HealthDrillProbe`), concurrent `DiskBank`, `#1936` `PoolBudgetGuard`, `#2027` shrink refusal, `#2059` chunked `Fs.Write`, SQLite WAL crash reconciliation, `:9480` REST/SSE API, `/v1/cutover-batch` multi-service cutover, Prometheus/OpenMetrics `/metrics`, non-blocking OTLP/HTTP JSON (`v1/traces` & `v1/metrics`), 10-panel Grafana dashboard, and all 13 `sluice` CLI commands.
- **Coupled formal state-space verifier & source mutation suite (`crates/sluice-model`, `infra/run-source-mutants.py`):** Exhaustive BFS verifier (`189,545` distinct states, `0` violations) over Sluice's 2-step `SeqCst` Dekker admission, `ArcSwap`/WAL crash windows, `HoldGate`, `PointState`/`DiskBank`, and independent Virtax `v0.1.20` Raft rules with dual crash-free/crash-recovery liveness, production refinement replay, `24/24` structural mutants, and `18/18` real production source-code mutants (`SM01`–`SM18`).
- **Static musl Guest & Host Services + direct kernel telemetry (`crates/sluice-guestd`, `crates/sluice-hostd`, `crates/sluice-demo-app`, `crates/sluice-sys`):** Zero-egress `/sys/kernel/virtax/restored` beacons, `Hosted.WhoIs` verification, `SO_PEERCRED` UDS / HMAC handoff, standard `grpc.health.v1`, compile-time-verified `/dev/virtax-control` ABI v2 `HELD(12)`/`REGIONS(16)` ioctls, and `BPF_MAP_GET_NEXT_ID` discovery for unpinned `VIRTAX_DROPS`.
- **Passive `Apache-2.0` eBPF TCX RST observer, `P6` Nginx proof, Operator Workbench, Examples & Security/Ops Docs (`infra/ebpf/`, `infra/run-p6-nginx-proof.sh`, `crates/sluice-bench`, `web/`, `examples/`, `docs/`):** Read-only TCX TCP RST observer (`40 vs 0` kernel RSTs), unmodified `nginx/1.31.11` live-KVM proof (`P6`), SHA-pinned GitHub Pages deployment of the daylight operator workbench ([https://janitestkr-collab.github.io/sluice/](https://janitestkr-collab.github.io/sluice/)), validated manifests in [examples/](examples/README.md), [SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md) (`SEC-01`–`SEC-14`), [OPERATORS_GUIDE.md](docs/OPERATORS_GUIDE.md), Boxd [UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md), and standalone [UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md) + `infra/repro-upstream-fork-keeper.sh`.

No prior private or pre-hackathon application code was reused. Third-party protocol definitions and kernel/eBPF layout constants are strictly limited to Virtax's permissive public interfaces as documented below.

---

## License & Upstream Boundary

- **Sluice** is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)). Sluice's standalone read-only eBPF TCX observer (`infra/ebpf/`) is also **`Apache-2.0`** and uses only non-GPL BPF helpers (`bpf_map_lookup_elem`, `bpf_skb_load_bytes`).
- **Vendored Virtax `.proto` interfaces** (`crates/sluice-proto/proto/virtax/`) are copied from `boxd-sh/virtax v0.1.20` under **`Apache-2.0`** per upstream `REUSE.toml`; standard `grpc.health.v1` (`crates/sluice-demo-app/proto/grpc_health_v1.proto`) is **`Apache-2.0`**.
- **Host kernel ABI v2 & eBPF drop-reason layout constants** (`crates/sluice-sys`) match `boxd-sh/virtax v0.1.20` public definitions (`worker/kernel/c/abi.h`, `worker/kernel/zig/abi.zig`, and `worker/network/maps/src/lib.rs`) under the **`MIT`** option of upstream's **`GPL-2.0-only OR MIT`** dual license.
- **Zero Virtax Core or GPL Contamination:** Sluice does not copy, link, or patch any **`PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception`** Virtax core code (`virtax-control`, `virtax-worker`, `virtax-vmm`, `virtax-ingress`) or any **`GPL-2.0-only`** Virtax kernel modules or eBPF programs, and runs against unmodified upstream release binaries.

---

## Scope

Single-node live-KVM proofs target stock Virtax `v0.1.20` with a sparse `64GiB` file pool on `ubuntu-26.04` (`x86_64`, Linux `>= 6.17`, `/dev/kvm`). Multi-worker live migration (`vx machine move`) and hardware EVPN/BGP fabrics require multi-host shared storage or physical switch links and remain outside single-node CI scope.
