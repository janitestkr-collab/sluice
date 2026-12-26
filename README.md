# Sluice

**Zero-downtime L7/gRPC production ingress, hitless connection draining, and warm-Point copy-on-write burst autoscaling for stock `boxd-sh/virtax` `v0.1.20`.**

![Sluice zero-drop ingress gate and warm-point burst flow](web/public/assets/sluice-hero-flow.png)

---

## What It Does

**Sluice** runs directly on top of stock, unpatched `boxd-sh/virtax` **`v0.1.20`** (zero Virtax core patches, zero guest `CAP_BPF` or root requirements) to close five production ingress gaps verified in `v0.1.20`:

1. **Hitless two-phase connection draining (HTTP/1.1, HTTP/2, gRPC `h2c`/TLS, SSE, WS):** Stock `vx port route` (`ingress/ebpf/src/edge.rs:29-63`) resets live TCP streams, while `vx host route` (`ingress/bin/src/proxy/secure.rs:122, 221-226`) pins connections on HTTP/1.1 (`ingress/bin/src/proxy/forward.rs:141`). `sluice-proxy` swaps via `ArcSwap`, drains `TrackedBody` + two-step `GOAWAY`, and fences `Machine.Stop`/`Hibernate`.
2. **Warm-Point CoW burst scaling and bounded `HoldGate`:** `sluiced` pins verified golden Points, pre-copies frozen disks (`DiskBank`, post-`Point.Ready`), and bursts replicas via `FromPoint`. On scale-to-zero, `HoldGate` coalesces concurrent cold traffic onto one `Machine.Wake` and returns `503 Retry-After: 1` on overflow.
3. **Weighted canary rollouts with automatic SLO rollback:** A lock-free 10-second rolling SLO window tracks 5xx/gRPC errors and p99 latency, automatically flipping traffic back to `100%` stable via `ArcSwap` while draining healthy in-flight canary streams with zero resets.
4. **Zero-egress isolation, cryptographic readiness, and kernel telemetry:** `--egress=none` VMs serve over `DirectOverlay` (`virtax-net0`) or `Inside.Tunnel`. `sluice-guestd` sends `/sys/kernel/virtax/restored` beacons to `sluice-hostd` (`Hosted.WhoIs`, `403` spoof rejection, `SO_PEERCRED` UDS), while `sluice-sys` reads `/dev/virtax-control` ABI v2 (`HELD`/`REGIONS`) and `VIRTAX_DROPS`.
5. **Mechanical `v0.1.20` durability guards and production observability:** Mandatory HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`#2058`, `3s` `#2008` settle), `PoolBudgetGuard` (`<= 3` Points, `75%` headroom `#1936`), live shrink refusal (`#2027`), `256 KiB` `Fs.Write` (`#2059`), SQLite WAL reconciliation, plus Prometheus `/metrics` and OTLP export.

### Architecture

![Sluice Architecture on Stock Virtax v0.1.20](docs/architecture.png)

| Warm-Point CoW Memory Layers (`/dev/virtax-control` ABI v2) | Zero-Egress Airlock (`--egress=none` + `WhoIs`) |
|---|---|
| ![Shared base slab with five CoW replica delta layers](web/public/assets/cow-memory-layers.png) | ![Sealed microVM airlock with verified inbound conduit](web/public/assets/zero-trust-airlock.png) |

- **Architecture diagram:** [Scalable SVG source](docs/architecture.svg) · [2560×1440 PNG](docs/architecture.png)
- **Upstream engineering RFC for Boxd maintainers:** [docs/UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md)
- **Upstream `virtax-init` `FromPoint` bug report & standalone reproducer:** [docs/UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md) · [infra/repro-upstream-fork-keeper.sh](infra/repro-upstream-fork-keeper.sh)
- **Grafana observability dashboard (10 panels, 18 PromQL metrics):** [docs/grafana-sluice-dashboard.json](docs/grafana-sluice-dashboard.json)

### Workspace Layout

10 Rust workspace crates (`v0.8.0`) plus standalone eBPF observer, live-KVM proof harnesses, and operator UI:

| Crate / Path | Role |
|---|---|
| `crates/sluice-proto` | `ServiceSpec`, `ReplicaPhase`, `ReceiptEvent`, `ProofReport` (`sluice.proof.v1`), `sluice_probe.proto`, vendored `v0.1.20` `Apache-2.0` Virtax protos, portless `:7400` gRPC client |
| `crates/sluice-proxy` | `hyper 1.x` + `h2` + `tokio-rustls` + WebSocket upgrade proxy; `ArcSwap` routing; RAII `TrackedBody` drain; two-step `GOAWAY`; `HoldGate`; rolling SLO breaker; `DirectOverlay` & `InsideTunnel` connectors |
| `crates/sluice-sys` | Direct `/dev/virtax-control` ABI v2 ioctls (`HELD(12)`, `REGIONS(16)`), `BPF_MAP_GET_NEXT_ID` unpinned `VIRTAX_DROPS` reader, `SO_PEERCRED` UDS / HMAC-SHA256 beacon server, `sluice-sys-probe` binary |
| `crates/sluice-guestd` | Static musl OCI Guest Service (`virtax.init.Guest/{Configure,Hook}`, `/sys/kernel/virtax/restored`, `sluice.probe.Probe/{Status,Quiesce}`, readiness beacon push) |
| `crates/sluice-hostd` | Static musl OCI Host Service (`virtax.cluster.Hosted/WhoIs` caller verification, `403` spoof rejection, `SO_PEERCRED` UDS / HMAC forwarding to `sluiced`) |
| `crates/sluice-demo-app` | Reference backend serving HTTP/1.1, `h2c` gRPC bidi streams, standard `grpc.health.v1`, WebSockets, deterministic 64 MiB CoW memory pages, and fault injection toggles |
| `crates/sluice-ctrl` | Control plane daemon (`sluiced`): `Cluster.Events` watcher, `PointManager` with live HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`L7HealthDrillProbe`), `DiskBank`, `PoolBudgetGuard`, `BurstAutoscaler`, SQLite WAL reconciler, `:9480` REST + SSE + `/v1/cutover-batch`, Prometheus/OpenMetrics `/metrics`, and non-blocking OTLP/HTTP JSON (`v1/traces` & `v1/metrics`) |
| `crates/sluice-cli` | Operator CLI (`sluice`, 13 commands): `up`, `deploy`, `cutover`, `canary`, `rollback`, `hibernate`, `burst`, `status`, `top`, `diff`, `logs`, `verify-point`, `bench` |
| `crates/sluice-bench` | Automated 5-proof live-KVM and local self-test harness (`P1`–`P5`) emitting `results/proof-*.json` + `SHA256SUMS` |
| `crates/sluice-model` | Exhaustive BFS state-space verifier (`sluice-model`), dual crash-free/crash-recovery liveness checker, production refinement checker, and 24-mutant structural fault-injection suite |
| `infra/ebpf/` | Standalone `Apache-2.0` read-only eBPF TCX passive TCP RST/SYN/FIN observer (`sluice_rst_obs.c`, `attach_rst_obs.sh`) using only non-GPL BPF helpers |
| `infra/` + `.github/workflows/` | Stock `v0.1.20` KVM bootstrap (`infra/virtax-up.sh`), `P1`–`P5` (`infra/run-kvm-proofs.sh`), `P6` Nginx (`infra/run-p6-nginx-proof.sh`), 18 real source mutants (`SM01`–`SM18`, `infra/run-source-mutants.py`), upstream bug reproducer (`infra/repro-upstream-fork-keeper.sh`), `infra/spike-assumptions.sh`, `spike-assumptions.yml`, and `virtax-kvm.yml` |
| `docs/` | Architecture diagram ([architecture.svg](docs/architecture.svg), [architecture.png](docs/architecture.png)), [UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md), [UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md), and [grafana-sluice-dashboard.json](docs/grafana-sluice-dashboard.json) |
| `web/` | Daylight React/TypeScript operator workbench connecting live to `sluiced` (`:9480` SSE) or loading `sluice.proof.v1` JSON receipts |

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

Run the coupled BFS formal state-space verifier (`sluice-model`: dual crash-free & crash-recovery liveness, production refinement, and 24 structural mutants) and the 18 real production source-code mutants (`SM01`–`SM18`, `infra/run-source-mutants.py`):

```bash
cargo run -p sluice-model --bin sluice-model -- --out results-local/model-check.json
python3 infra/run-source-mutants.py
```

### 2. Run `sluiced`, Observability (`/metrics` + OTLP) & the `sluice` CLI

Start `sluiced` locally in standalone in-memory mode (`--allow-unauthenticated` is for isolated local development only; pass `--api-token` / `SLUICE_API_TOKEN` for authenticated deployments, optionally add `--otlp-endpoint http://127.0.0.1:4318` for non-blocking OTLP/HTTP JSON `v1/traces` & `v1/metrics` export, or omit `--in-memory` and pass `--virtax-api <host-ip>` + `VIRTAX_API_KEY=...` for a live Virtax `v0.1.20` cluster):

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
# Register a service (or pass --spec service.toml)
cargo run -p sluice-cli --bin sluice -- up \
  --service payments-grpc \
  --app-port 8080 \
  --network net_default \
  --protocol h2c-grpc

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
cargo run -p sluice-cli --bin sluice -- diff service.toml --exit-code
cargo run -p sluice-cli --bin sluice -- logs payments-grpc --limit 20

# Scrape Prometheus / OpenMetrics telemetry (10-panel Grafana dashboard in docs/grafana-sluice-dashboard.json)
curl -fsS http://127.0.0.1:9480/metrics

# Multi-service concurrent hitless batch cutover
curl -fsS -X POST http://127.0.0.1:9480/v1/cutover-batch \
  -H 'Content-Type: application/json' \
  -d '{"items":[{"service":"payments-grpc","to_revision":"v2"}],"max_concurrency":4}'

# Concurrent HTTP load test with optional mid-run cutover or burst
cargo run -p sluice-cli --bin sluice -- bench \
  --url http://127.0.0.1:8080/health \
  --requests 200 --concurrency 16 \
  --service payments-grpc --cutover-to v2
```

### 3. Run the Operator Workbench (`web/`)

```bash
cd web
npm ci
npm run test
npm run build
npm run dev
```

The workbench connects live to `sluiced` via `/v1/stream` (SSE) and `/v1/*` JSON endpoints, and also loads verbatim `sluice.proof.v1` JSON receipt bundles for offline inspection.

### 4. Run Live-KVM Proof Suites (`P1`–`P6`), eBPF RST Proof & Upstream Reproducer on Stock Virtax `v0.1.20`

On a Linux `>= 6.17` KVM host (or via GitHub Actions `workflow_dispatch` on `.github/workflows/virtax-kvm.yml` and `.github/workflows/spike-assumptions.yml` running on `ubuntu-26.04`):

```bash
# Bootstrap stock boxd-sh/virtax v0.1.20 (SHA-256 verified, 64GiB sparse pool, local registry:2)
VIRTAX_VERSION=0.1.20 POOL_SIZE=64GiB ./infra/virtax-up.sh

# Build static musl OCI images (guestd, hostd, demo-app) and execute P1-P5 live-KVM proofs
BENCH_SUITES=all BENCH_CUTOVERS=50 ./infra/run-kvm-proofs.sh

# Proof P6: Real unmodified third-party workload (official nginx:alpine) rolling cutovers + CoW burst
./infra/run-p6-nginx-proof.sh

# Passive Apache-2.0 eBPF TCX kernel TCP RST proof (stock vx port route vs. Sluice hitless)
./infra/ebpf/attach_rst_obs.sh proof

# Standalone zero-Sluice reproducer for the upstream virtax-init FromPoint Keeper.machine bug
./infra/repro-upstream-fork-keeper.sh
```

### Live-KVM Verification Matrix (Live Spike + `P1`–`P6` + Upstream Reproducer)

The 3-assumption live-KVM falsification spike (`infra/spike-assumptions.sh` via `.github/workflows/spike-assumptions.yml`, run `#51804868532`) passed unmocked against stock `boxd-sh/virtax v0.1.20` on `ubuntu-26.04` nested KVM. Full `P1`–`P6`, passive eBPF RST, and upstream bug-repro receipts remain explicitly marked pending until the live GitHub Actions KVM workflow binds verbatim `results/*.json` receipts (and `web/src/data/receipts.json` is tagged `provenance: "pre_kvm_fixture"`):

| Proof / Suite | Receipt File | Verification Contract | Live KVM Measurement |
|---|---|---|---|
| **Live-KVM Falsification Spike (`#51804868532`)** | `spike-assumption-{1..3}.json`, `spike-cow.json`, `spike-drops-*.json` | `DirectOverlay` (`virtax-net0`) 30s `h2c` HTTP/2.0 & 25s idle WS; `DiskBank` warm-Point forks + `/dev/virtax-control` ABI v2 CoW accounting; `--egress=none` drop + `SO_PEERCRED`/HMAC beacons | **PASS** — `DirectOverlay` `0` drops (`30` `h2c` frames, `25s` WS); `87.2%` physical CoW savings (`131 / 1024 MiB` across 4 VMs, forks `1.39s`–`1.90s`); `VIRTAX_DROPS[9]` `+2` (outbound blocked); `82µs` UDS `SO_PEERCRED` / `119µs` HMAC |
| **P1: Stock vs. Hitless Cutover** | `results/proof-p1.json` | 50 rolling `v1↔v2` cutovers under HTTP/1.1 + `h2c` gRPC bidi streams + WS; `0` dropped requests/streams on Sluice vs. stock `vx port route` resets | *Pending live GitHub Actions KVM run* |
| **P2: Warm-Point Burst & CoW Density** | `results/proof-p2.json` | `DiskBank` Point-fork burst scale-out + direct `/dev/virtax-control` ABI v2 (`HELD`/`REGIONS`) CoW shared-vs-private physical RAM accounting | *Pending live GitHub Actions KVM run* |
| **P3: Scale-to-Zero `HoldGate` Herd** | `results/proof-p3.json` | 50 concurrent requests coalesced onto `wake_rpc_calls == 1` + negative-control `503 Retry-After: 1` overflow enforcement | *Pending live GitHub Actions KVM run* |
| **P4: Canary SLO Auto-Rollback** | `results/proof-p4.json` | 25% injected fault on `v2` canary auto-trips rollback to `100% v1` while draining healthy canary streams with `0` resets | *Pending live GitHub Actions KVM run* |
| **P5: Zero-Egress, `WhoIs` & Guards** | `results/proof-p5.json` | `--egress=none` outbound drop verified in `VIRTAX_DROPS[9]`, cross-VM `WhoIs` spoof `403`, broken Point drill abort, `#1936` Point cap `<= 3`, `SIGKILL` SQLite WAL recovery | *Pending live GitHub Actions KVM run* |
| **P6: Third-Party Nginx (`nginx:alpine`)** | `results/proof-p6.json` | Unmodified official `nginx:alpine` rolling `v1↔v2` blue/green cutovers + `DiskBank` warm-Point CoW burst scaling (`infra/run-p6-nginx-proof.sh`) | *Pending live GitHub Actions KVM run* |
| **Upstream `virtax-init` Bug Reproducer** | `results/upstream-bug-repro.json` | Standalone zero-Sluice Go reproducer confirming stale parent `Keeper.machine` + `Hosted/WhoIs` `403` across `FromPoint` forks (`infra/repro-upstream-fork-keeper.sh`) | *Pending live GitHub Actions KVM run* |

---

## What Is New

Every component in this repository was built from scratch during the **Virtax Holiday Hackathon (December 2026)** specifically for stock `boxd-sh/virtax v0.1.20` (current workspace version **`v0.8.0`**):

- **Zero-patch hitless L7/gRPC/WebSocket proxy (`crates/sluice-proxy`):** Lock-free `ArcSwap` routing, RAII `TrackedBody` stream accounting, RFC 9113 §6.8 two-step `GOAWAY` draining, single-flight bounded `HoldGate`, rolling 10s SLO auto-rollback breaker, and `DirectOverlay` (`virtax-net0`) + `Inside.Tunnel` connectors.
- **Warm-Point elasticity controller, production observability & 13-command CLI (`crates/sluice-ctrl`, `crates/sluice-cli`, `docs/grafana-sluice-dashboard.json` — `v0.8`):** `PointManager` with live HTTP/`grpc.health.v1`/TCP dry-boot restore drills (`L7HealthDrillProbe`), pre-copied `DiskBank`, `#1936` `PoolBudgetGuard`, `#2027` shrink refusal, `#2059` chunked `Fs.Write`, SQLite WAL crash reconciliation, `:9480` REST/SSE API, `/v1/cutover-batch` multi-service cutover, Prometheus/OpenMetrics `/metrics`, non-blocking OTLP/HTTP JSON (`v1/traces` & `v1/metrics`), 10-panel Grafana dashboard, and all 13 `sluice` CLI commands (`burst`, `top`, `diff`, `logs` included).
- **Coupled formal state-space verifier & source mutation suite (`crates/sluice-model`, `infra/run-source-mutants.py` — `v0.6.1`):** Exhaustive BFS verifier over Sluice's 2-step `SeqCst` Dekker admission, `ArcSwap`/WAL crash windows, `HoldGate`, `PointState`/`DiskBank`, and independent Virtax `v0.1.20` Raft rules with dual crash-free/crash-recovery liveness, production refinement replay, 24 structural mutants, and 18 real production source-code mutants (`SM01`–`SM18`).
- **Static musl Guest & Host Services + direct kernel telemetry (`crates/sluice-guestd`, `crates/sluice-hostd`, `crates/sluice-demo-app`, `crates/sluice-sys`):** Zero-egress `/sys/kernel/virtax/restored` beacons, `Hosted.WhoIs` verification, `SO_PEERCRED` UDS / HMAC handoff, standard `grpc.health.v1`, compile-time-verified `/dev/virtax-control` ABI v2 `HELD(12)`/`REGIONS(16)` ioctls, and `BPF_MAP_GET_NEXT_ID` discovery for unpinned `VIRTAX_DROPS`.
- **Passive `Apache-2.0` eBPF TCX RST observer, `P6` Nginx proof, Operator Workbench & Upstream Deliverables (`infra/ebpf/`, `infra/run-p6-nginx-proof.sh`, `crates/sluice-bench`, `web/`, `docs/` — `v0.7`):** Read-only TCX TCP RST observer (`sluice_rst_obs.c`), unmodified `nginx:alpine` live-KVM proof (`P6`), `ubuntu-26.04` KVM CI workflows, daylight React/TypeScript workbench, Boxd [UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md), and standalone [UPSTREAM_BUG_REPORT.md](docs/UPSTREAM_BUG_REPORT.md) + `infra/repro-upstream-fork-keeper.sh`.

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
