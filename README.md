# Sluice

**Zero-downtime L7/gRPC production ingress, hitless connection draining, and warm-Point copy-on-write burst autoscaling for stock `boxd-sh/virtax` `v0.1.20`.**

![Sluice zero-drop ingress gate and warm-point burst flow](web/public/assets/sluice-hero-flow.png)

---

## What It Does

**Sluice** runs directly on top of stock, unpatched `boxd-sh/virtax` **`v0.1.20`** (zero Virtax core patches, zero guest `CAP_BPF` or root requirements) to close four production ingress gaps verified in `v0.1.20`:

1. **Hitless two-phase connection draining across HTTP/1.1, HTTP/2, gRPC (`h2c`/TLS), SSE, and WebSockets:** Stock `vx port route` (`ingress/ebpf/src/edge.rs:28-59`) statelessly DNATs established TCP sockets to the new VM (`TCP RST`), and `vx host route` (`ingress/bin/src/proxy/secure.rs:117, 222`) pins open connections to the old `Host` snapshot while forcing upstream HTTP/1.1 (`ingress/bin/src/proxy/forward.rs:144`). `sluice-proxy` routes over a lock-free `ArcSwap<RoutingSnapshot>`, tracks every active HTTP body, gRPC multiplexed stream (RFC 9113 §6.8 two-step `GOAWAY`), and upgraded WebSocket via RAII `TrackedBody` guards, and fences `sluiced` from calling `Machine.Stop` or `Machine.Hibernate` until `in_flight == 0 && active_ws == 0` (or `drain_timeout_ms`).
2. **Warm-Point CoW burst scaling and bounded scale-to-zero `HoldGate`:** `sluiced` pins verified golden Points (`Point.Pin`), pre-copies frozen scratch disks off the hot path (`DiskBank`, strictly after `Point.Ready`), and bursts horizontal replicas via `Machine.Create(FromPoint) + Start`. When a service is hibernated, `HoldGate` coalesces concurrent cold traffic onto a single `Machine.Wake` call and fail-fasts overflow beyond `max_held_requests` with `503 Retry-After: 1`.
3. **Weighted canary rollouts with automatic SLO rollback:** A lock-free 10-second rolling SLO window watches 5xx/gRPC errors and tail latency, automatically flipping traffic back to `100%` stable via `ArcSwap` while draining healthy in-flight canary streams with zero resets.
4. **Zero-egress backend isolation, cryptographic readiness, and direct kernel telemetry:** Backend microVMs run with `--egress=none` and serve traffic over `DirectOverlay` (`virtax-net0` host-origin eBPF flow tracking) with `Inside.Tunnel` (virtio-vsock) fallback. Static musl `sluice-guestd` reads `/sys/kernel/virtax/restored` and pushes instant readiness beacons to static musl `sluice-hostd` (`10.64.255.205:7490`), which verifies caller identity against `virtax.cluster.Hosted/WhoIs` (rejecting cross-VM spoofing with `403`) and forwards verified events to `sluiced` over an `SO_PEERCRED`-guarded Unix socket (or HMAC-SHA256 loopback fallback). `sluice-sys` reads `/dev/virtax-control` ABI v2 ioctls (`HELD(12)`, `REGIONS(16)`) and discovers unpinned `VIRTAX_DROPS` (`BPF_MAP_GET_NEXT_ID`, `PerCpuArray`) directly from the Linux host kernel.
5. **Mechanical `v0.1.20` durability guards and crash recovery:** Mandatory dry-boot restore drills before promoting any golden Point (catching `#2058`-style unbootable Points before production traffic touches them, with `3s` `#2008` settle), `PoolBudgetGuard` capping retained Points at `<= 3` and blocking captures above `75%` usable pool headroom (`#1936`), refusal of live memory shrinks (`#2027`), `256 KiB` `Fs.Write` chunking (`#2059`), and SQLite WAL + Virtax label reconciliation after `SIGKILL`.

### Architecture

![Sluice Architecture on Stock Virtax v0.1.20](docs/architecture.svg)

| Warm-Point CoW Memory Layers (`/dev/virtax-control` ABI v2) | Zero-Egress Airlock (`--egress=none` + `WhoIs`) |
|---|---|
| ![Shared base slab with five CoW replica delta layers](web/public/assets/cow-memory-layers.png) | ![Sealed microVM airlock with verified inbound conduit](web/public/assets/zero-trust-airlock.png) |

- **Architecture diagram:** [docs/architecture.svg](docs/architecture.svg) ([PNG preview](docs/architecture.png))
- **Upstream engineering RFC for Boxd maintainers:** [docs/UPSTREAM_RFC.md](docs/UPSTREAM_RFC.md)

### Workspace Layout

| Crate / Path | Role |
|---|---|
| `crates/sluice-proto` | `ServiceSpec`, `ReplicaPhase`, `ReceiptEvent`, `ProofReport` (`sluice.proof.v1`), `sluice_probe.proto`, vendored `v0.1.20` `Apache-2.0` Virtax protos, portless `:7400` gRPC client |
| `crates/sluice-proxy` | `hyper 1.x` + `h2` + `tokio-rustls` + WebSocket upgrade proxy; `ArcSwap` routing; RAII `TrackedBody` drain; two-step `GOAWAY`; `HoldGate`; rolling SLO breaker; `DirectOverlay` & `InsideTunnel` connectors |
| `crates/sluice-sys` | Direct `/dev/virtax-control` ABI v2 ioctls (`HELD(12)`, `REGIONS(16)`), `BPF_MAP_GET_NEXT_ID` unpinned `VIRTAX_DROPS` reader, `SO_PEERCRED` UDS / HMAC-SHA256 beacon server, `sluice-sys-probe` binary |
| `crates/sluice-guestd` | Static musl OCI Guest Service (`virtax.init.Guest/{Configure,Hook}`, `/sys/kernel/virtax/restored`, `sluice.probe.Probe/{Status,Quiesce}`, readiness beacon push) |
| `crates/sluice-hostd` | Static musl OCI Host Service (`virtax.cluster.Hosted/WhoIs` caller verification, `403` spoof rejection, `SO_PEERCRED` UDS / HMAC forwarding to `sluiced`) |
| `crates/sluice-demo-app` | Reference backend serving HTTP/1.1, `h2c` gRPC bidi streams, WebSockets, deterministic 64 MiB CoW memory pages, and fault injection toggles |
| `crates/sluice-ctrl` | Control plane daemon (`sluiced`): `Cluster.Events` watcher, `PointManager`, `DiskBank`, `PoolBudgetGuard`, `BurstAutoscaler`, SQLite WAL crash reconciler, `:9480` REST + SSE operator API |
| `crates/sluice-cli` | Operator CLI (`sluice`): `up`, `deploy`, `cutover`, `canary`, `rollback`, `hibernate`, `status`, `verify-point`, `bench` |
| `crates/sluice-bench` | Automated 5-proof live-KVM and local self-test harness (`P1`–`P5`) emitting `results/proof-*.json` + `SHA256SUMS` |
| `infra/` + `.github/workflows/` | Idempotent `ubuntu-26.04` stock `v0.1.20` KVM bootstrap (`infra/virtax-up.sh`), static musl Dockerfiles, `spike-assumptions.yml`, and `virtax-kvm.yml` |
| `web/` | Daylight React/TypeScript operator workbench connecting live to `sluiced` (`:9480` SSE) or loading `sluice.proof.v1` JSON receipts |

---

## How to Run It

### Prerequisites

- **Unit tests, local proxy self-test, and operator workbench:** Rust stable toolchain (edition 2024) + Node.js `>= 22`.
- **Full live-KVM cluster & 5-proof suite:** Linux `x86_64` host with kernel `>= 6.17`, `/dev/kvm`, `/dev/vhost-net`, `dummy` module, Docker, and `>= 16 GiB` RAM (matches public GitHub Actions `ubuntu-26.04`).

### 1. Run Rust Workspace Tests & Lints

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

### 2. Run `sluiced` & Drive It With the `sluice` CLI

Start `sluiced` locally in standalone in-memory mode (or omit `--in-memory` and pass `--virtax-api <host-ip>` + `VIRTAX_API_KEY=...` for a live Virtax `v0.1.20` cluster):

```bash
cargo run -p sluice-ctrl --bin sluiced -- \
  --in-memory \
  --db-path :memory: \
  --api-listen 127.0.0.1:9480 \
  --proxy-listen 127.0.0.1:8080
```

Exercise the full operator workflow with `sluice`:

```bash
# Register a service (or pass --spec service.toml)
cargo run -p sluice-cli --bin sluice -- up \
  --service payments-grpc \
  --app-port 8080 \
  --network net_default \
  --protocol h2c-grpc

# Deploy v1, capture + pin a golden Point, and run the dry-boot restore drill
cargo run -p sluice-cli --bin sluice -- deploy payments-grpc \
  --revision v1 --replicas 2 --capture-point

# Verify a Point independently via dry-boot restore drill
cargo run -p sluice-cli --bin sluice -- verify-point payments-grpc

# Hitless cutover to v2 (drains active HTTP/1.1, gRPC streams, and WS before stopping v1)
cargo run -p sluice-cli --bin sluice -- cutover payments-grpc --to v2 --replicas 2

# Shift 20% weighted canary traffic guarded by the 10s rolling SLO breaker
cargo run -p sluice-cli --bin sluice -- canary payments-grpc --revision v3 --weight 20

# Manual rollback, scale-to-zero hibernate, and live status + kernel telemetry
cargo run -p sluice-cli --bin sluice -- rollback payments-grpc --to v2
cargo run -p sluice-cli --bin sluice -- hibernate payments-grpc
cargo run -p sluice-cli --bin sluice -- status payments-grpc --telemetry --events 20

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

### 4. Run the Full 5-Proof Live-KVM Suite on Stock Virtax `v0.1.20`

On a Linux `>= 6.17` KVM host (or via GitHub Actions `workflow_dispatch` on `.github/workflows/virtax-kvm.yml` and `.github/workflows/spike-assumptions.yml` running on `ubuntu-26.04`):

```bash
# Bootstrap stock boxd-sh/virtax v0.1.20 (SHA-256 verified, 64GiB sparse pool, local registry:2)
VIRTAX_VERSION=0.1.20 POOL_SIZE=64GiB ./infra/virtax-up.sh

# Build static musl OCI images (guestd, hostd, demo-app) and execute P1-P5 live-KVM proofs
BENCH_SUITES=all BENCH_CUTOVERS=50 ./infra/run-kvm-proofs.sh
```

### Live-KVM Verification Matrix (`P1`–`P5`)

All five live-KVM proof suites run unmocked against stock `boxd-sh/virtax v0.1.20` on `ubuntu-26.04` nested KVM and emit SHA-256-verified `results/proof-*.json` receipts. Until the live GitHub Actions KVM workflow completes and binds verbatim receipts, live-KVM proof measurements are explicitly marked pending below (and `web/src/data/receipts.json` is tagged `provenance: "pre_kvm_fixture"`):

| Proof Suite | Receipt File | Verification Contract | Live KVM Measurement |
|---|---|---|---|
| **P1: Stock vs. Hitless Cutover** | `results/proof-p1.json` | 50 rolling `v1↔v2` cutovers under HTTP/1.1 + `h2c` gRPC bidi streams + WS; `0` dropped requests/streams on Sluice vs. stock `vx port route` resets | *Pending live GitHub Actions KVM run* |
| **P2: Warm-Point Burst & CoW Density** | `results/proof-p2.json` | `DiskBank` Point-fork burst scale-out + direct `/dev/virtax-control` ABI v2 (`HELD`/`REGIONS`) CoW shared-vs-private physical RAM accounting | *Pending live GitHub Actions KVM run* |
| **P3: Scale-to-Zero `HoldGate` Herd** | `results/proof-p3.json` | 50 concurrent requests coalesced onto `wake_rpc_calls == 1` + negative-control `503 Retry-After: 1` overflow enforcement | *Pending live GitHub Actions KVM run* |
| **P4: Canary SLO Auto-Rollback** | `results/proof-p4.json` | 25% injected fault on `v2` canary auto-trips rollback to `100% v1` while draining healthy canary streams with `0` resets | *Pending live GitHub Actions KVM run* |
| **P5: Zero-Egress, `WhoIs` & Guards** | `results/proof-p5.json` | `--egress=none` outbound drop verified in `VIRTAX_DROPS[9]`, cross-VM `WhoIs` spoof `403`, broken Point drill abort, `#1936` Point cap `<= 3`, `SIGKILL` SQLite WAL recovery | *Pending live GitHub Actions KVM run* |

---

## What Is New

Every component in this repository was built from scratch during the **Virtax Holiday Hackathon (December 2026)** specifically for stock `boxd-sh/virtax v0.1.20`:

- **Zero-patch hitless L7/gRPC/WebSocket proxy (`crates/sluice-proxy`):** Lock-free `ArcSwap` routing, RAII `TrackedBody` stream accounting, RFC 9113 §6.8 two-step `GOAWAY` draining, single-flight bounded `HoldGate`, rolling 10s SLO auto-rollback breaker, and `DirectOverlay` (`virtax-net0`) + `Inside.Tunnel` connectors.
- **Virtax warm-Point elasticity controller & CLI (`crates/sluice-ctrl`, `crates/sluice-cli`):** `PointManager` with mandatory `#2058` dry-boot restore drills, pre-copied `DiskBank`, `#1936` `PoolBudgetGuard`, `#2027` shrink refusal, `#2059` chunked `Fs.Write`, SQLite WAL crash reconciliation, `:9480` REST/SSE API, and the `sluice` CLI.
- **Static musl Guest & Host Services (`crates/sluice-guestd`, `crates/sluice-hostd`, `crates/sluice-demo-app`):** Zero-egress readiness beacons over `/sys/kernel/virtax/restored`, cryptographic `Hosted.WhoIs` verification, and `SO_PEERCRED` UDS / HMAC-SHA256 handoff.
- **Direct Linux host kernel & eBPF telemetry (`crates/sluice-sys`):** Compile-time-verified `/dev/virtax-control` ABI v2 `HELD(12)`/`REGIONS(16)` ioctl bindings and `BPF_MAP_GET_NEXT_ID` discovery for unpinned `VIRTAX_DROPS` `PerCpuArray` counters.
- **Automated 5-proof KVM harness, Operator Workbench & Upstream RFC (`crates/sluice-bench`, `infra/`, `web/`, `docs/`):** Reproducible `ubuntu-26.04` KVM CI workflows, daylight React/TypeScript operator console, editorial SVG architecture diagram, and Boxd upstream RFC.

No prior private or pre-hackathon application code was reused. Third-party protocol definitions and kernel/eBPF layout constants are strictly limited to Virtax's permissive public interfaces as documented below.

---

## License & Upstream Boundary

- **Sluice** is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)).
- **Vendored Virtax `.proto` interfaces** (`crates/sluice-proto/proto/virtax/`) are copied from `boxd-sh/virtax v0.1.20` under **`Apache-2.0`** per upstream `REUSE.toml`.
- **Host kernel ABI v2 & eBPF drop-reason layout constants** (`crates/sluice-sys`) match `boxd-sh/virtax v0.1.20` public definitions (`abi.h`, `abi.zig`, `worker/network/maps/src/lib.rs`) under the **`MIT`** option of upstream's **`GPL-2.0-only OR MIT`** dual license.
- **Zero Virtax Core Contamination:** Sluice does not copy, link, or patch any `PolyForm-Noncommercial-1.0.0`-licensed Virtax core code (`virtax-control`, `virtax-worker`, `virtax-vmm`, `virtax-ingress`) and runs against unmodified upstream release binaries.

---

## Scope

Single-node live-KVM proofs target stock Virtax `v0.1.20` with a sparse `64GiB` file pool on `ubuntu-26.04` (`x86_64`, Linux `>= 6.17`, `/dev/kvm`). Multi-worker live migration (`vx machine move`) and hardware EVPN/BGP fabrics require multi-host shared storage or physical switch links and remain outside single-node CI scope.
